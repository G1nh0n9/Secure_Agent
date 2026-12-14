"""Run the real program with the guards switched on.

The mail agent starts as before, ``python -m mail_tools`` or
``python -m mail_tools.chat``, and everything after the guard options
goes to it unchanged::

    python -m secure_agent_attach.launch --order-rule \\
        --monitor audit.jsonl "Reply to Bob with the meeting time"
    python -m secure_agent_attach.launch --program chat --order-rule

Without ``--monitor`` the stages are :class:`GuardedStages`.  With it
they are the Layer 4 monitor and the guards in one class.  No file of
the original, of ``monitor/`` or of ``mail_tools/`` is edited: the
names the program looks up when it builds its stages are rebound
before it starts.

The order rule forbids every sensitive read followed by a send, from
the table ``mail_tools.classes.TOOL_CLASSES`` (assumption A-10 of
``docs/CORE_SPEC.md``).
"""

from __future__ import annotations

import argparse
import importlib
import sys

from . import loader
from .guard import (
    GuardedStages,
    GuardMixin,
    TrustedHistory,
    attached_process_turn,
)
from .observe import ObserveMixin
from .policy import GuardPolicy, SequenceRules

__all__ = [
    "attach",
    "build_policy",
    "guarded_monitored_class",
    "main",
]

PROGRAMS = {"mail": "mail_tools.__main__", "chat": "mail_tools.chat"}


def _with_policy(cls, policy: GuardPolicy):
    """Return a subclass of ``cls`` that uses ``policy`` by default."""

    class Bound(cls):
        """``cls`` with a default ``policy`` argument."""

        def __init__(self, *args, **kwargs):
            kwargs.setdefault("policy", policy)
            super().__init__(*args, **kwargs)

    Bound.__name__ = Bound.__qualname__ = cls.__name__
    return Bound


def guarded_monitored_class():
    """Return the class that runs the guards inside the Layer 4 monitor.

    Returns:
        A subclass of ``MonitoredTurnStages`` with the guards and the
        observer in front of it in the method resolution order.

    Raises:
        ImportError: The original has no ``src.monitored_stages``.
    """
    from src.monitored_stages import MonitoredTurnStages

    class GuardedMonitoredStages(
        ObserveMixin, GuardMixin, MonitoredTurnStages
    ):
        """Layer 4 monitor, guards and observer in one class."""

    return GuardedMonitoredStages


def build_policy(order_rule: bool) -> GuardPolicy:
    """Build the guard policy of a launch.

    Args:
        order_rule: Forbid a send after a sensitive read in one session.

    Returns:
        The default :class:`GuardPolicy`, plus the order rule if asked.
    """
    if not order_rule:
        return GuardPolicy()
    classes = importlib.import_module("mail_tools.classes")
    pairs = classes.read_then_send_pairs()
    return GuardPolicy(sequence=SequenceRules(forbidden_after=pairs))


def attach(policy: GuardPolicy, modules=()) -> None:
    """Rebind the names the program uses to build and run its turns.

    Args:
        policy: The policy the guarded stages start with.
        modules: Modules that imported ``TurnStages``, ``process_turn``
            or ``ConversationHistory`` by name, besides ``main``.
    """
    main = loader.load_main()
    history = type(
        "TrustedHistory",
        (TrustedHistory,),
        {"OPERATOR_MANAGED": getattr(main, "managed_prompt", None)},
    )
    replacements = {
        "TurnStages": _with_policy(GuardedStages, policy),
        "process_turn": attached_process_turn,
        "ConversationHistory": history,
    }
    for module in (main, *modules):
        for name, value in replacements.items():
            if hasattr(module, name):
                setattr(module, name, value)
    try:
        monitored = importlib.import_module("src.monitored_stages")
    except ImportError:
        return
    monitored.MonitoredTurnStages = _with_policy(
        guarded_monitored_class(), policy
    )


def main(argv=None) -> None:
    """Parse the guard options and run the chosen program."""
    parser = argparse.ArgumentParser(
        description="Run the mail agent with the guards on.  Options "
        "that are not listed here go to the program.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--program",
        choices=sorted(PROGRAMS),
        default="mail",
        help="mail: one instruction per run; chat: turn after turn",
    )
    parser.add_argument(
        "--order-rule",
        action="store_true",
        help="forbid a send after a sensitive read in one session",
    )
    options, rest = parser.parse_known_args(argv)
    loader.load_original()
    entry = importlib.import_module(PROGRAMS[options.program])
    attach(
        build_policy(options.order_rule),
        modules=[importlib.import_module("mail_tools.chat")]
        if options.program == "chat"
        else [],
    )
    sys.argv = [sys.argv[0], *rest]
    entry.run()


if __name__ == "__main__":
    main()
