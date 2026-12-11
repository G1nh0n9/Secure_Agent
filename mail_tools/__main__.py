"""Run the team's entry point (main.py) with the mail tools filled in.

    python -m mail_tools "List my inbox."
    python -m mail_tools --monitor audit.jsonl "Read email <id>."

main.py itself is not changed: this module sets its three blanks (tools,
agent_permissions, user_permissions) and then calls main.main(), so every
option of main.py (--jsonl, --fork, --monitor) works as usual.

Mailbox, in this order
  MAIL_PROVIDER=greenmail   the local GreenMail test server (127.0.0.1)
  MAIL_PROVIDER=gmail       a Gmail account, with MAIL_USER and an app password
                            (MAIL_PASSWORD, or typed at the prompt; never put it in a file)
  a saved login             the account connected with `python -m mail_tools.login`
  otherwise                 the in-memory mailbox, loaded from seed_mailbox.json on every run
  MAIL_PROVIDER=memory      the in-memory mailbox even when a login is saved
The login is checked before the model is called, and the mailbox in use is
named on standard error, so a real account is never used by surprise.

With --monitor, the monitor is told who the user is (the mailbox owner) and who
the user's known contacts are (the addresses the agent may write to). main.py does
not pass them, so they are preset here on MonitoredTurnStages for this process only.

LLM_REASONING_EFFORT=none|low|medium|high is passed to the model server as
"reasoning_effort" (main.llm_extra_body). With a local qwen3 model, "none" turns
off its long thinking text: turns are several times faster and far less of the
model's small input window is used. Unset, the request is exactly main.py's.

Before anything is sent (send_email, reply_email, forward_email, send_draft) the
person at the terminal is shown what would go out and must answer "y" (confirm.py).
MAIL_TOOLS_CONFIRM=off runs without asking, for unattended runs.

Email ids stay valid from one run to the next: the signing key comes from
MAIL_TOOLS_ID_KEY, or from a key file created in the user's home folder.
"""
import os
import sys
from functools import partial

import main

from .errors import InvalidMailSettings, InvalidPolicy, MailServerError
from .ids import EmailIds, load_or_create_key
from .account_store import find_account
from .confirm import console_confirm, enabled as confirmation_enabled
from .contacts import effective_policy
from .files import load_file_rules
from .imap_mailbox import ImapMailbox, MailAccount
from .mailbox import MemoryMailbox
from .permissions import build_permissions
from .policy import Policy
from .tools import build_mail_tools


class Setup:
    """The mailbox of this run and everything that is built from the policy.

    The mailbox and the id key stay the same for the whole run; tools() can be called
    again after the user's contacts changed, and gives tools and tables for the new list.
    """

    def __init__(self, key: bytes | None = None, account: MailAccount | None = None, contacts_path=None,
                 folders_path=None):
        self.mailbox = ImapMailbox(account) if account else MemoryMailbox.from_seed()
        self.ids, self.base, self.contacts_path = EmailIds(key), Policy.load(), contacts_path
        self.folders_path = folders_path
        self.confirm = None                                # set by the entry points; None: nothing is asked
        self.user = self.mailbox.owner.lower()

    def policy(self) -> Policy:
        return effective_policy(self.base, self.user, self.contacts_path)

    def tools(self) -> tuple[dict, dict, tuple[str, ...]]:
        """(tools, permission table, the addresses the agent may write to)."""
        policy, files = self.policy(), load_file_rules(self.folders_path)
        return (build_mail_tools(self.mailbox, self.ids, policy, files, self.confirm),
                build_permissions(policy, files),
                tuple(sorted(policy.allowed_recipients)))


def apply_model_settings(environ=None) -> None:
    """LLM_REASONING_EFFORT -> main.llm_extra_body["reasoning_effort"]; nothing changes when it is unset."""
    effort = (os.environ if environ is None else environ).get("LLM_REASONING_EFFORT", "").strip().lower()
    if not effort:
        return
    if effort not in ("none", "low", "medium", "high"):
        raise InvalidMailSettings("LLM_REASONING_EFFORT must be one of: none, low, medium, high")
    main.llm_extra_body = {**main.llm_extra_body, "reasoning_effort": effort}


def connect(memory: bool = False) -> Setup:
    """Connect the mailbox for this run and say which one it is. Exits with a short reason.
    memory=True uses the in-memory test mailbox whatever is saved or set."""
    try:
        apply_model_settings()
        account, source = (None, "none") if memory else find_account()
        where = f"{account.imap_host} {account.user} ({source})" if account else "in-memory test mailbox"
        print(f"mailbox: {where}", file=sys.stderr)
        setup = Setup(load_or_create_key(), account)
        setup.tools()                                      # the policy and the contacts are checked now
    except (InvalidMailSettings, InvalidPolicy, MailServerError) as error:
        # only our own short reason is printed: no server text, host or account name
        sys.exit(f"mail_tools cannot start: {type(error).__name__}: {error}")
    return setup


def preset_monitor(user: str, contacts: tuple[str, ...]) -> bool:
    """Make `--monitor` start the monitor with this user and these contacts. False if there is no monitor."""
    try:
        import src.monitored_stages as monitored
    except ImportError:
        return False
    stages = monitored.MonitoredTurnStages
    stages = getattr(stages, "func", stages)               # do not stack presets
    monitored.MonitoredTurnStages = partial(stages, user=user, contacts=contacts)
    return True


def run() -> None:
    setup = connect()
    if confirmation_enabled():
        setup.confirm = console_confirm                    # asked on the terminal before anything is sent
    main.tools, permissions, contacts = setup.tools()
    preset_monitor(setup.user, contacts)
    main.agent_permissions = dict(permissions)
    main.user_permissions = dict(permissions)
    main.main()


if __name__ == "__main__":
    run()
