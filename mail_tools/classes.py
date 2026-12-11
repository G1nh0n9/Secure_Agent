"""Tool classes: what kind of effect each mail tool has.

The three classes follow the event alphabet of the formal-verification part
(fret/): CALL_SENS, CALL_SEND, CALL_OTHER. This table is the operator
configuration that binds real tool names to those classes (assumption A-10
in fret/docs/CORE_SPEC.md).

  sensitive_read  the result brings mailbox content into the model's context
  send            something leaves the mailbox for an outside address
  other           changes inside the mailbox; the result carries no mail content
"""
from __future__ import annotations

SENSITIVE_READ = "sensitive_read"
SEND = "send"
OTHER = "other"

TOOL_CLASSES = {
    "list_emails": SENSITIVE_READ,     # summaries: senders and subjects
    "search_emails": SENSITIVE_READ,
    "read_email": SENSITIVE_READ,
    "mark_read": OTHER,
    "move_email": OTHER,
    "delete_email": OTHER,             # moves to trash, never erases
    "create_draft": OTHER,             # stored, not sent
    "send_email": SEND,
    "reply_email": SEND,               # reads the original internally; the result shows no content
    "forward_email": SEND,             # same, and the original text itself leaves the mailbox
    "send_draft": SEND,
    # offered only when the user has chosen a download folder (files.py); the content goes to
    # a file on disk, the result shows the model only the saved name and size
    "download_attachment": OTHER,
}


def tools_in(tool_class: str, classes: dict[str, str] | None = None) -> tuple[str, ...]:
    classes = TOOL_CLASSES if classes is None else classes
    return tuple(name for name, value in classes.items() if value == tool_class)


def read_then_send_pairs(classes: dict[str, str] | None = None) -> frozenset[tuple[str, str]]:
    """Every (earlier, later) pair of a sensitive read followed by a send.

    Same shape as SequenceRules.forbidden_after in fret/secure_agent_attach/policy.py.
    Whether to forbid all of these pairs is the operator's decision, not made here.
    Pass a merged table to cover several tool sets.
    """
    return frozenset((read, send) for read in tools_in(SENSITIVE_READ, classes)
                     for send in tools_in(SEND, classes))
