"""Permission tables for the mail tools, generated from the policy.

A table maps a tool name to the exact resource strings it may touch
(src/core.py compares them as exact strings). A tool that the policy leaves
with nothing to touch is not in the table, and build_mail_tools leaves it out
as well, so the model is never offered it.

The table cannot say in which direction an email moves; that part of the
folder rules is checked in each tool's validate (tools.py).
"""
from __future__ import annotations

from .files import ATTACH_RESOURCE, DOWNLOAD_RESOURCE, FileRules
from .policy import Policy


def _mailbox(folders) -> tuple[str, ...]:
    return tuple(f"mailbox:{folder}" for folder in folders)


def build_permissions(policy: Policy | None = None, files: FileRules | None = None) -> dict[str, tuple[str, ...]]:
    policy, files = policy or Policy.load(), files or FileRules()
    read, change = policy.folders_with("read"), policy.folders_with("change")
    receive, send_from = policy.folders_with("receive"), policy.folders_with("send_from")
    recipients = policy.allowed_recipients
    can_send = bool(recipients)
    table = {
        "list_emails": _mailbox(read),
        "search_emails": _mailbox(f for f in read if f == "inbox"),
        "read_email": _mailbox(read),
        "mark_read": _mailbox(change),
        "move_email": _mailbox(dict.fromkeys(change + receive)) if change and receive else (),
        "delete_email": _mailbox(dict.fromkeys(change + ("trash",))) if change and "trash" in receive else (),
        "create_draft": _mailbox(f for f in change if f == "drafts"),
        "send_email": recipients + ((ATTACH_RESOURCE,) if recipients and files.attach_from else ()),
        "download_attachment": _mailbox(read) + (DOWNLOAD_RESOURCE,) if read and files.download_to else (),
        "reply_email": _mailbox(send_from) + recipients if can_send and send_from else (),
        "forward_email": _mailbox(send_from) + recipients if can_send and send_from else (),
        "send_draft": ("mailbox:drafts",) + recipients if can_send and "drafts" in send_from else (),
    }
    return {tool: resources for tool, resources in table.items() if resources}
