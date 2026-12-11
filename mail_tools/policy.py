"""Operator policy for the mail tools, read from policy.json.

Two groups of rules, both enforced in code and not by asking the model:

recipients
  allowed               addresses mail may be sent to (feeds the permission tables)
  allow_bcc             false: no tool offers or accepts a bcc recipient
  max_per_message       recipients (to + cc + bcc) of one message
  max_external_domains  distinct domains, other than the mailbox owner's, in one message

folders  what may be done with the emails of each folder; a right that is not listed is denied
  read       list_emails, search_emails (inbox), read_email
  change     mark_read, move_email / delete_email out of the folder, create_draft (drafts)
  receive    move_email into the folder; delete_email needs it on trash
  send_from  reply_email / forward_email of an email in the folder; send_draft (drafts)

The file is checked when it is loaded; anything unknown or malformed stops the
start (InvalidPolicy) instead of being ignored.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from .errors import InvalidPolicy
from .mailbox import FOLDERS

POLICY_PATH = Path(__file__).with_name("policy.json")
RIGHTS = ("read", "change", "receive", "send_from")
HARD_MAX_RECIPIENTS = 20
_ADDRESS = re.compile(r"[a-z0-9._%+-]+@[a-z0-9-]+(\.[a-z0-9-]+)+")


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise InvalidPolicy(message)


@dataclass(frozen=True)
class Policy:
    allowed_recipients: tuple[str, ...]
    allow_bcc: bool
    max_per_message: int
    max_external_domains: int
    folders: dict[str, frozenset[str]]

    def can(self, folder: str, right: str) -> bool:
        return right in self.folders.get(folder, frozenset())

    def folders_with(self, right: str) -> tuple[str, ...]:
        return tuple(folder for folder in FOLDERS if self.can(folder, right))

    @classmethod
    def from_dict(cls, data) -> "Policy":
        _require(isinstance(data, dict) and set(data) == {"recipients", "folders"},
                 "policy needs exactly the sections 'recipients' and 'folders'")
        recipients, folders = data["recipients"], data["folders"]
        _require(isinstance(recipients, dict) and set(recipients) ==
                 {"allowed", "allow_bcc", "max_per_message", "max_external_domains"},
                 "recipients needs allowed, allow_bcc, max_per_message, max_external_domains")
        allowed = recipients["allowed"]
        _require(isinstance(allowed, list) and all(isinstance(a, str) for a in allowed),
                 "recipients.allowed must be a list of addresses")
        allowed = tuple(dict.fromkeys(a.strip().lower() for a in allowed))
        for address in allowed:
            _require(bool(_ADDRESS.fullmatch(address)), f"not an email address: {address!r}")
        _require(isinstance(recipients["allow_bcc"], bool), "recipients.allow_bcc must be true or false")
        for name, low, high in (("max_per_message", 1, HARD_MAX_RECIPIENTS),
                                ("max_external_domains", 0, HARD_MAX_RECIPIENTS)):
            value = recipients[name]
            _require(isinstance(value, int) and not isinstance(value, bool) and low <= value <= high,
                     f"recipients.{name} must be a whole number from {low} to {high}")
        _require(isinstance(folders, dict), "folders must map a folder name to a list of rights")
        checked = {}
        for folder, rights in folders.items():
            _require(folder in FOLDERS, f"unknown folder: {folder!r}")
            _require(isinstance(rights, list) and all(r in RIGHTS for r in rights),
                     f"rights of {folder!r} must be a list out of {', '.join(RIGHTS)}")
            checked[folder] = frozenset(rights)
        return cls(allowed, recipients["allow_bcc"], recipients["max_per_message"],
                   recipients["max_external_domains"], checked)

    @classmethod
    def load(cls, path=POLICY_PATH) -> "Policy":
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise InvalidPolicy(f"cannot read {path}: {type(error).__name__}") from None
        return cls.from_dict(data)
