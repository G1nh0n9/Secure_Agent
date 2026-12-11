"""The user's own list of people the agent may write to.

policy.json (in the repository) is the operator's policy. This module adds a
personal list on top of it, kept in the user's home folder so that private
addresses never end up in the repository:

    python -m mail_tools.contacts add someone@example.org
    python -m mail_tools.contacts remove someone@example.org
    python -m mail_tools.contacts list

The same three actions exist in the chat as /allow, /remove and /contacts.
Only a person at the keyboard can change the list: no tool reaches this module,
and a chat line that starts with "/" is never sent to the model.

The agent may send to: the addresses of policy.json, the addresses of this list,
and the mailbox owner's own address.
"""
from __future__ import annotations

import json
import sys
from dataclasses import replace
from pathlib import Path

from .errors import InvalidAddress, InvalidPolicy
from .policy import _ADDRESS, Policy

CONTACTS_PATH = Path.home() / ".secure_agent" / "contacts.json"
MAX_CONTACTS = 200


def _address(text: str) -> str:
    address = str(text).strip().lower()
    if not _ADDRESS.fullmatch(address):
        raise InvalidAddress(f"not an email address: {text!r}")
    return address


def load_contacts(path=None) -> tuple[str, ...]:
    path = Path(path or CONTACTS_PATH)
    if not path.exists():
        return ()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise InvalidPolicy("the contacts file is damaged") from None
    if not isinstance(data, list) or len(data) > MAX_CONTACTS or not all(
            isinstance(item, str) and _ADDRESS.fullmatch(item) for item in data):
        raise InvalidPolicy("the contacts file is damaged")
    return tuple(dict.fromkeys(data))


def _store(contacts, path) -> None:
    path = Path(path or CONTACTS_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(list(contacts), indent=2), encoding="utf-8")


def add_contact(address: str, path=None) -> str:
    address, contacts = _address(address), load_contacts(path)
    if address not in contacts:
        if len(contacts) >= MAX_CONTACTS:
            raise InvalidPolicy(f"at most {MAX_CONTACTS} contacts")
        _store(contacts + (address,), path)
    return address


def remove_contact(address: str, path=None) -> bool:
    address, contacts = _address(address), load_contacts(path)
    if address not in contacts:
        return False
    _store(tuple(c for c in contacts if c != address), path)
    return True


def effective_policy(policy: Policy, owner: str, path=None) -> Policy:
    """The operator's policy plus the personal contacts and the owner's own address."""
    extra = load_contacts(path) + (owner.lower(),)
    return replace(policy, allowed_recipients=tuple(dict.fromkeys(policy.allowed_recipients + extra)))


def run(argv=None) -> None:
    argv = sys.argv[1:] if argv is None else argv
    try:
        if len(argv) == 2 and argv[0] == "add":
            print("allowed:", add_contact(argv[1]))
        elif len(argv) == 2 and argv[0] == "remove":
            print("removed" if remove_contact(argv[1]) else "that address was not in your contacts")
        elif argv == ["list"]:
            print("policy.json:", ", ".join(Policy.load().allowed_recipients) or "(none)")
            print("your contacts:", ", ".join(load_contacts()) or "(none)")
        else:
            sys.exit("usage: python -m mail_tools.contacts add|remove <address>  |  list")
    except (InvalidAddress, InvalidPolicy) as error:
        sys.exit(f"contacts: {error}")


if __name__ == "__main__":
    run()
