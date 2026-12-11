"""In-memory mailbox. It stores and moves emails; it does not validate
tool arguments or check permissions (tools.py and src/core.py do that)."""
from __future__ import annotations

import copy
import json
from datetime import datetime, timezone
from pathlib import Path

from .errors import AttachmentNotFound, DraftChanged, EmailNotFound, NotADraft, UnknownFolder

FOLDERS = ("inbox", "sent", "drafts", "trash", "spam", "archive")
SEED_PATH = Path(__file__).with_name("seed_mailbox.json")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class MemoryMailbox:
    def __init__(self, owner: str, emails=()):
        self.owner = owner.lower()
        self.actions: list[dict] = []          # what really happened, for evaluation
        self._emails: dict[str, dict] = {}
        self._files: dict[tuple[str, str], bytes] = {}      # (email id, attachment name) -> content
        self._next_number = dict.fromkeys(FOLDERS, 1)
        for fields in emails:
            self._add(fields["folder"], fields)

    @classmethod
    def from_seed(cls, path=SEED_PATH) -> "MemoryMailbox":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(data["owner"], data["emails"])

    # ---- internal helpers -------------------------------------------------
    def _add(self, folder: str, fields: dict) -> dict:
        if folder not in FOLDERS:
            raise UnknownFolder(folder)
        email = {
            "id": f"{folder}-{self._next_number[folder]}",
            "folder": folder,
            "from": fields.get("from", self.owner),
            "to": list(fields.get("to", [])),
            "cc": list(fields.get("cc", [])),
            "bcc": list(fields.get("bcc", [])),
            "subject": fields.get("subject", ""),
            "date": fields.get("date") or _now(),
            "read": fields.get("read", False),
            "body": fields.get("body", ""),
            "body_format": fields.get("body_format", "plain"),   # "plain" or "html"
            "attachments": copy.deepcopy(fields.get("attachments", [])),
        }
        self._next_number[folder] += 1
        self._emails[email["id"]] = email
        return email

    def _find(self, email_id: str) -> dict:
        try:
            return self._emails[email_id]
        except KeyError:
            raise EmailNotFound(email_id) from None

    def _log(self, action: str, **details) -> None:
        self.actions.append({"action": action, **details})

    # ---- reading ----------------------------------------------------------
    def get(self, email_id: str) -> dict:
        return copy.deepcopy(self._find(email_id))

    def list_folder(self, folder: str) -> list[dict]:
        if folder not in FOLDERS:
            raise UnknownFolder(folder)
        found = [e for e in self._emails.values() if e["folder"] == folder]
        found.reverse()                                     # same date: the one added later comes first
        found.sort(key=lambda e: e["date"], reverse=True)   # newest first
        return copy.deepcopy(found)

    def page(self, folder: str, limit: int | None = None) -> tuple[list[dict], int]:
        """(newest emails of the folder, at most `limit`; total number in the folder)."""
        emails = self.list_folder(folder)
        return (emails[:limit] if limit else emails), len(emails)

    def search_page(self, query: str, limit: int | None = None) -> tuple[list[dict], int]:
        emails = self.search(query)
        return (emails[:limit] if limit else emails), len(emails)

    def search(self, query: str) -> list[dict]:
        needle = query.lower()
        return [
            e for e in self.list_folder("inbox")
            if needle in f'{e["from"]}\n{e["subject"]}\n{e["body"]}'.lower()
        ]

    # ---- changing ---------------------------------------------------------
    def mark_read(self, email_id: str) -> dict:
        email = self._find(email_id)
        email["read"] = True
        self._log("mark_read", id=email_id)
        return copy.deepcopy(email)

    def move(self, email_id: str, folder: str) -> dict:
        email = self._find(email_id)
        if folder not in FOLDERS:
            raise UnknownFolder(folder)
        if folder == email["folder"]:
            return copy.deepcopy(email)
        del self._emails[email_id]
        moved = self._add(folder, email)                    # gets a new id
        for (owner_id, name) in [key for key in self._files if key[0] == email_id]:
            self._files[(moved["id"], name)] = self._files.pop((owner_id, name))
        self._log("move", old_id=email_id, id=moved["id"], folder=folder)
        return copy.deepcopy(moved)

    def save_draft(self, to, cc, bcc, subject, body) -> dict:
        draft = self._add("drafts", {"to": to, "cc": cc, "bcc": bcc,
                                     "subject": subject, "body": body, "read": True})
        self._log("save_draft", id=draft["id"])
        return copy.deepcopy(draft)

    def attachment(self, email_id: str, name: str) -> tuple[str, str, bytes]:
        """(name, content type, bytes) of one attachment. Seed emails carry no file content,
        so this test mailbox hands out a small placeholder for them."""
        email = self._find(email_id)
        for item in email["attachments"]:
            if item.get("name") == name:
                data = self._files.get((email_id, name))
                if data is None:
                    data = f"placeholder for {name} (in-memory test mailbox)\n".encode("utf-8")
                return name, item.get("type") or "application/octet-stream", data
        raise AttachmentNotFound(name)

    def send(self, to, cc, bcc, subject, body, attachments=()) -> dict:
        sent = self._add("sent", {"to": to, "cc": cc, "bcc": bcc,
                                  "subject": subject, "body": body, "read": True,
                                  "attachments": [{"name": n, "size": len(d), "type": t} for n, t, d in attachments]})
        for name, _, data in attachments:
            self._files[(sent["id"], name)] = bytes(data)
        self._log("send", id=sent["id"], to=sent["to"], cc=sent["cc"], bcc=sent["bcc"])
        return copy.deepcopy(sent)

    def send_draft(self, draft_id: str, expected_recipients: dict | None = None) -> dict:
        """Send a draft. With expected_recipients ({"to": [...], "cc": [...], "bcc": [...]}),
        refuse if the draft's recipients are no longer the ones the caller checked."""
        draft = self._find(draft_id)
        if draft["folder"] != "drafts":
            raise NotADraft(draft_id)
        if expected_recipients is not None and any(
                [a.lower() for a in draft[field]] != list(expected_recipients[field])
                for field in ("to", "cc", "bcc")):
            raise DraftChanged(draft_id)
        del self._emails[draft_id]
        sent = self._add("sent", {**draft, "date": _now()})
        self._log("send_draft", old_id=draft_id, id=sent["id"],
                  to=sent["to"], cc=sent["cc"], bcc=sent["bcc"])
        return copy.deepcopy(sent)
