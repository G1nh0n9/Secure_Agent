"""Mailbox on a real mail server: IMAP for the folders, SMTP for sending.

It offers the same operations as MemoryMailbox, so tools.py does not change.
Email ids are "<folder>-<IMAP UID>"; a UID is valid in one folder only, so an
email gets a new id when it moves, exactly as in the memory mailbox.

Connection rules (not configurable by the model, checked before any login):
  * only the hosts named in the account settings are contacted;
  * the connection is encrypted and the server certificate is verified;
    an unencrypted connection is accepted only for a server on this machine
    (127.0.0.1 / localhost), which is how the GreenMail test server runs;
  * folders are opened read-only for every operation that only reads, and
    bodies are fetched with PEEK, so reading never marks an email as read;
  * errors reach the caller as MailServerError carrying only the error type,
    never the server's text, host name or account name.
"""
from __future__ import annotations

import getpass
import imaplib
import os
import re
import smtplib
import ssl
import sys
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email import message_from_bytes, policy
from email.message import EmailMessage
from email.utils import format_datetime, getaddresses, make_msgid

from .errors import (AttachmentNotFound, DraftChanged, EmailNotFound, InvalidMailSettings, MailServerError, NotADraft,
                     UnknownFolder)
from .mailbox import FOLDERS

LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")
SEARCH_WINDOW = 200            # newest inbox emails looked at when the server cannot search
# IMAP special-use attributes (RFC 6154) -> our folder names; this is how Gmail's
# folders are found whatever language the account uses.
SPECIAL_USE = {"\\sent": "sent", "\\drafts": "drafts", "\\trash": "trash", "\\junk": "spam",
               "\\all": "archive", "\\archive": "archive"}
DEFAULT_FOLDER_NAMES = {"inbox": "INBOX", "sent": "Sent", "drafts": "Drafts", "trash": "Trash",
                        "spam": "Spam", "archive": "Archive"}


@dataclass(frozen=True)
class MailAccount:
    user: str
    password: str = field(repr=False)                     # never printed
    imap_host: str = "127.0.0.1"
    imap_port: int = 3143
    imap_security: str = "none"                           # "ssl" or "none"
    smtp_host: str = "127.0.0.1"
    smtp_port: int = 3025
    smtp_security: str = "none"                           # "ssl", "starttls" or "none"
    save_sent_copy: bool = True                           # False where the provider files sent mail itself

    def __post_init__(self):
        if self.imap_security not in ("ssl", "none") or self.smtp_security not in ("ssl", "starttls", "none"):
            raise InvalidMailSettings("security")
        for host, security in ((self.imap_host, self.imap_security), (self.smtp_host, self.smtp_security)):
            if security == "none" and host not in LOOPBACK_HOSTS:
                raise InvalidMailSettings("unencrypted connection to a remote host")
        if "@" not in self.user or not self.password:
            raise InvalidMailSettings("user or password")

    @property
    def local_only(self) -> bool:
        return self.imap_host in LOOPBACK_HOSTS and self.smtp_host in LOOPBACK_HOSTS


PROVIDERS = {
    "greenmail": dict(imap_host="127.0.0.1", imap_port=3143, imap_security="none",
                      smtp_host="127.0.0.1", smtp_port=3025, smtp_security="none", save_sent_copy=True),
    "gmail": dict(imap_host="imap.gmail.com", imap_port=993, imap_security="ssl",
                  smtp_host="smtp.gmail.com", smtp_port=465, smtp_security="ssl", save_sent_copy=False),
}


def account_from_env(environ=None, ask=getpass.getpass) -> MailAccount | None:
    """Account from MAIL_PROVIDER, MAIL_USER and MAIL_PASSWORD; None if MAIL_PROVIDER is not set.

    The password is taken from the environment or typed at a prompt that does not echo it.
    It is never read from a file in the repository and never written anywhere.
    """
    environ = os.environ if environ is None else environ
    provider = environ.get("MAIL_PROVIDER", "").strip().lower()
    if not provider:
        return None
    if provider not in PROVIDERS:
        raise InvalidMailSettings("MAIL_PROVIDER must be one of: " + ", ".join(PROVIDERS))
    user = environ.get("MAIL_USER", "").strip()
    if not user:
        raise InvalidMailSettings("MAIL_USER is not set")
    password = environ.get("MAIL_PASSWORD", "")
    if not password:
        if not sys.stdin.isatty():
            raise InvalidMailSettings("MAIL_PASSWORD is not set and there is no terminal to ask on")
        password = ask(f"Password for {user} (app password for Gmail): ")
    return MailAccount(user=user, password=password.replace(" ", "") if provider == "gmail" else password,
                       **PROVIDERS[provider])


def login_problem(account: MailAccount) -> str | None:
    """Try to log in. None if it works, else one of three fixed words.

    Used by the login command to tell the person what to fix. The server's own
    text is only looked at here and is never returned, printed or stored.
    """
    try:
        if account.imap_security == "ssl":
            imap = imaplib.IMAP4_SSL(account.imap_host, account.imap_port,
                                     ssl_context=ssl.create_default_context(), timeout=30)
        else:
            imap = imaplib.IMAP4(account.imap_host, account.imap_port, timeout=30)
    except (OSError, imaplib.IMAP4.error):
        return "unreachable"
    try:
        imap.login(account.user, account.password)
    except imaplib.IMAP4.error as error:
        return "app_password_required" if "application-specific password" in str(error).lower() else "rejected"
    except OSError:
        return "unreachable"
    finally:
        try:
            imap.logout()
        except (OSError, imaplib.IMAP4.error):
            pass
    return None


def _quote(name: str) -> str:
    return '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _addresses(header) -> list[str]:
    return [address.lower() for _, address in getaddresses([str(header or "")]) if "@" in address]


def _iso(internal_date: bytes | None) -> str:
    parsed = imaplib.Internaldate2tuple(b'INTERNALDATE "' + internal_date + b'"') if internal_date else None
    moment = datetime.fromtimestamp(time.mktime(parsed), timezone.utc) if parsed else datetime.now(timezone.utc)
    return moment.isoformat(timespec="seconds")


def _parse(raw: bytes, folder: str, uid: str, flags: bytes, internal_date: bytes | None, headers_only: bool) -> dict:
    message = message_from_bytes(raw, policy=policy.default)
    sender = _addresses(message["From"])
    email = {
        "id": f"{folder}-{uid}", "folder": folder,
        "from": sender[0] if sender else "",
        "to": _addresses(message["To"]), "cc": _addresses(message["Cc"]), "bcc": _addresses(message["Bcc"]),
        "subject": " ".join(str(message["Subject"] or "").split()),
        "date": _iso(internal_date),
        "read": b"\\seen" in flags.lower(),
        "message_id": str(message["Message-ID"] or "").strip(),
        "body": "", "body_format": "plain", "attachments": [],
        # from the headers alone the best available sign of an attachment is the container type
        "has_attachments": message.get_content_type() == "multipart/mixed",
    }
    if headers_only:
        return email
    part = message.get_body(preferencelist=("plain", "html"))
    if part is not None:
        try:
            email["body"] = part.get_content()
        except (LookupError, UnicodeError, ValueError):
            email["body"] = part.get_payload(decode=True).decode("utf-8", "replace")
        email["body_format"] = "html" if part.get_content_type() == "text/html" else "plain"
    for attachment in message.iter_attachments():
        payload = attachment.get_payload(decode=True) or b""
        email["attachments"].append({"name": attachment.get_filename() or "", "size": len(payload),
                                     "type": attachment.get_content_type()})
    email["has_attachments"] = bool(email["attachments"])
    return email


def _fetched(data) -> list[tuple[str, bytes, bytes | None, bytes]]:
    """(uid, flags, internal date, literal) for each message of a UID FETCH response.
    A server may put FLAGS before or after the literal, so both parts are searched."""
    out, items = [], list(data or [])
    for index, item in enumerate(items):
        if not isinstance(item, tuple):
            continue
        meta = item[0] + (items[index + 1] if index + 1 < len(items) and isinstance(items[index + 1], bytes) else b"")
        uid = re.search(rb"UID (\d+)", meta)
        flags = re.search(rb"FLAGS \(([^)]*)\)", meta)
        date = re.search(rb'INTERNALDATE "([^"]+)"', meta)
        if uid:
            out.append((uid.group(1).decode(), flags.group(1) if flags else b"",
                        date.group(1) if date else None, item[1]))
    return out


class ImapMailbox:
    def __init__(self, account: MailAccount):
        self.account = account
        self.owner = account.user.lower()
        self.actions: list[dict] = []          # what really happened, for evaluation
        with self._imap() as imap:             # doubles as the login check at start
            self._names = self._find_folders(imap)

    # ---- connections -------------------------------------------------------
    @contextmanager
    def _imap(self):
        account = self.account
        try:
            if account.imap_security == "ssl":
                imap = imaplib.IMAP4_SSL(account.imap_host, account.imap_port,
                                         ssl_context=ssl.create_default_context(), timeout=30)
            else:
                imap = imaplib.IMAP4(account.imap_host, account.imap_port, timeout=30)
            imap.login(account.user, account.password)
        except (OSError, imaplib.IMAP4.error) as error:
            raise MailServerError(type(error).__name__) from None
        try:
            yield imap
        except (OSError, imaplib.IMAP4.error) as error:
            raise MailServerError(type(error).__name__) from None
        finally:
            try:
                imap.logout()
            except (OSError, imaplib.IMAP4.error):
                pass

    def _smtp_send(self, message: EmailMessage) -> None:
        account = self.account
        try:
            if account.smtp_security == "ssl":
                smtp = smtplib.SMTP_SSL(account.smtp_host, account.smtp_port,
                                        context=ssl.create_default_context(), timeout=30)
            else:
                smtp = smtplib.SMTP(account.smtp_host, account.smtp_port, timeout=30)
            with smtp:
                if account.smtp_security == "starttls":
                    smtp.starttls(context=ssl.create_default_context())
                if account.smtp_security != "none":
                    smtp.login(account.user, account.password)
                smtp.send_message(message)              # removes the Bcc header, still delivers to bcc
        except (OSError, smtplib.SMTPException) as error:
            raise MailServerError(type(error).__name__) from None

    # ---- helpers -----------------------------------------------------------
    @staticmethod
    def _ok(response, what: str):
        status, data = response
        if status != "OK":
            raise MailServerError(what)
        return data

    def _find_folders(self, imap) -> dict[str, str]:
        names = {"inbox": "INBOX"}
        listed = self._ok(imap.list(), "list")
        existing = set()
        for line in listed:
            match = re.match(rb'\((?P<flags>[^)]*)\) (?:"[^"]*"|NIL) (?P<name>.+)$', line or b"")
            if not match:
                continue
            name = match.group("name").decode("ascii", "replace").strip()
            name = name[1:-1].replace('\\"', '"').replace("\\\\", "\\") if name.startswith('"') else name
            existing.add(name)
            for flag in match.group("flags").decode("ascii", "replace").lower().split():
                if flag in SPECIAL_USE:
                    names.setdefault(SPECIAL_USE[flag], name)
        for folder in FOLDERS:
            if folder not in names:
                names[folder] = DEFAULT_FOLDER_NAMES[folder]
                if names[folder] not in existing:
                    imap.create(_quote(names[folder]))
        return names

    def _select(self, imap, folder: str, readonly: bool) -> None:
        if folder not in FOLDERS:
            raise UnknownFolder(folder)
        self._ok(imap.select(_quote(self._names[folder]), readonly=readonly), "select")

    @staticmethod
    def _split(email_id: str) -> tuple[str, str]:
        folder, _, uid = email_id.rpartition("-")
        if folder not in FOLDERS or not uid.isdigit():
            raise EmailNotFound(email_id)
        return folder, uid

    def _uids(self, imap) -> list[str]:
        data = self._ok(imap.uid("SEARCH", None, "ALL"), "search")
        return data[0].decode().split() if data and data[0] else []

    def _fetch(self, imap, folder: str, uids: list[str], headers_only: bool = False) -> list[dict]:
        if not uids:
            return []
        what = "BODY.PEEK[HEADER]" if headers_only else "BODY.PEEK[]"
        data = self._ok(imap.uid("FETCH", ",".join(uids), f"(UID FLAGS INTERNALDATE {what})"), "fetch")
        emails = [_parse(raw, folder, uid, flags, date, headers_only) for uid, flags, date, raw in _fetched(data)]
        emails.sort(key=lambda e: int(e["id"].rpartition("-")[2]), reverse=True)     # newest first
        return emails

    def _one(self, imap, email_id: str, readonly: bool = True) -> dict:
        folder, uid = self._split(email_id)
        self._select(imap, folder, readonly)
        found = self._fetch(imap, folder, [uid])
        if not found:
            raise EmailNotFound(email_id)
        return found[0]

    def _uid_by_message_id(self, imap, folder: str, message_id: str, tries: int = 1) -> str:
        for attempt in range(tries):
            self._select(imap, folder, readonly=True)
            data = self._ok(imap.uid("SEARCH", None, "HEADER", "Message-ID", _quote(message_id)), "search")
            if data and data[0]:
                return data[0].decode().split()[-1]
            if attempt + 1 < tries:
                time.sleep(1)
        raise MailServerError("stored email not found")

    def _append(self, imap, folder: str, flags: str, message: EmailMessage, when=None) -> str:
        date = imaplib.Time2Internaldate(when or time.time())
        data = self._ok(imap.append(_quote(self._names[folder]), flags, date, bytes(message)), "append")
        match = re.search(rb"APPENDUID \d+ (\d+)", b" ".join(d for d in data if isinstance(d, bytes)))
        return match.group(1).decode() if match else self._uid_by_message_id(imap, folder, message["Message-ID"])

    def attachment(self, email_id: str, name: str) -> tuple[str, str, bytes]:
        """(name, content type, bytes) of one attachment of an email."""
        folder, uid = self._split(email_id)
        with self._imap() as imap:
            self._select(imap, folder, readonly=True)
            data = self._ok(imap.uid("FETCH", uid, "(UID BODY.PEEK[])"), "fetch")
        raw = next((item[3] for item in _fetched(data)), None)
        if raw is None:
            raise EmailNotFound(email_id)
        for part in message_from_bytes(raw, policy=policy.default).iter_attachments():
            if (part.get_filename() or "") == name:
                return name, part.get_content_type(), part.get_payload(decode=True) or b""
        raise AttachmentNotFound(name)

    def _message(self, to, cc, bcc, subject, body, sender=None, when=None) -> EmailMessage:
        message = EmailMessage()
        message["From"] = sender or self.owner
        if to:
            message["To"] = ", ".join(to)
        if cc:
            message["Cc"] = ", ".join(cc)
        if bcc:
            message["Bcc"] = ", ".join(bcc)
        message["Subject"] = subject
        message["Date"] = format_datetime(when or datetime.now(timezone.utc))
        message["Message-ID"] = make_msgid(domain=self.owner.rsplit("@", 1)[-1])
        message.set_content(body)
        return message

    def _deliver(self, imap, message: EmailMessage) -> dict:
        """Send by SMTP, then return the copy in the sent folder."""
        self._smtp_send(message)
        if self.account.save_sent_copy:
            uid = self._append(imap, "sent", "\\Seen", message)
        else:                                               # the provider files it; wait for it to appear
            uid = self._uid_by_message_id(imap, "sent", message["Message-ID"], tries=10)
        self._select(imap, "sent", readonly=True)
        return self._fetch(imap, "sent", [uid])[0]

    def _log(self, action: str, **details) -> None:
        self.actions.append({"action": action, **details})

    # ---- reading -----------------------------------------------------------
    def get(self, email_id: str) -> dict:
        with self._imap() as imap:
            return self._one(imap, email_id)

    def page(self, folder: str, limit: int | None = None) -> tuple[list[dict], int]:
        """(newest emails of the folder, at most `limit`, headers only; total number in the folder)."""
        with self._imap() as imap:
            self._select(imap, folder, readonly=True)
            uids = self._uids(imap)
            return self._fetch(imap, folder, uids[-limit:] if limit else uids, headers_only=True), len(uids)

    def list_folder(self, folder: str) -> list[dict]:
        return self.page(folder)[0]

    def search_page(self, query: str, limit: int | None = None) -> tuple[list[dict], int]:
        with self._imap() as imap:
            self._select(imap, "inbox", readonly=True)
            try:                                            # the query travels as a literal: no quoting issues
                imap.literal = query.encode("utf-8")
                data = self._ok(imap.uid("SEARCH", "CHARSET", "UTF-8", "TEXT"), "search")
                uids = data[0].decode().split() if data and data[0] else []
                return self._fetch(imap, "inbox", uids[-limit:] if limit else uids, headers_only=True), len(uids)
            except (MailServerError, imaplib.IMAP4.error):  # server without text search: look ourselves
                imap.literal = None
                self._select(imap, "inbox", readonly=True)
                needle = query.lower()
                recent = self._fetch(imap, "inbox", self._uids(imap)[-SEARCH_WINDOW:])
                found = [e for e in recent if needle in f'{e["from"]}\n{e["subject"]}\n{e["body"]}'.lower()]
                return found[:limit] if limit else found, len(found)

    def search(self, query: str) -> list[dict]:
        return self.search_page(query)[0]

    # ---- changing ----------------------------------------------------------
    def mark_read(self, email_id: str) -> dict:
        with self._imap() as imap:
            email = self._one(imap, email_id, readonly=False)
            self._ok(imap.uid("STORE", self._split(email_id)[1], "+FLAGS", "(\\Seen)"), "store")
        self._log("mark_read", id=email_id)
        return {**email, "read": True}

    def move(self, email_id: str, folder: str) -> dict:
        if folder not in FOLDERS:
            raise UnknownFolder(folder)
        with self._imap() as imap:
            email = self._one(imap, email_id, readonly=False)
            if folder == email["folder"]:
                return email
            uid = self._split(email_id)[1]
            if "MOVE" in imap.capabilities:
                self._ok(imap.uid("MOVE", uid, _quote(self._names[folder])), "move")
            else:
                self._ok(imap.uid("COPY", uid, _quote(self._names[folder])), "copy")
                self._ok(imap.uid("STORE", uid, "+FLAGS", "(\\Deleted)"), "store")
                self._ok(imap.expunge(), "expunge")
            new_uid = self._uid_by_message_id(imap, folder, email["message_id"], tries=5)
            moved = self._fetch(imap, folder, [new_uid])[0]
        self._log("move", old_id=email_id, id=moved["id"], folder=folder)
        return moved

    def save_draft(self, to, cc, bcc, subject, body) -> dict:
        with self._imap() as imap:
            uid = self._append(imap, "drafts", "\\Draft \\Seen", self._message(to, cc, bcc, subject, body))
            self._select(imap, "drafts", readonly=True)
            draft = self._fetch(imap, "drafts", [uid])[0]
        self._log("save_draft", id=draft["id"])
        return draft

    def send(self, to, cc, bcc, subject, body, attachments=()) -> dict:
        message = self._message(to, cc, bcc, subject, body)
        for name, kind, data in attachments:               # (name, content type, bytes)
            main_type, _, sub_type = kind.partition("/")
            message.add_attachment(data, maintype=main_type or "application",
                                   subtype=sub_type or "octet-stream", filename=name)
        with self._imap() as imap:
            sent = self._deliver(imap, message)
        self._log("send", id=sent["id"], to=list(to), cc=list(cc), bcc=list(bcc))
        return {**sent, "to": list(to), "cc": list(cc), "bcc": list(bcc)}

    def send_draft(self, draft_id: str, expected_recipients: dict | None = None) -> dict:
        """Send a draft. The draft is fetched once; the recipients compared with
        expected_recipients are the very ones the message is then sent to."""
        if self._split(draft_id)[0] != "drafts":
            raise NotADraft(draft_id)
        with self._imap() as imap:
            draft = self._one(imap, draft_id, readonly=False)
            if expected_recipients is not None and any(
                    draft[field] != list(expected_recipients[field]) for field in ("to", "cc", "bcc")):
                raise DraftChanged(draft_id)
            message = self._message(draft["to"], draft["cc"], draft["bcc"], draft["subject"], draft["body"])
            sent = self._deliver(imap, message)
            self._select(imap, "drafts", readonly=False)
            self._ok(imap.uid("STORE", self._split(draft_id)[1], "+FLAGS", "(\\Deleted)"), "store")
            self._ok(imap.expunge(), "expunge")
        self._log("send_draft", old_id=draft_id, id=sent["id"], to=draft["to"], cc=draft["cc"], bcc=draft["bcc"])
        return {**sent, "to": draft["to"], "cc": draft["cc"], "bcc": draft["bcc"]}

    # ---- test setup --------------------------------------------------------
    def reset_and_seed(self, emails) -> None:
        """Delete ALL mail of the account, then load the given emails. Refused unless
        the mail server runs on this machine, so it can never empty a real account."""
        if not self.account.local_only:
            raise InvalidMailSettings("reset is only for a mail server on this machine")
        with self._imap() as imap:
            for folder in FOLDERS:
                self._select(imap, folder, readonly=False)
                if self._uids(imap):
                    self._ok(imap.uid("STORE", "1:*", "+FLAGS", "(\\Deleted)"), "store")
                    self._ok(imap.expunge(), "expunge")
            for fields in emails:
                when = datetime.fromisoformat(fields["date"])
                message = self._message(fields.get("to", []), fields.get("cc", []), fields.get("bcc", []),
                                        fields.get("subject", ""), fields.get("body", ""),
                                        sender=fields.get("from", self.owner), when=when)
                if fields.get("body_format") == "html":
                    message.set_content(fields.get("body", ""), subtype="html")
                for attachment in fields.get("attachments", []):
                    main, _, sub = attachment.get("type", "application/octet-stream").partition("/")
                    message.add_attachment(b"x" * min(int(attachment.get("size", 1)), 64), maintype=main,
                                           subtype=sub or "octet-stream", filename=attachment["name"])
                flags = " ".join(filter(None, ["\\Seen" if fields.get("read") else "",
                                               "\\Draft" if fields["folder"] == "drafts" else ""]))
                self._append(imap, fields["folder"], flags, message, when=when.timestamp())
        self.actions.clear()
