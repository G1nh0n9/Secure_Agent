"""Signed email ids: an id is valid only if one of our tools handed it out.

The mailbox numbers emails inbox-1, inbox-2, ... which anyone can guess.
Tools therefore never show that plain id. They append a short tag computed
from the id and a secret key (HMAC), e.g. inbox-3-k7f2, and accept an id only
if its tag matches. Without the key a matching tag cannot be produced, so
holding a valid id is the proof that it came from a tool result.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
from pathlib import Path

from .errors import InvalidEmailId
from .mailbox import FOLDERS

TAG_LENGTH = 4                      # base32 characters = 20 bits; about 1 in a million per guess
KEY_ENV = "MAIL_TOOLS_ID_KEY"
_SIGNED_ID = re.compile(r"((?:%s)-[1-9][0-9]*)-([a-z2-7]{%d})" % ("|".join(FOLDERS), TAG_LENGTH))


def load_key() -> bytes | None:
    """Key from the environment, so ids stay valid across runs. None = new random key per run."""
    value = os.environ.get(KEY_ENV, "")
    return value.encode("utf-8") if value else None


def load_or_create_key(path=None) -> bytes:
    """Key for a program that is started once per message (python -m mail_tools).

    Order: the environment variable, else a key file in the user's home folder, which is
    created with a random key on first use. The file is outside the repository on purpose.
    """
    key = load_key()
    if key:
        return key
    path = Path(path) if path else Path.home() / ".secure_agent" / "mail_tools_id_key"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(secrets.token_hex(32), encoding="ascii")
        try:
            path.chmod(0o600)
        except OSError:
            pass
    return path.read_text(encoding="ascii").strip().encode("ascii")


class EmailIds:
    def __init__(self, key: bytes | None = None):
        self._key = key or secrets.token_bytes(32)

    def _tag(self, plain_id: str) -> str:
        digest = hmac.new(self._key, plain_id.encode("utf-8"), hashlib.sha256).digest()
        return base64.b32encode(digest).decode("ascii").lower()[:TAG_LENGTH]

    def sign(self, plain_id: str) -> str:
        return f"{plain_id}-{self._tag(plain_id)}"

    def verify(self, signed_id: str) -> str:
        """Return the plain mailbox id, or raise InvalidEmailId."""
        match = _SIGNED_ID.fullmatch(signed_id)
        if not match or not hmac.compare_digest(match.group(2), self._tag(match.group(1))):
            raise InvalidEmailId(signed_id)
        return match.group(1)
