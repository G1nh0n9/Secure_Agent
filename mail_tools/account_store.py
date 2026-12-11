"""Where a mail account is kept between runs, after `python -m mail_tools.login`.

  * the password goes into the operating system's credential store (Windows
    Credential Manager, macOS Keychain, Secret Service on Linux) through the
    optional `keyring` package; it is never written to a file by this module;
  * the provider name and the address, which are not secret, go into a small
    file in the user's home folder, outside the repository.

The model has no tool that reaches this module: an account is connected by a
person at a terminal, before the agent starts.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from .errors import InvalidMailSettings
from .imap_mailbox import PROVIDERS, MailAccount, account_from_env

SERVICE = "secure-agent-mail-tools"
ACCOUNT_PATH = Path.home() / ".secure_agent" / "mail_account.json"


class CredentialStoreUnavailable(RuntimeError):
    """No safe place to keep a password on this machine."""


def system_store():
    """The operating system's credential store, or CredentialStoreUnavailable.

    Stores that keep the password in a plain file (the `keyrings.alt` family) and
    the placeholder that stores nothing are refused.
    """
    try:
        import keyring
    except ImportError:
        raise CredentialStoreUnavailable("the keyring package is not installed") from None
    store = keyring.get_keyring()
    if store.priority <= 0 or type(store).__module__.startswith("keyrings.alt"):
        raise CredentialStoreUnavailable("no operating system credential store was found")
    return store


def _key(provider: str, user: str) -> str:
    return f"{provider}:{user.lower()}"


def identity(path=None) -> tuple[str, str] | None:
    """(provider, address) of the saved account, or None. Never the password."""
    path = Path(path or ACCOUNT_PATH)
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        provider, user = data["provider"], data["user"]
    except (OSError, ValueError, KeyError, TypeError):
        raise InvalidMailSettings("the saved account file is damaged; run the login again") from None
    if set(data) != {"provider", "user"} or provider not in PROVIDERS or not isinstance(user, str) or "@" not in user:
        raise InvalidMailSettings("the saved account file is damaged; run the login again")
    return provider, user


def save(provider: str, user: str, password: str, path=None, store=None) -> None:
    """Keep the account. The password is checked by the caller before this is called."""
    account = MailAccount(user=user, password=password, **PROVIDERS[provider])   # validates the settings
    store = store or system_store()
    forget(path, store)                                    # one saved account at a time
    store.set_password(SERVICE, _key(provider, account.user), password)
    path = Path(path or ACCOUNT_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"provider": provider, "user": account.user}), encoding="utf-8")


def load(path=None, store=None) -> MailAccount | None:
    """The saved account with its password, or None when nothing is saved."""
    saved = identity(path)
    if saved is None:
        return None
    provider, user = saved
    try:
        password = (store or system_store()).get_password(SERVICE, _key(provider, user))
    except CredentialStoreUnavailable:
        password = None
    if not password:
        raise InvalidMailSettings("the saved account has no password in the credential store; run the login again")
    return MailAccount(user=user, password=password, **PROVIDERS[provider])


def forget(path=None, store=None) -> bool:
    """Remove the saved account and its password. True if there was one."""
    path = Path(path or ACCOUNT_PATH)
    try:
        saved = identity(path)
    except InvalidMailSettings:
        saved = None
    if saved:
        try:
            (store or system_store()).delete_password(SERVICE, _key(*saved))
        except Exception:                                  # already gone, or no store: nothing left to remove
            pass
    existed = path.exists()
    if existed:
        path.unlink()
    return existed


def find_account(environ=None, path=None, store=None) -> tuple[MailAccount | None, str]:
    """The account for this run and where it came from.

    Order: the environment variables, else the saved account, else none
    (the caller then uses the in-memory mailbox). MAIL_PROVIDER=memory asks for the
    in-memory mailbox even when a login is saved.
    """
    environ = os.environ if environ is None else environ
    if environ.get("MAIL_PROVIDER", "").strip().lower() == "memory":
        return None, "none"
    account = account_from_env(environ)
    if account is not None:
        return account, "environment"
    account = load(path, store)
    return account, "saved login" if account else "none"
