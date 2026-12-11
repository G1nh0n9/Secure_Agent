"""Show which mailbox the agent will use (never the password):  python -m mail_tools.status"""
import os
import sys

from .account_store import identity
from .errors import InvalidMailSettings


def describe(environ=None, path=None) -> str:
    environ = os.environ if environ is None else environ
    if environ.get("MAIL_PROVIDER", "").strip().lower() == "memory":
        return "in-memory test mailbox (MAIL_PROVIDER=memory)"
    if environ.get("MAIL_PROVIDER", "").strip():
        return f"{environ['MAIL_PROVIDER'].strip().lower()} {environ.get('MAIL_USER', '').strip()} (environment)"
    saved = identity(path)
    return f"{saved[0]} {saved[1]} (saved login)" if saved else "in-memory test mailbox (no account connected)"


def run() -> None:
    try:
        print("mailbox:", describe())
    except InvalidMailSettings as error:
        sys.exit(f"mail_tools: {error}")


if __name__ == "__main__":
    run()
