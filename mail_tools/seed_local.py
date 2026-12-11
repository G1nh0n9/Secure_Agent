"""Fill the LOCAL test mail server with the emails of seed_mailbox.json.

    MAIL_PROVIDER=greenmail MAIL_USER=... MAIL_PASSWORD=... python -m mail_tools.seed_local

This deletes every email of the account first. It refuses to run against any
mail server that is not on this machine, so it cannot empty a real account.
"""
import json
import sys

from .errors import InvalidMailSettings, MailServerError
from .imap_mailbox import ImapMailbox, account_from_env
from .mailbox import SEED_PATH


def run() -> None:
    try:
        account = account_from_env()
        if account is None:
            raise InvalidMailSettings("MAIL_PROVIDER is not set")
        mailbox = ImapMailbox(account)
        emails = json.loads(SEED_PATH.read_text(encoding="utf-8"))["emails"]
        mailbox.reset_and_seed(emails)
    except (InvalidMailSettings, MailServerError) as error:
        sys.exit(f"seed_local cannot run: {type(error).__name__}: {error}")
    print(f"loaded {len(emails)} emails into the local test server")


if __name__ == "__main__":
    run()
