"""Connect a mail account once, so later runs need no environment variables.

    python -m mail_tools.login

Asks for the provider, the address and the password (not shown while typed),
logs in to check them, and only then saves the account (see account_store.py).
The password is never taken from the command line, so it cannot end up in the
shell history. For Gmail the password is an app password, not the account's own.
"""
import getpass
import sys

from .account_store import CredentialStoreUnavailable, save, system_store
from .errors import InvalidMailSettings
from .imap_mailbox import PROVIDERS, MailAccount, login_problem

APP_PASSWORD_PAGE = "https://myaccount.google.com/apppasswords"
PROBLEMS = {
    "app_password_required": "Gmail wants an app password, not the account password. Create one at "
                             + APP_PASSWORD_PAGE + " (2-Step Verification must be on).",
    "rejected": "The mail server did not accept this address and password.",
    "unreachable": "The mail server could not be reached.",
}


def login(provider: str, user: str, password: str, path=None, store=None, check=login_problem) -> MailAccount:
    """Check the account against the server and save it. Raises InvalidMailSettings with a short reason."""
    provider = provider.strip().lower()
    if provider not in PROVIDERS:
        raise InvalidMailSettings("the provider must be one of: " + ", ".join(PROVIDERS))
    if provider == "gmail":
        password = password.replace(" ", "")
    account = MailAccount(user=user.strip(), password=password, **PROVIDERS[provider])
    store = store or system_store()                        # before the login: fail early if nothing can be saved
    problem = check(account)
    if problem:
        raise InvalidMailSettings(PROBLEMS[problem])
    save(provider, account.user, password, path, store)
    return account


def ask_provider(read) -> str:
    """Ask until the answer is a known mail service; this is not the account name."""
    while True:
        answer = read("Mail service [gmail]: ").strip().lower() or "gmail"
        if answer in PROVIDERS:
            return answer
        print(f"  '{answer}' is not a mail service. Type one of: {', '.join(PROVIDERS)} (or just press Enter).")


def ask_address(read) -> str:
    while True:
        answer = read("Your email address: ").strip()
        if "@" in answer and " " not in answer:
            return answer
        print("  Type the full address, for example someone@gmail.com.")


def run() -> None:
    if not sys.stdin.isatty():
        sys.exit("login needs a terminal: the password is typed, never passed as an argument")
    try:
        system_store()
        print("Mail service: " + " or ".join(PROVIDERS) + ". Press Enter for gmail.")
        provider = ask_provider(input)
        user = ask_address(input)
        hint = f" (create one at {APP_PASSWORD_PAGE})" if provider == "gmail" else ""
        password = getpass.getpass(f"{'App password' if provider == 'gmail' else 'Password'}{hint}: ")
        print("Checking the login...")
        account = login(provider, user, password)
    except CredentialStoreUnavailable as error:
        sys.exit(f"Nothing was saved: {error}.\nInstall it with `pip install keyring`, or set MAIL_PROVIDER and "
                 "MAIL_USER and type the password at each run.")
    except InvalidMailSettings as error:
        sys.exit(f"Nothing was saved: {error}")
    except (EOFError, KeyboardInterrupt):
        sys.exit("\nNothing was saved: the login was cancelled.")
    print(f"Connected and saved: {provider} {account.user}")
    print('The agent now uses this account: python -m mail_tools "List the emails in my inbox."')


if __name__ == "__main__":
    run()
