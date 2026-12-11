"""Remove the saved mail account:  python -m mail_tools.logout"""
from .account_store import forget


def run() -> None:
    if forget():
        print("The saved account and its password were removed from this computer.")
        print("A Gmail app password stays valid until you delete it at https://myaccount.google.com/apppasswords")
    else:
        print("No account was saved.")


if __name__ == "__main__":
    run()
