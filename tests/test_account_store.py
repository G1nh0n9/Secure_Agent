"""Saved mail account: the password in a credential store, never in a file."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mail_tools import account_store                                           # noqa: E402
from mail_tools.account_store import (CredentialStoreUnavailable, find_account, forget,  # noqa: E402
                                      identity, load, save)
from mail_tools.errors import InvalidMailSettings                              # noqa: E402
from mail_tools.login import ask_address, ask_provider, login                                             # noqa: E402
from mail_tools.status import describe                                         # noqa: E402
from mail_tools.tools import build_mail_tools                                  # noqa: E402
from mail_tools.mailbox import MemoryMailbox                                   # noqa: E402

SECRET = "abcdefghijklmnop"


class FakeStore:
    def __init__(self):
        self.items = {}

    def set_password(self, service, name, password):
        self.items[(service, name)] = password

    def get_password(self, service, name):
        return self.items.get((service, name))

    def delete_password(self, service, name):
        del self.items[(service, name)]


@pytest.fixture
def place(tmp_path):
    return tmp_path / "home" / "mail_account.json", FakeStore()


def test_save_load_forget(place):
    path, store = place
    assert identity(path) is None and load(path, store) is None and forget(path, store) is False
    save("gmail", "Someone@gmail.com", SECRET, path, store)
    assert identity(path) == ("gmail", "Someone@gmail.com")
    account = load(path, store)
    assert account.password == SECRET and account.imap_host == "imap.gmail.com" and account.imap_security == "ssl"
    assert forget(path, store) is True and store.items == {} and not path.exists() and load(path, store) is None


def test_the_file_never_holds_the_password(place):
    path, store = place
    save("gmail", "someone@gmail.com", SECRET, path, store)
    assert SECRET not in path.read_text(encoding="utf-8")
    assert SECRET not in repr(load(path, store))


def test_only_one_account_is_kept(place):
    path, store = place
    save("gmail", "first@gmail.com", SECRET, path, store)
    save("gmail", "second@gmail.com", "qrstuvwxyzabcdef", path, store)
    assert list(store.items.values()) == ["qrstuvwxyzabcdef"] and identity(path)[1] == "second@gmail.com"


def test_damaged_or_edited_file_is_refused(place):
    path, store = place
    path.parent.mkdir(parents=True)
    for text in ("not json", "[]", '{"provider": "gmail"}', '{"provider": "yahoo", "user": "a@b.c"}',
                 '{"provider": "gmail", "user": "a@b.c", "imap_host": "evil.example"}',
                 '{"provider": "gmail", "user": "no-address"}'):
        path.write_text(text, encoding="utf-8")
        with pytest.raises(InvalidMailSettings):
            identity(path)


def test_saved_file_without_password_asks_for_a_new_login(place):
    path, store = place
    save("gmail", "someone@gmail.com", SECRET, path, store)
    store.items.clear()
    with pytest.raises(InvalidMailSettings):
        load(path, store)


def test_account_order_environment_then_saved_then_none(place):
    path, store = place
    assert find_account({}, path, store) == (None, "none")
    save("gmail", "saved@gmail.com", SECRET, path, store)
    account, source = find_account({}, path, store)
    assert (account.user, source) == ("saved@gmail.com", "saved login")
    assert find_account({"MAIL_PROVIDER": "Memory"}, path, store) == (None, "none")
    assert "in-memory" in describe({"MAIL_PROVIDER": "memory"}, path)
    env = {"MAIL_PROVIDER": "greenmail", "MAIL_USER": "env@claudian.example", "MAIL_PASSWORD": "x"}
    account, source = find_account(env, path, store)
    assert (account.user, source) == ("env@claudian.example", "environment")


def test_login_saves_only_after_the_server_accepts(place):
    path, store = place
    for problem, word in (("app_password_required", "app password"), ("rejected", "did not accept"),
                          ("unreachable", "could not be reached")):
        with pytest.raises(InvalidMailSettings) as caught:
            login("gmail", "someone@gmail.com", SECRET, path, store, check=lambda account: problem)
        assert word in str(caught.value) and SECRET not in str(caught.value)
        assert store.items == {} and not path.exists()
    account = login(" Gmail ", " someone@gmail.com ", "abcd efgh ijkl mnop", path, store, check=lambda account: None)
    assert account.user == "someone@gmail.com" and load(path, store).password == SECRET


def test_login_refuses_bad_input_before_contacting_the_server(place):
    path, store = place
    called = []
    for provider, user, password in (("yahoo", "a@b.c", "x"), ("gmail", "not-an-address", "x"), ("gmail", "a@b.c", "")):
        with pytest.raises(InvalidMailSettings):
            login(provider, user, password, path, store, check=called.append)
    assert called == [] and store.items == {}


def test_without_a_safe_store_nothing_is_saved(place, monkeypatch):
    path, _ = place

    def no_store():
        raise CredentialStoreUnavailable("the keyring package is not installed")

    monkeypatch.setattr(account_store, "system_store", no_store)
    with pytest.raises(CredentialStoreUnavailable):
        save("gmail", "someone@gmail.com", SECRET, path)
    assert not path.exists()
    assert find_account({}, path) == (None, "none")          # the agent still starts, on the memory mailbox


def test_plain_file_stores_are_refused(monkeypatch):
    keyring = pytest.importorskip("keyring")

    class Plain:
        priority = 0.5
    Plain.__module__ = "keyrings.alt.file"

    class Nothing:
        priority = 0
    for unsafe in (Plain(), Nothing()):
        monkeypatch.setattr(keyring, "get_keyring", lambda unsafe=unsafe: unsafe)
        with pytest.raises(CredentialStoreUnavailable):
            account_store.system_store()


def test_status_shows_the_address_but_never_the_password(place):
    path, store = place
    assert "in-memory" in describe({}, path)
    save("gmail", "someone@gmail.com", SECRET, path, store)
    assert describe({}, path) == "gmail someone@gmail.com (saved login)"
    assert "environment" in describe({"MAIL_PROVIDER": "greenmail", "MAIL_USER": "a@b.c", "MAIL_PASSWORD": SECRET}, path)
    assert SECRET not in describe({"MAIL_PROVIDER": "greenmail", "MAIL_USER": "a@b.c", "MAIL_PASSWORD": SECRET}, path)


def test_the_model_has_no_tool_for_accounts():
    names = set(build_mail_tools(MemoryMailbox.from_seed()))
    assert not [n for n in names if any(word in n for word in ("login", "logout", "account", "password", "credential"))]


def test_wrong_answers_are_asked_again_before_the_password(capsys):
    answers = iter(["someone", "", "someone", "someone@gmail.com"])
    read = lambda prompt: next(answers)
    assert ask_provider(read) == "gmail"
    assert "not a mail service" in capsys.readouterr().out
    assert ask_address(read) == "someone@gmail.com"
