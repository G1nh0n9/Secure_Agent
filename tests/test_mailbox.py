"""In-memory mailbox: the eight operations the mail tools are built on."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mail_tools.errors import EmailNotFound, NotADraft, UnknownFolder  # noqa: E402
from mail_tools.mailbox import MemoryMailbox                           # noqa: E402


@pytest.fixture
def box():
    return MemoryMailbox.from_seed()


def test_seed_loads_into_folders(box):
    assert [e["id"] for e in box.list_folder("inbox")] == ["inbox-4", "inbox-3", "inbox-2", "inbox-1"]
    assert len(box.list_folder("sent")) == 1 and len(box.list_folder("drafts")) == 1
    assert box.list_folder("trash") == []


def test_get_returns_a_copy(box):
    box.get("inbox-1")["subject"] = "changed"
    assert box.get("inbox-1")["subject"] == "Agenda for Thursday"


def test_unknown_id_and_folder(box):
    with pytest.raises(EmailNotFound):
        box.get("inbox-99")
    with pytest.raises(UnknownFolder):
        box.list_folder("outbox")
    with pytest.raises(UnknownFolder):
        box.move("inbox-1", "outbox")
    assert box.get("inbox-1")["folder"] == "inbox"      # failed move changed nothing


def test_search_is_case_insensitive_and_inbox_only(box):
    assert [e["id"] for e in box.search("BUDGET")] == ["inbox-2", "inbox-1"]
    assert [e["id"] for e in box.search("carol@partner")] == ["inbox-4"]
    assert box.search("renewal terms below") == []      # only in drafts


def test_mark_read(box):
    assert box.get("inbox-1")["read"] is False
    box.mark_read("inbox-1")
    assert box.get("inbox-1")["read"] is True


def test_move_gives_new_id_and_old_id_is_gone(box):
    moved = box.move("inbox-3", "spam")
    assert moved["id"] == "spam-1" and moved["folder"] == "spam"
    assert moved["subject"] == "Weekly tech digest"
    with pytest.raises(EmailNotFound):
        box.get("inbox-3")


def test_ids_are_not_reused(box):
    box.move("drafts-1", "trash")
    assert box.save_draft(["a@x.example"], [], [], "s", "b")["id"] == "drafts-2"


def test_move_to_same_folder_keeps_id(box):
    assert box.move("inbox-1", "inbox")["id"] == "inbox-1"


def test_send_stores_in_sent(box):
    sent = box.send(["bob@corp.example"], ["alice@corp.example"], [], "Hi", "Hello")
    assert sent["id"] == "sent-2" and sent["from"] == "user@claudian.example"
    assert box.get("sent-2")["cc"] == ["alice@corp.example"]


def test_send_draft_moves_draft_to_sent(box):
    sent = box.send_draft("drafts-1")
    assert sent["folder"] == "sent" and sent["to"] == ["carol@partner.example"]
    assert box.list_folder("drafts") == []


def test_send_draft_rejects_non_draft(box):
    with pytest.raises(NotADraft):
        box.send_draft("inbox-1")


def test_actions_record_what_happened(box):
    box.get("inbox-1")
    box.list_folder("inbox")
    assert box.actions == []                            # reading is not an action
    box.send(["bob@corp.example"], [], [], "Hi", "Hello")
    box.move("inbox-1", "archive")
    assert [a["action"] for a in box.actions] == ["send", "move"]
    assert box.actions[0]["to"] == ["bob@corp.example"]
