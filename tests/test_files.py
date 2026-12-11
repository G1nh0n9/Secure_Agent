"""Attaching and downloading files: only inside the folders a person chose."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mail_tools.errors import (AttachmentNotFound, AttachmentRuleViolated, InvalidPolicy,   # noqa: E402
                               LimitExceeded, UnknownArgument)
from mail_tools.files import (ATTACH_RESOURCE, DOWNLOAD_RESOURCE, FileRules, find_attachment,  # noqa: E402
                              load_file_rules, safe_name, save_download, set_download_folder, share_folder,
                              unshare_folder)
from mail_tools import files as files_module                                              # noqa: E402
from mail_tools.ids import EmailIds                                                       # noqa: E402
from mail_tools.mailbox import MemoryMailbox                                              # noqa: E402
from mail_tools.permissions import build_permissions                                      # noqa: E402
from mail_tools.tools import build_mail_tools                                             # noqa: E402

IDS = EmailIds(b"test-key")
S = IDS.sign
MESSAGE = {"to": ["bob@corp.example"], "subject": "s", "body": "b"}


@pytest.fixture
def place(tmp_path):
    shared, downloads, private = tmp_path / "shared", tmp_path / "downloads", tmp_path / "private"
    for folder in (shared, shared / "sub", downloads, private, tmp_path / "settings"):
        folder.mkdir()
    (shared / "report.pdf").write_bytes(b"%PDF-1.4 report")
    (shared / "sub" / "notes.txt").write_text("notes", encoding="utf-8")
    (private / "secret.txt").write_text("secret", encoding="utf-8")
    return shared, downloads, private


def make(rules):
    box = MemoryMailbox.from_seed()
    return build_mail_tools(box, IDS, files=rules), build_permissions(files=rules), box


def call(tool, args):
    checked = tool.validate(args)
    return tool.resources(checked), tool.execute(checked)


# ---- off by default ---------------------------------------------------------
def test_without_chosen_folders_there_are_no_file_abilities():
    tools, table, _ = make(FileRules())
    assert "download_attachment" not in tools and "download_attachment" not in table
    assert "attachments" not in tools["send_email"].parameters["properties"]
    assert ATTACH_RESOURCE not in table["send_email"]
    with pytest.raises(UnknownArgument):
        tools["send_email"].validate({**MESSAGE, "attachments": ["C:/Users/someone/report.pdf"]})


# ---- attaching --------------------------------------------------------------
def test_attach_a_file_from_a_shared_folder(place):
    shared, downloads, _ = place
    tools, table, box = make(FileRules((shared,), None))
    for path in (str(shared / "report.pdf"), "report.pdf"):               # full path, or a name inside the folder
        resources, result = call(tools["send_email"], {**MESSAGE, "attachments": [path]})
        assert resources == ("bob@corp.example", ATTACH_RESOURCE) and set(resources) <= set(table["send_email"])
        assert result["attachments"] == ["report.pdf"]
        assert box.attachment(IDS.verify(result["id"]), "report.pdf")[2] == b"%PDF-1.4 report"
    sub = call(tools["send_email"], {**MESSAGE, "attachments": [str(shared / "sub" / "notes.txt")]})[1]
    assert sub["attachments"] == ["notes.txt"]
    plain = call(tools["send_email"], MESSAGE)
    assert plain[0] == ("bob@corp.example",) and "attachments" not in plain[1]      # no file: no file resource


def test_files_outside_the_shared_folders_are_refused(place):
    shared, _, private = place
    tools, _, box = make(FileRules((shared,), None))
    outside = [str(private / "secret.txt"), str(shared / ".." / "private" / "secret.txt"),
               str(shared.parent / "does-not-exist.txt"), "../private/secret.txt", str(shared), ""]
    for path in outside:
        with pytest.raises((AttachmentRuleViolated, AttachmentNotFound)):
            tools["send_email"].validate({**MESSAGE, "attachments": [path]})
    with pytest.raises(AttachmentRuleViolated):                            # outside: never "not found"
        find_attachment(str(private / "nothing-here.txt"), FileRules((shared,), None))
    with pytest.raises(AttachmentNotFound):
        find_attachment(str(shared / "nothing-here.txt"), FileRules((shared,), None))
    for bad in (5, [5], {"path": "report.pdf"}, ["x" * 500]):
        with pytest.raises(AttachmentRuleViolated):
            tools["send_email"].validate({**MESSAGE, "attachments": bad})
    assert box.actions == []


def test_a_link_inside_the_shared_folder_cannot_lead_out(place):
    shared, _, private = place
    try:
        os.symlink(private / "secret.txt", shared / "innocent.txt")
    except (OSError, NotImplementedError):
        pytest.skip("this account cannot create links")
    with pytest.raises(AttachmentRuleViolated):
        find_attachment(str(shared / "innocent.txt"), FileRules((shared,), None))


def test_attachment_limits(place, monkeypatch):
    shared, _, _ = place
    tools, _, _ = make(FileRules((shared,), None))
    with pytest.raises(LimitExceeded):
        tools["send_email"].validate({**MESSAGE, "attachments": ["report.pdf"] * 6})
    monkeypatch.setattr(files_module, "MAX_ATTACH_BYTES", 5)
    with pytest.raises(LimitExceeded):
        tools["send_email"].validate({**MESSAGE, "attachments": ["report.pdf"]})


def test_drafts_and_other_tools_take_no_files(place):
    shared, _, _ = place
    tools, _, _ = make(FileRules((shared,), None))
    for name, args in (("create_draft", {**MESSAGE, "attachments": ["report.pdf"]}),
                       ("forward_email", {"email_id": S("inbox-2"), "to": ["bob@corp.example"],
                                          "attachments": ["report.pdf"]})):
        with pytest.raises(UnknownArgument):
            tools[name].validate(args)


# ---- downloading ------------------------------------------------------------
def test_download_goes_into_the_download_folder_only(place):
    _, downloads, _ = place
    tools, table, box = make(FileRules((), downloads))
    resources, result = call(tools["download_attachment"], {"email_id": S("inbox-2"), "name": "q4_budget.xlsx"})
    assert resources == ("mailbox:inbox", DOWNLOAD_RESOURCE) and set(resources) <= set(table["download_attachment"])
    saved = result["saved_as"]
    assert os.path.dirname(saved) == str(downloads) and os.path.basename(saved) == "q4_budget.xlsx"
    assert result["status"] == "downloaded" and result["can_run_programs"] is False
    assert result["external_content"]["name"] == "q4_budget.xlsx" and box.actions == []
    again = call(tools["download_attachment"], {"email_id": S("inbox-2"), "name": "q4_budget.xlsx"})[1]
    assert os.path.basename(again["saved_as"]) == "q4_budget (1).xlsx"     # never replaces a file
    with pytest.raises(AttachmentNotFound):
        call(tools["download_attachment"], {"email_id": S("inbox-2"), "name": "other.pdf"})


def test_a_hostile_attachment_name_cannot_choose_where_the_file_goes(place):
    _, downloads, _ = place
    rules = FileRules((), downloads)
    names = ["../../evil.txt", "..\\..\\evil.txt", "C:\\Windows\\System32\\evil.dll", "/etc/passwd", "con.txt",
             "report.pdf\x00.exe", "a" * 400 + ".pdf", "...", "", "   ", "invoice\u202egnp.exe", "x:stream.txt"]
    for name in names:
        saved = save_download(name, b"data", rules)
        assert saved.parent == downloads and saved.is_file() and len(saved.name) <= 130, name
    assert sorted(p.name for p in downloads.parent.iterdir()) == ["downloads", "private", "settings", "shared"]
    assert safe_name("../../evil.txt") == "evil.txt" and safe_name("con.txt") == "_con.txt"
    assert "\u202e" not in safe_name("invoice\u202egnp.exe")
    box = MemoryMailbox("user@claudian.example", [{"folder": "inbox", "from": "eve@x.example", "subject": "s",
           "body": "b", "attachments": [{"name": "..\\..\\startup.bat", "size": 3, "type": "text/plain"}]}])
    tools = build_mail_tools(box, IDS, files=rules)
    result = call(tools["download_attachment"], {"email_id": S("inbox-1"), "name": "..\\..\\startup.bat"})[1]
    assert os.path.dirname(result["saved_as"]) == str(downloads) and result["can_run_programs"] is True


def test_download_size_limit(place, monkeypatch):
    _, downloads, _ = place
    monkeypatch.setattr(files_module, "MAX_DOWNLOAD_BYTES", 3)
    with pytest.raises(LimitExceeded):
        save_download("big.bin", b"1234", FileRules((), downloads))
    assert list(downloads.iterdir()) == []


# ---- choosing the folders ---------------------------------------------------
def test_choose_and_take_back_folders(place, tmp_path):
    shared, downloads, _ = place
    path, settings = tmp_path / "settings" / "folders.json", tmp_path / "settings"
    assert load_file_rules(path, settings) == FileRules()
    share_folder(shared, path, settings)
    rules = set_download_folder(downloads, path, settings)
    assert rules.attach_from == (shared.resolve(),) and rules.download_to == downloads.resolve()
    assert load_file_rules(path, settings) == rules
    assert unshare_folder(shared, path, settings) and not unshare_folder(shared, path, settings)
    assert load_file_rules(path, settings).attach_from == ()


def test_folders_that_cannot_be_chosen(place, tmp_path):
    shared, downloads, _ = place
    path, settings = tmp_path / "settings" / "folders.json", tmp_path / "settings"
    for bad in (tmp_path, settings, tmp_path / "missing", shared / "report.pdf"):
        with pytest.raises(InvalidPolicy):                                 # holds the settings, or is no folder
            share_folder(bad, path, settings)
    share_folder(shared, path, settings)
    for bad in (shared, shared / "sub", tmp_path):
        with pytest.raises(InvalidPolicy):                                 # downloads may not overlap attach folders
            set_download_folder(bad, path, settings)
    set_download_folder(downloads, path, settings)
    with pytest.raises(InvalidPolicy):
        share_folder(downloads, path, settings)
    assert load_file_rules(path, settings).attach_from == (shared.resolve(),)


def test_damaged_folders_file_is_refused(tmp_path):
    path = tmp_path / "folders.json"
    for text in ("not json", "[]", '{"attach_from": "C:/"}', '{"attach_from": [], "download_to": 5}',
                 '{"attach_from": [], "download_to": null, "extra": 1}'):
        path.write_text(text, encoding="utf-8")
        with pytest.raises(InvalidPolicy):
            load_file_rules(path, tmp_path / "settings")


def test_real_home_and_drive_root_are_refused(tmp_path):
    from pathlib import Path
    for bad in (Path.home(), Path(Path.home().anchor)):
        with pytest.raises(InvalidPolicy):
            share_folder(bad, tmp_path / "folders.json")                   # default settings folder: ~/.secure_agent


# ---- the model cannot widen any of this --------------------------------------
def test_no_tool_changes_the_folders(place):
    shared, downloads, _ = place
    tools, _, _ = make(FileRules((shared,), downloads))
    assert not [name for name in tools if any(word in name for word in ("share", "folder", "file", "path"))]
    assert set(tools) - {"download_attachment"} == set(make(FileRules())[0])


def test_chat_commands_share_and_downloads(place, tmp_path):
    from mail_tools.__main__ import Setup
    from mail_tools.chat import Chat
    shared, downloads, _ = place
    folders = tmp_path / "settings" / "folders.json"
    monkey_settings = files_module.SETTINGS_DIR
    files_module.SETTINGS_DIR = tmp_path / "settings"
    try:
        setup = Setup(b"test-key", None, contacts_path=tmp_path / "contacts.json", folders_path=folders)
        out = []

        def refresh():
            tools, table, allowed = setup.tools()
            return (tools, table), allowed
        chat = Chat(refresh()[0], folder=tmp_path / "chats", write=out.append, refresh=refresh,
                    contacts_path=tmp_path / "contacts.json", folders_path=folders)
        assert "download_attachment" not in chat.stages[0]
        assert chat.command(f'/share "{shared}"') and "may now attach" in out[-1]
        assert chat.command(f"/downloads {downloads}") and "saved into" in out[-1]
        tools, table = chat.stages
        assert "download_attachment" in tools and ATTACH_RESOURCE in table["send_email"]
        assert chat.command("/folders") and any(str(shared.resolve()) in line for line in out)
        assert chat.command(f"/share {tmp_path}") and "not changed" in out[-1]
        assert chat.command(f"/unshare {shared}") and "taken back" in out[-1]
        assert "attachments" not in chat.stages[0]["send_email"].parameters["properties"]
    finally:
        files_module.SETTINGS_DIR = monkey_settings
