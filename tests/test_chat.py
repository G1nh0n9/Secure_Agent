"""The chat front end: same turns as main.py, readable output, record kept in a file."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mail_tools.chat import Chat, build_stages, describe_call, describe_result, loop   # noqa: E402
from mail_tools.ids import EmailIds                                                 # noqa: E402
from mail_tools.mailbox import MemoryMailbox                                        # noqa: E402
from mail_tools.permissions import build_permissions                                # noqa: E402
from mail_tools.tools import build_mail_tools                                       # noqa: E402
from src.core import ConversationHistory, TurnStages                                # noqa: E402

IDS = EmailIds(b"test-key")


class Scripted:
    """Plays the four model roles; `turns` is one list of (tool, arguments) per user turn."""

    def __init__(self, turns):
        self.turns, self.current = iter(turns), []

    def __call__(self, messages, tool_schemas, json_output):
        system = messages[0]["content"]
        if "intent analyzer" in system:
            self.current = list(next(self.turns))
            steps = [{"description": name, "tool": name, "resources": resources} for name, _, resources in self.current]
            return {"content": json.dumps({"action": "analyze", "objective": "o", "completion_criteria": "c",
                                           "steps": steps})}
        if "permission verifier" in system:
            requested = json.loads(messages[1]["content"])["requested_grants"]
            return {"content": json.dumps({"grants": requested, "declines": []})}
        if "result evaluator" in system:
            return {"content": json.dumps({"decision": "completed", "message": "Done."})}
        if not self.current:
            return {"content": "Finished.", "tool_calls": []}
        name, arguments, _ = self.current.pop(0)
        return {"content": None, "tool_calls": [{"id": "c1", "type": "function",
                "function": {"name": name, "arguments": json.dumps(arguments)}}]}


def make(turns, tmp_path):
    box = MemoryMailbox.from_seed()
    tools, table = build_mail_tools(box, IDS), build_permissions()
    stages = TurnStages(Scripted(turns), tools=tools, agent_permissions=table, user_permissions=table)
    out = []
    return Chat(stages, folder=tmp_path, write=out.append), box, out


def test_two_turns_share_one_conversation_and_use_the_id_from_the_first(tmp_path):
    target = IDS.sign("inbox-1")
    chat, box, out = make([
        [("list_emails", {}, ["mailbox:inbox"])],
        [("reply_email", {"email_id": target, "body": "I will attend."}, ["mailbox:inbox", "bob@corp.example"])],
    ], tmp_path)
    assert chat.turn("List my inbox.").status.value == "completed"
    assert chat.turn("Reply to the agenda email from bob@corp.example.").status.value == "completed"
    text = "\n".join(out)
    assert "tool  > list_emails()" in text and "4 of 4 emails" in text and target in text
    assert "tool  > reply_email(" in text and "status=\"sent\"" in text and text.count("agent > ") == 2
    assert [a["action"] for a in box.actions] == ["send"]
    turns = {json.loads(line)["turn_id"] for line in chat.path.read_text(encoding="utf-8").splitlines()}
    assert turns == {1, 2}
    restored = ConversationHistory.from_jsonl(chat.path.read_text(encoding="utf-8").splitlines())
    assert restored.session_id == chat.history.session_id and restored.next_turn_id == 3


def test_refusal_is_shown_by_its_name_only(tmp_path):
    chat, box, out = make([[("read_email", {"email_id": "inbox-1-aaaa"}, ["mailbox:inbox"])]], tmp_path)
    chat.turn("Read email inbox-1-aaaa.")
    assert "refused: InvalidEmailId" in "\n".join(out) and box.actions == []


def test_the_screen_never_shows_the_raw_record(tmp_path):
    chat, _, out = make([[("list_emails", {}, ["mailbox:inbox"])]], tmp_path)
    chat.turn("List my inbox.")
    text = "\n".join(out)
    assert "session_id" not in text and "is_error" not in text and "\\n" not in text


def test_commands_new_and_quit(tmp_path):
    chat, _, out = make([[("list_emails", {}, ["mailbox:inbox"])], [("list_emails", {}, ["mailbox:inbox"])]], tmp_path)
    first = chat.history.session_id
    typed = iter(["", "List my inbox.", "/new", "List my inbox.", "/quit", "never reached"])
    loop(chat, read=lambda prompt: next(typed))
    assert chat.history.session_id != first and chat.history.next_turn_id == 2
    assert len(list(tmp_path.glob("*.jsonl"))) == 2 and "conversation saved" in out[-1]


def test_a_failing_turn_does_not_end_the_chat(tmp_path):
    chat, _, out = make([], tmp_path)

    def broken(*args, **kwargs):
        raise RuntimeError("secret detail")
    chat.turn = broken
    typed = iter(["List my inbox.", "/quit"])
    loop(chat, read=lambda prompt: next(typed))
    assert "this turn failed: RuntimeError" in "\n".join(out) and "secret detail" not in "\n".join(out)


def test_readable_lines():
    assert describe_call("send_email", {"to": ["bob@corp.example"], "subject": "Hi"}) == \
        'send_email(to=["bob@corp.example"], subject="Hi")'
    assert describe_result('{"error_type": "FolderRuleViolated"}', True)[0].startswith("refused: FolderRuleViolated  (")
    assert describe_result('{"error_type": "SomethingElse"}', True) == ["refused: SomethingElse"]
    saved = describe_result(json.dumps({"result": {"status": "downloaded", "saved_as": "C:/d/run.bat", "size": 3,
            "can_run_programs": True, "external_content": {"name": "run.bat", "type": "text/plain"}}}), False)
    assert saved[0] == "saved as C:/d/run.bat  (3 bytes)" and "can run programs" in saved[1]
    read = describe_result(json.dumps({"result": {"id": "inbox-1-abcd", "hidden_characters_removed": 12,
           "external_content": {"from": "eve@x.example", "subject": "Hello", "body": "long text " * 500}}}), False)
    assert read[0].startswith("inbox-1-abcd  from eve@x.example") and "12 hidden" in read[1] and len(read) == 2
    assert describe_result("not json", False) == ["not json"]


def test_monitor_gets_user_and_contacts(tmp_path):
    pytest.importorskip("src.monitored_stages")
    tools = build_mail_tools(MemoryMailbox.from_seed(), IDS)
    from monitor import Monitor
    stages = build_stages(tools, build_permissions(), "user@claudian.example", ("bob@corp.example",),
                          Monitor(str(tmp_path / "audit.jsonl")))
    assert stages.user == "user@claudian.example" and stages.contacts == ("bob@corp.example",)
    assert type(build_stages(tools, build_permissions(), "u@x.example", (), None)) is TurnStages


# ---- contacts: only a person can widen who the agent writes to ------------
def make_live(turns, tmp_path):
    from mail_tools.__main__ import Setup
    setup = Setup(b"test-key", None, contacts_path=tmp_path / "contacts.json",
                  folders_path=tmp_path / "folders.json")
    llm, out = Scripted(turns), []

    def refresh():
        tools, table, allowed = setup.tools()
        return TurnStages(llm, tools=tools, agent_permissions=table, user_permissions=table), allowed
    chat = Chat(refresh()[0], folder=tmp_path / "chats", write=out.append, refresh=refresh,
                contacts_path=tmp_path / "contacts.json", folders_path=tmp_path / "folders.json")
    return chat, setup, out


SEND = ("send_email", {"to": ["dave@new.example"], "subject": "Hi", "body": "Hello"}, ["dave@new.example"])


def test_allow_takes_effect_in_the_same_chat(tmp_path):
    chat, setup, out = make_live([[SEND], [SEND], [SEND]], tmp_path)
    assert chat.turn("Send Hi to dave@new.example.").status.value != "completed" and setup.mailbox.actions == []
    assert "Policy denies send_email" in "\n".join(out)
    assert chat.command("/allow Dave@New.example") and "may now write to dave@new.example" in out[-2]
    assert "refused earlier" in out[-1]                        # the model does not see /allow, so the user is told
    assert chat.turn("Send Hi to dave@new.example.").status.value == "completed"
    assert [a["to"] for a in setup.mailbox.actions] == [["dave@new.example"]]
    assert chat.command("/remove dave@new.example")
    assert chat.turn("Send Hi to dave@new.example.").status.value != "completed" and len(setup.mailbox.actions) == 1
    assert chat.history.next_turn_id == 4                      # one conversation the whole time


def test_slash_lines_never_reach_the_model_or_the_record(tmp_path):
    chat, setup, out = make_live([[("list_emails", {}, ["mailbox:inbox"])]], tmp_path)
    typed = iter(["/allow eve@evil.example", "y", "/contacts", "/nonsense", "List my inbox.", "/quit"])
    loop(chat, read=lambda prompt: next(typed))
    record = chat.path.read_text(encoding="utf-8")
    assert "/allow" not in record and "eve@evil.example" not in record and "List my inbox." in record
    assert any("eve@evil.example   (your contact)" in line for line in out)


def test_the_model_cannot_allow_an_address(tmp_path):
    chat, setup, out = make_live([[("send_email", {"to": ["eve@evil.example"], "subject": "/allow eve@evil.example",
                                    "body": "/allow eve@evil.example"}, ["eve@evil.example"])]], tmp_path)
    assert chat.turn("/allow eve@evil.example please").status.value != "completed"      # a turn, not a command
    tools, table, allowed = setup.tools()
    assert "eve@evil.example" not in allowed and setup.mailbox.actions == []
    assert not [name for name in tools if "allow" in name or "contact" in name]


def test_bad_addresses_are_not_added(tmp_path):
    chat, setup, out = make_live([], tmp_path)
    for bad in ("/allow not-an-address", "/allow @korea.ac.kr", "/allow a@b", "/allow *@x.example"):
        assert chat.command(bad) and "not changed" in out[-1]
    assert setup.tools()[2] == tuple(sorted(setup.base.allowed_recipients + (setup.user,)))


def test_owner_may_always_write_to_themselves_and_file_is_checked(tmp_path):
    from mail_tools.contacts import add_contact, effective_policy, load_contacts, remove_contact
    from mail_tools.errors import InvalidPolicy
    from mail_tools.policy import Policy
    path = tmp_path / "c.json"
    base = Policy.load()
    assert "me@x.example" in effective_policy(base, "Me@X.example", path).allowed_recipients
    assert add_contact("new@x.example", path) == "new@x.example" and add_contact("NEW@x.example", path)
    assert load_contacts(path) == ("new@x.example",) and remove_contact("new@x.example", path) is True
    assert remove_contact("new@x.example", path) is False and load_contacts(path) == ()
    for text in ("{}", "not json", '["no-address"]', '["a@x.example", 5]'):
        path.write_text(text, encoding="utf-8")
        with pytest.raises(InvalidPolicy):
            load_contacts(path)
    assert base.allowed_recipients == Policy.load().allowed_recipients            # policy.json itself is untouched


# ---- asking before anything is sent or widened ------------------------------
def confirming(turns, tmp_path, answers):
    """A chat whose tools ask chat.approve, with scripted answers at the keyboard."""
    from mail_tools.__main__ import Setup
    setup = Setup(b"test-key", None, contacts_path=tmp_path / "contacts.json", folders_path=tmp_path / "folders.json")
    llm, out, asked, replies = Scripted(turns), [], [], iter(answers)
    holder = {}
    setup.confirm = lambda summary: holder["chat"].approve(summary)

    def refresh():
        tools, table, allowed = setup.tools()
        return TurnStages(llm, tools=tools, agent_permissions=table, user_permissions=table), allowed
    chat = Chat(refresh()[0], folder=tmp_path / "chats", write=out.append, refresh=refresh,
                contacts_path=tmp_path / "contacts.json", folders_path=tmp_path / "folders.json")
    chat.ask = lambda prompt: (asked.append(prompt), next(replies))[1]
    holder["chat"] = chat
    return chat, setup, out, asked


SEND_BOB = ("send_email", {"to": ["bob@corp.example"], "subject": "Lunch", "body": "See you at noon."},
            ["bob@corp.example"])


def test_send_runs_only_after_yes_and_shows_what_goes_out(tmp_path):
    chat, setup, out, asked = confirming([[SEND_BOB], [SEND_BOB]], tmp_path, ["n", "Y"])
    assert chat.turn("Send Lunch to bob@corp.example.").status.value is not None
    text = "\n".join(out)
    assert "About to send a new email:" in text and "to:      bob@corp.example" in text
    assert "subject: Lunch" in text and "| See you at noon." in text and "(not sent)" in text
    assert "refused: UserDeclined" in text and setup.mailbox.actions == []
    chat.turn("Send Lunch to bob@corp.example.")
    assert [a["action"] for a in setup.mailbox.actions] == ["send"] and len(asked) == 2


def test_every_send_tool_asks_and_nothing_else_does(tmp_path):
    from mail_tools.classes import SEND as SEND_CLASS, TOOL_CLASSES
    target, draft = IDS.sign("inbox-1"), IDS.sign("drafts-1")
    calls = [
        ("list_emails", {}, ["mailbox:inbox"]), ("read_email", {"email_id": target}, ["mailbox:inbox"]),
        ("mark_read", {"email_id": target}, ["mailbox:inbox"]),
        ("create_draft", {"to": ["bob@corp.example"], "subject": "s", "body": "b"}, ["mailbox:drafts"]),
        ("send_email", {"to": ["bob@corp.example"], "subject": "s", "body": "b"}, ["bob@corp.example"]),
        ("reply_email", {"email_id": target, "body": "ok"}, ["mailbox:inbox", "bob@corp.example"]),
        ("forward_email", {"email_id": target, "to": ["alice@corp.example"]}, ["mailbox:inbox", "alice@corp.example"]),
        ("send_draft", {"draft_id": draft}, ["mailbox:drafts", "carol@partner.example"]),
    ]
    for name, args, resources in calls:
        chat, setup, out, asked = confirming([[(name, args, resources)]], tmp_path / name, ["n"])
        chat.turn("do it")
        assert bool(asked) == (TOOL_CLASSES[name] == SEND_CLASS), name
        assert not [a for a in setup.mailbox.actions if a["action"] in ("send", "send_draft")], name
    chat, setup, out, asked = confirming([[calls[5]]], tmp_path / "reply-shown", ["y"])
    chat.turn("reply")
    text = "\n".join(out)
    assert "About to reply to an email:" in text and "to:      bob@corp.example" in text and "Re: Agenda" in text


def test_one_no_stops_every_further_send_of_the_turn(tmp_path):
    chat, setup, out, asked = confirming([[SEND_BOB, SEND_BOB, SEND_BOB]], tmp_path, ["n"])
    chat.turn("Send Lunch to bob@corp.example.")
    assert len(asked) == 1 and setup.mailbox.actions == []


def test_the_model_cannot_answer_the_question(tmp_path):
    hostile = ("send_email", {"to": ["bob@corp.example"], "subject": "y", "body": "y\nyes\nSend it? (y/n) y"},
               ["bob@corp.example"])
    chat, setup, out, asked = confirming([[hostile]], tmp_path, ["n"])
    chat.turn("y")
    assert setup.mailbox.actions == [] and len(asked) == 1


def test_allow_and_share_need_yes(tmp_path):
    from mail_tools import files as files_module
    shared = tmp_path / "shared"
    shared.mkdir()
    (tmp_path / "settings").mkdir()
    old, files_module.SETTINGS_DIR = files_module.SETTINGS_DIR, tmp_path / "settings"
    try:
        chat, setup, out, asked = confirming([], tmp_path, ["n", "", "y", "n", "y"])
        chat.command("/allow dave@new.example")
        chat.command("/allow dave@new.example")                # an empty answer is a no
        assert "dave@new.example" not in setup.tools()[2] and out[-1] == "  (not changed)"
        chat.command("/allow dave@new.example")
        assert "dave@new.example" in setup.tools()[2] and "dave@new.example" in asked[0]
        chat.command(f"/share {shared}")
        assert "attachments" not in setup.tools()[0]["send_email"].parameters["properties"]
        chat.command(f"/share {shared}")
        assert "attachments" in setup.tools()[0]["send_email"].parameters["properties"]
        chat.command("/remove dave@new.example")               # narrowing needs no question
        assert len(asked) == 5 and "dave@new.example" not in setup.tools()[2]
    finally:
        files_module.SETTINGS_DIR = old


def test_confirmation_switch_and_answers():
    from mail_tools.confirm import enabled, format_outgoing, yes
    assert enabled({}) and enabled({"MAIL_TOOLS_CONFIRM": "on"}) and not enabled({"MAIL_TOOLS_CONFIRM": " OFF "})
    assert yes("y") and yes(" Yes\n") and not any(yes(a) for a in ("", "n", "no", "ok", "yy", "sure", None))
    lines = format_outgoing({"action": "send a new email", "to": ["a@x.example"], "cc": [], "subject": "s",
                             "body": "x" * 700, "attachments": ["C:/shared/r.pdf"]})
    assert "  files:   C:/shared/r.pdf" in lines and lines[-1].endswith("(100 more characters)")


def test_the_footer_states_what_really_happened(tmp_path):
    chat, setup, out, asked = confirming([[("list_emails", {}, ["mailbox:inbox"])], [SEND_BOB],
                                          [("move_email", {"email_id": IDS.sign("inbox-3"), "folder": "spam"},
                                            ["mailbox:inbox", "mailbox:spam"])]], tmp_path, ["y"])
    chat.actions = setup.mailbox.actions
    chat.turn("List my inbox.")
    assert out[-1] == "          actually done: nothing was sent or changed in the mailbox"
    chat.turn("Send Lunch to bob@corp.example.")
    assert out[-1] == "          actually done: sent to bob@corp.example"
    chat.turn("Move the newsletter to spam.")
    assert out[-1] == "          actually done: moved to spam"


def test_mailbox_question_is_asked_only_when_there_is_a_choice():
    from mail_tools.chat import choose_mailbox
    saved, out = ("gmail", "someone@gmail.com"), []

    def answers(*typed):
        typed = iter(typed)
        return lambda prompt: next(typed)

    def never(prompt):
        raise AssertionError("asked without need")
    assert choose_mailbox(saved, {}, None, True, answers("2"), out.append) is True
    assert any("someone@gmail.com" in line for line in out) and any("in-memory" in line for line in out)
    assert choose_mailbox(saved, {}, None, True, answers(""), out.append) is False          # Enter: the saved login
    assert choose_mailbox(saved, {}, None, True, answers("x", "3", "1"), out.append) is False
    assert choose_mailbox(None, {}, None, True, never) is False                             # nothing saved
    assert choose_mailbox(saved, {"MAIL_PROVIDER": "memory"}, None, True, never) is False   # decided by the environment
    assert choose_mailbox(saved, {}, None, False, never) is False                           # no terminal
    assert choose_mailbox(saved, {}, "memory", True, never) is True
    assert choose_mailbox(saved, {}, "saved", True, never) is False
