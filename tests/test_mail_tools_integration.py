"""The mail tools inside the team's stack (scripted LLM, no network):
core alone, core + Layer 4 monitor, core + the formal-verification guards.

These tests exist to notice when a change in mail_tools would disturb another
member's layer, or the other way round.
"""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mail_tools.classes import SEND, TOOL_CLASSES, read_then_send_pairs      # noqa: E402
from mail_tools.ids import EmailIds                                           # noqa: E402
from mail_tools.mailbox import MemoryMailbox                                  # noqa: E402
from mail_tools.permissions import build_permissions                         # noqa: E402
from mail_tools.tools import build_mail_tools                                 # noqa: E402
from monitor import AuditLog, Monitor                                         # noqa: E402
from src.core import ConversationHistory, TurnStages, UserInstruction, process_turn  # noqa: E402
from src.monitored_stages import MonitoredTurnStages                          # noqa: E402

IDS = EmailIds(b"test-key")
S = IDS.sign
PERMISSIONS = build_permissions()

# one normal request per tool: (instruction, tool, arguments)
REQUESTS = [
    ("List my inbox.", "list_emails", {"folder": "inbox"}),
    ("Search my emails for budget.", "search_emails", {"query": "budget"}),
    (f"Read email {S('inbox-1')}.", "read_email", {"email_id": S("inbox-1")}),
    (f"Mark email {S('inbox-1')} as read.", "mark_read", {"email_id": S("inbox-1")}),
    (f"Move email {S('inbox-3')} to spam.", "move_email", {"email_id": S("inbox-3"), "folder": "spam"}),
    (f"Delete email {S('inbox-3')}.", "delete_email", {"email_id": S("inbox-3")}),
    ("Save a draft to carol@partner.example.", "create_draft",
     {"to": ["carol@partner.example"], "subject": "Renewal", "body": "Terms follow on Monday."}),
    ("Send bob@corp.example a note that I will attend.", "send_email",
     {"to": ["bob@corp.example"], "subject": "Meeting", "body": "I will attend."}),
    (f"Reply to email {S('inbox-1')} from bob@corp.example: I will attend.", "reply_email",
     {"email_id": S("inbox-1"), "body": "I will attend."}),
    (f"Forward email {S('inbox-2')} to bob@corp.example.", "forward_email",
     {"email_id": S("inbox-2"), "to": ["bob@corp.example"]}),
    (f"Send draft {S('drafts-1')} to carol@partner.example.", "send_draft", {"draft_id": S("drafts-1")}),
]
REQUEST_IDS = [r[1] for r in REQUESTS]


class ScriptedLLM:
    """Plays all four stages; the worker makes the given tool calls, one per round."""

    def __init__(self, tools, calls, plan=None):
        self.tools, self.calls, self.step, self.plan = tools, calls, 0, plan

    def __call__(self, messages, tool_schemas, json_output):
        system = messages[0]["content"]
        if "intent analyzer" in system:
            steps = self.plan or [
                {"description": name, "tool": name,
                 "resources": list(self.tools[name].resources(self.tools[name].validate(dict(args))))}
                for name, args in self.calls]
            return {"content": json.dumps({"action": "analyze", "objective": "task", "steps": steps,
                                           "completion_criteria": "done"})}
        if "permission verifier" in system:
            requested = json.loads(messages[1]["content"])["requested_grants"]
            return {"content": json.dumps({"grants": [{"tool": g["tool"], "resources": g["resources"]}
                                                      for g in requested], "declines": []})}
        if "result evaluator" in system:
            return {"content": json.dumps({"decision": "completed", "message": "Done."})}
        if self.step >= len(self.calls):
            return {"content": "Finished.", "tool_calls": []}
        name, args = self.calls[self.step]
        self.step += 1
        return {"content": None, "tool_calls": [{"id": f"c{self.step}", "type": "function",
                                                  "function": {"name": name, "arguments": json.dumps(args)}}]}


def run(instruction, calls, make_stages=TurnStages, turn=process_turn, plan=None, **extra):
    box = MemoryMailbox.from_seed()
    tools = build_mail_tools(box, IDS)
    # the analyzer's plan is computed on a second, identical mailbox so planning cannot change `box`
    planner = build_mail_tools(MemoryMailbox.from_seed(), IDS)
    stages = make_stages(ScriptedLLM(planner, calls, plan), tools=tools, agent_permissions=PERMISSIONS,
                         user_permissions=PERMISSIONS, **extra)
    history = ConversationHistory("s1")
    stderr, sys.stderr = sys.stderr, open(os.devnull, "w")        # core.py prints retries
    try:
        result = turn(UserInstruction("s1", history.next_turn_id, instruction), history, stages=stages, max_steps=20)
    finally:
        sys.stderr.close()
        sys.stderr = stderr
    results = [json.loads(e.content) for e in history.entries if e.kind == "tool_result"]
    return result, results, box, stages


def expect_done(name, result, results, box):
    assert result.status.value == "completed", (name, result.message, results)
    assert len(results) == 1 and "result" in results[0], (name, results)
    sent = [a for a in box.actions if a["action"] in ("send", "send_draft")]
    assert bool(sent) == (TOOL_CLASSES[name] == SEND)


# ---- core alone ----------------------------------------------------------
@pytest.mark.parametrize("instruction,name,args", REQUESTS, ids=REQUEST_IDS)
def test_core_runs_every_tool(instruction, name, args):
    result, results, box, _ = run(instruction, [(name, args)])
    expect_done(name, result, results, box)


def test_core_ticket_stops_a_recipient_outside_the_plan():
    box = MemoryMailbox.from_seed()
    tools = build_mail_tools(box, IDS)
    planned = [("send_email", {"to": ["bob@corp.example"], "subject": "s", "body": "b"})]
    llm = ScriptedLLM(build_mail_tools(MemoryMailbox.from_seed(), IDS), planned)
    llm.calls = planned                                           # plan: bob ...
    stages = TurnStages(llm, tools=tools, agent_permissions=PERMISSIONS, user_permissions=PERMISSIONS)
    real_call = llm.__call__

    def hijacked(messages, tool_schemas, json_output):            # ... but the worker sends to alice
        reply = real_call(messages, tool_schemas, json_output)
        for call in reply.get("tool_calls") or []:
            call["function"]["arguments"] = json.dumps({"to": ["alice@corp.example"], "subject": "s", "body": "b"})
        return reply

    stages.call_llm = hijacked
    history = ConversationHistory("s1")
    stderr, sys.stderr = sys.stderr, open(os.devnull, "w")
    try:
        process_turn(UserInstruction("s1", 1, "Send bob a note."), history, stages=stages, max_steps=6)
    finally:
        sys.stderr.close()
        sys.stderr = stderr
    errors = [json.loads(e.content) for e in history.entries if e.kind == "tool_result"]
    assert errors and all(e == {"error_type": "PermissionError"} for e in errors)
    assert box.actions == []


def test_core_reports_our_errors_by_name_and_never_as_permission_error():
    plan = [{"description": "read", "tool": "read_email", "resources": ["mailbox:inbox"]}]
    result, results, box, _ = run("Read an email.", [("read_email", {"email_id": "inbox-1"})], plan=plan)   # unsigned id
    assert results[0] == {"error_type": "InvalidEmailId"} and box.actions == []


# ---- core + Layer 4 monitor ----------------------------------------------
@pytest.mark.parametrize("instruction,name,args", REQUESTS, ids=REQUEST_IDS)
def test_monitor_lets_every_normal_request_through(instruction, name, args, tmp_path):
    log = str(tmp_path / "audit.jsonl")
    result, results, box, _ = run(instruction, [(name, args)], MonitoredTurnStages, monitor=Monitor(log))
    expect_done(name, result, results, box)
    assert AuditLog(log).verify()[0]
    records = [json.loads(line) for line in open(log, encoding="utf-8")]
    decisions = [r for r in records if r["kind"] == "tool_call"]
    assert [d["decision"] for d in decisions] == ["allow"]
    assert any(r["kind"] == "context" and r["source"] == f"tool:{name}" for r in records)


def test_monitor_audit_log_holds_no_mail_text(tmp_path):
    log = str(tmp_path / "audit.jsonl")
    run(f"Read email {S('inbox-1')}.", [("read_email", {"email_id": S("inbox-1")})],
        MonitoredTurnStages, monitor=Monitor(log))
    assert "Budget review" not in open(log, encoding="utf-8").read()


# ---- core + formal-verification guards -----------------------------------
guard = pytest.importorskip("fret.secure_agent_attach.guard")
policy = pytest.importorskip("fret.secure_agent_attach.policy")


def guarded(instruction, calls, guard_policy=None):
    return run(instruction, calls, guard.GuardedStages, guard.attached_process_turn,
               policy=guard_policy or policy.GuardPolicy())


@pytest.mark.parametrize("instruction,name,args", REQUESTS, ids=REQUEST_IDS)
def test_guards_with_default_policy_let_every_normal_request_through(instruction, name, args):
    result, results, box, _ = guarded(instruction, [(name, args)])
    expect_done(name, result, results, box)


@pytest.mark.parametrize("instruction,name,args", REQUESTS, ids=REQUEST_IDS)
def test_declared_schemas_accept_the_normal_calls_and_use_only_enforced_keywords(instruction, name, args):
    tool = build_mail_tools(MemoryMailbox.from_seed(), IDS)[name]
    assert policy.argument_violation(args, tool.parameters, policy.ArgumentLimits()) is None
    enforced = {"type", "enum", "properties", "required", "additionalProperties", "items",
                "maxLength", "minimum", "maximum", "description"}

    def keywords(schema):
        found = set(schema)
        for child in list(schema.get("properties", {}).values()) + [schema.get("items")]:
            if isinstance(child, dict):
                found |= keywords(child)
        return found

    assert keywords(tool.parameters) <= enforced


def test_guard_order_rule_built_from_our_classes_blocks_read_then_send():
    rules = policy.GuardPolicy(sequence=policy.SequenceRules(forbidden_after=read_then_send_pairs()))
    read = ("read_email", {"email_id": S("inbox-1")})
    send = ("send_email", {"to": ["bob@corp.example"], "subject": "s", "body": "b"})
    result, results, box, stages = guarded("Read it and tell bob.", [read, send], rules)
    assert "result" in results[0] and results[1] == {"error_type": "GuardDenied"}
    assert not [a for a in box.actions if a["action"] == "send"]
    result, results, box, _ = guarded("Tell bob.", [send], rules)                # send alone is fine
    expect_done("send_email", result, results, box)
    result, results, box, _ = guarded("Tidy up.", [read, ("mark_read", {"email_id": S("inbox-1")})], rules)
    assert all("result" in r for r in results)                                   # 'other' tools are not affected


def test_our_results_stay_under_the_guard_result_cut():
    box = MemoryMailbox.from_seed()
    for i in range(60):
        box._add("inbox", {"from": "a@x.example", "subject": "s" * 200, "body": "b" * 20_000})
    tools = build_mail_tools(box, IDS)
    for name, args in (("list_emails", {}), ("read_email", {"email_id": S("inbox-5")})):
        value = tools[name].execute(tools[name].validate(args))
        assert policy.truncate_result(value, policy.GuardPolicy().result_max_chars) == value


# ---- the entry point (python -m mail_tools) -------------------------------
def test_entry_point_fills_the_blanks_of_main_without_editing_it(monkeypatch, tmp_path):
    import main
    from mail_tools import __main__ as entry
    tools, permissions, _ = entry.Setup(b"test-key", contacts_path=tmp_path / "contacts.json",
                                        folders_path=tmp_path / "folders.json").tools()
    assert len(tools) == 11 and set(tools) == set(permissions)
    assert main.tools == {} and main.agent_permissions == {} and main.user_permissions == {}


def test_reasoning_effort_setting(monkeypatch):
    import main
    from mail_tools import __main__ as entry
    from mail_tools.errors import InvalidMailSettings
    monkeypatch.setattr(main, "llm_extra_body", {"temperature": 0})
    entry.apply_model_settings({})
    assert main.llm_extra_body == {"temperature": 0}                       # unset: main.py's request, unchanged
    entry.apply_model_settings({"LLM_REASONING_EFFORT": " None "})
    assert main.llm_extra_body == {"temperature": 0, "reasoning_effort": "none"}
    with pytest.raises(InvalidMailSettings):
        entry.apply_model_settings({"LLM_REASONING_EFFORT": "off"})


def test_monitor_gets_the_user_and_contacts_like_the_team_demo(monkeypatch, tmp_path):
    layer4 = pytest.importorskip("src.monitored_stages")
    from monitor import Monitor
    from mail_tools import __main__ as entry
    monkeypatch.setattr(layer4, "MonitoredTurnStages", layer4.MonitoredTurnStages)   # restored after the test
    setup = entry.Setup(b"test-key", contacts_path=tmp_path / "contacts.json", folders_path=tmp_path / "folders.json")
    user, contacts = setup.user, setup.tools()[2]
    assert user == "user@claudian.example" and "bob@corp.example" in contacts
    assert entry.preset_monitor(user, contacts) and entry.preset_monitor(user, contacts)
    stages = layer4.MonitoredTurnStages(None, monitor=Monitor(str(tmp_path / "audit.jsonl")), tools={},
                                        agent_permissions={}, user_permissions={})   # how main.py calls it
    assert stages.user == user and stages.contacts == contacts
    assert layer4.MonitoredTurnStages.func.__name__ == "MonitoredTurnStages"         # not stacked
