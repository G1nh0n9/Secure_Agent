"""Talk to the mail agent in one window, turn after turn.

    python -m mail_tools.chat
    python -m mail_tools.chat --monitor audit.jsonl
    python -m mail_tools.chat --jsonl <saved conversation>     # continue an earlier one
    python -m mail_tools.chat --mailbox memory|saved           # skip the question below

When an account was saved with `python -m mail_tools.login`, the chat first asks which
mailbox to use: that account, or the in-memory test mailbox. Setting MAIL_PROVIDER
(or --mailbox) answers the question in advance.

Every line you type is one turn of the team's process_turn() (src/core.py), with
the same tools, permission tables, limits and model call as `python -m mail_tools`:
this module only changes what is shown on the screen. It prints the tool calls
and the answer in a readable form instead of the JSONL record, and keeps that
record in a file in your home folder (it holds email text, so it is kept outside
the repository) so the conversation can be continued or inspected later.

Commands (typed by you; a line that starts with "/" is never sent to the model):
  /new                 start a fresh conversation
  /allow <address>     let the agent write to this address, from now on
  /remove <address>    take an address out of your contacts
  /contacts            show who the agent may write to
  /share <folder>      let the agent attach files from this folder
  /downloads <folder>  save downloaded attachments into this folder
  /unshare <folder>    take a folder back
  /folders             show both
  /quit                leave
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from uuid import uuid4

import main

from src.core import ConversationHistory, TurnStages, UserInstruction, process_turn

from .__main__ import connect
from .account_store import identity
from .confirm import drain_typed_ahead, enabled as confirmation_enabled, format_outgoing, yes
from .contacts import add_contact, load_contacts, remove_contact
from .errors import InvalidAddress, InvalidPolicy
from .files import load_file_rules, set_download_folder, share_folder, unshare_folder
from .folders import describe as describe_folders

CHAT_DIR = Path.home() / ".secure_agent" / "chats"
SHOWN_EMAILS = 10              # lines printed for one list or search result
LINE = 110                     # longest line printed for one value


STATUS_NOTES = {
    "failed": "the request was not carried out",
    "limit_reached": "stopped after repeated failures or too many steps; the reason is in the lines above",
    "waiting_for_user": "the agent needs your answer or confirmation to go on",
}


REFUSAL_NOTES = {                 # what the user can do about a refusal; the model sees only the name
    "InvalidEmailId": "use an id exactly as a list or search showed it",
    "RecipientRuleViolated": "the policy does not allow these recipients, for example bcc or too many",
    "FolderRuleViolated": "the policy does not allow this in that folder",
    "AttachmentRuleViolated": "that file is not inside a folder you shared; see /folders and /share",
    "AttachmentNotFound": "no file or attachment with that name",
    "UnknownArgument": "the model used an option this tool does not have",
    "LimitExceeded": "too long, too many or too large",
    "PermissionError": "not covered by the ticket of this request",
    "UserDeclined": "you answered no",
}


def _short(value, limit: int = LINE) -> str:
    text = " ".join(str(value).split())
    return text if len(text) <= limit else text[:limit - 1] + "…"


def describe_call(name: str, arguments: dict | None) -> str:
    shown = ", ".join(f"{key}={_short(json.dumps(value, ensure_ascii=False), 60)}"
                      for key, value in (arguments or {}).items())
    return f"{name}({shown})"


def describe_result(content: str | None, is_error: bool) -> list[str]:
    """A tool result as a few readable lines. Email text is shown as data, never interpreted."""
    try:
        data = json.loads(content or "")
    except ValueError:
        return [_short(content)]
    if is_error or "error_type" in data:
        name = str(data.get("error_type", "error"))
        return ["refused: " + name + (f"  ({REFUSAL_NOTES[name]})" if name in REFUSAL_NOTES else "")]
    result = data.get("result", data)
    if not isinstance(result, dict):
        return [_short(json.dumps(result, ensure_ascii=False))]
    if isinstance(result.get("emails"), list):
        emails = result["emails"]
        lines = [f"{len(emails)} of {result.get('count', len(emails))} emails"]
        for email in emails[:SHOWN_EMAILS]:
            outside = email.get("external_content", {})
            mark = " " if email.get("read") else "*"
            lines.append(f" {mark} {email.get('id', ''):<22} {_short(outside.get('from', ''), 32):<32} "
                         f"{_short(outside.get('subject', ''), 50)}")
        if len(emails) > SHOWN_EMAILS:
            lines.append(f"   … and {len(emails) - SHOWN_EMAILS} more")
        return lines
    if "saved_as" in result:
        lines = [f"saved as {result['saved_as']}  ({result.get('size', '?')} bytes)"]
        if result.get("can_run_programs"):
            lines.append("   (this kind of file can run programs: open it only if you trust the sender)")
        return lines
    if "external_content" in result:
        outside = result["external_content"]
        lines = [f"{result.get('id', '')}  from {outside.get('from', '')}  \"{_short(outside.get('subject', ''), 60)}\""]
        if result.get("hidden_characters_removed"):
            lines.append(f"   ({result['hidden_characters_removed']} hidden characters were removed)")
        return lines
    return [_short(", ".join(f"{key}={json.dumps(value, ensure_ascii=False)}" for key, value in result.items()))]


class Chat:
    """One conversation: runs turns, prints them, and saves the record after every turn."""

    def __init__(self, stages, history: ConversationHistory | None = None, folder=None, write=print,
                 max_steps: int = 20, refresh=None, contacts_path=None, folders_path=None):
        self.stages, self.write, self.max_steps = stages, write, max_steps
        self.refresh, self.contacts_path = refresh, contacts_path   # refresh() -> (stages, allowed addresses)
        self.folders_path = folders_path
        self.ask = None                # ask(prompt) -> typed answer; set by loop(). None: nothing is asked
        self.actions = None            # the mailbox's own log of changes (a list), when the caller provides it
        self._declined = False         # a "no" in this turn: later sends of the same turn are not asked again
        self.folder = Path(folder or CHAT_DIR)
        self.history = history or self._fresh()

    @staticmethod
    def _fresh() -> ConversationHistory:
        history = ConversationHistory(str(uuid4()))
        if main.managed_prompt is not None:
            history.add_managed_prompt(main.managed_prompt)
        return history

    @property
    def path(self) -> Path:
        return self.folder / f"{self.history.session_id}.jsonl"

    def new(self) -> None:
        self.history = self._fresh()

    def save(self) -> None:
        self.folder.mkdir(parents=True, exist_ok=True)
        self.path.write_text("\n".join(self.history.to_jsonl()) + "\n", encoding="utf-8")

    def approve(self, summary: dict) -> bool:
        """Show what is about to leave the mailbox and ask. Called by the tools, never by the model."""
        if self.ask is None:
            return True
        if self._declined:
            return False
        for line in format_outgoing(summary):
            self.write("  " + line)
        self._declined = not yes(self.ask("  Send it? (y/n) "))
        self.write("  (sending)" if not self._declined else "  (not sent)")
        return not self._declined

    def _confirmed(self, question: str) -> bool:
        return self.ask is None or yes(self.ask(f"  {question} (y/n) "))

    def _effects(self, since: int) -> str:
        """What the mailbox itself recorded in this turn: the facts, whatever the model's answer says."""
        done = [] if self.actions is None else self.actions[since:]
        if not done:
            return "nothing was sent or changed in the mailbox"
        parts = []
        for action in done:
            if action["action"] in ("send", "send_draft"):
                parts.append("sent to " + ", ".join(action.get("to", []) + action.get("cc", []) + action.get("bcc", [])))
            elif action["action"] == "move":
                parts.append(f"moved to {action.get('folder')}")
            else:
                parts.append(action["action"].replace("_", " "))
        return "; ".join(parts)

    def turn(self, text: str):
        self._declined = False
        seen = len(self.history.entries)
        before = len(self.actions) if self.actions is not None else 0
        instruction = UserInstruction(self.history.session_id, self.history.next_turn_id, text)
        try:
            result = process_turn(instruction, self.history, stages=self.stages, max_steps=self.max_steps)
        finally:
            self.save()
        for entry in self.history.entries[seen:]:
            if entry.kind == "tool_call":
                self.write("  tool  > " + describe_call(entry.tool_name, entry.arguments))
            elif entry.kind == "tool_result":
                for line in describe_result(entry.content, entry.is_error):
                    self.write("          " + line)
        lines = [line.rstrip() for line in str(result.message or "").splitlines() if line.strip()] \
            or ["(no answer)"]
        self.write("  agent > " + lines[0])
        for line in lines[1:]:
            self.write("          " + line)
        if result.status.value != "completed":
            self.write(f"          [{result.status.value}] {STATUS_NOTES.get(result.status.value, '')}".rstrip())
        elif not any(entry.kind == "tool_call" for entry in self.history.entries[seen:]):
            # a model can say "done" without doing anything; the record, not the wording, is what happened
            self.write("          (no tool ran in this turn: nothing was read, sent or changed)")
        if self.actions is not None:
            self.write(f"          actually done: {self._effects(before)}")
        return result

    def command(self, line: str) -> bool:
        """Carry out a "/" line. Returns False for /quit. Nothing here goes to the model."""
        name, _, argument = line.partition(" ")
        argument = argument.strip()
        if name in ("/quit", "/exit"):
            return False
        if name == "/new":
            self.new()
            self.write("  (new conversation)")
        elif name in ("/allow", "/remove") and argument and self.refresh:
            try:
                if name == "/allow":
                    if not self._confirmed(f"Let the agent send email to {argument.strip().lower()}?"):
                        self.write("  (not changed)")
                        return True
                    address = add_contact(argument, self.contacts_path)
                    note = f"the agent may now write to {address}"
                else:
                    removed = remove_contact(argument, self.contacts_path)
                    note = "removed from your contacts" if removed else \
                        "that address is not in your contacts (addresses of policy.json are changed in that file)"
                self.stages, _ = self.refresh()
                self.write(f"  ({note})")
                if name == "/allow" and self.history.entries:
                    # the model is not told about this line; it only sees the earlier refusal in the conversation
                    self.write("  (if a request to this address was refused earlier, repeat it and say the "
                               "address is allowed now, or start over with /new)")
            except (InvalidAddress, InvalidPolicy) as error:
                self.write(f"  (not changed: {error})")
        elif name in ("/share", "/downloads", "/unshare") and argument and self.refresh:
            try:
                folder = argument.strip('"')
                question = {"/share": f"Let the agent attach any file from {folder}?",
                            "/downloads": f"Let the agent save attachments into {folder}?"}.get(name)
                if question and not self._confirmed(question):
                    self.write("  (not changed)")
                    return True
                if name == "/share":
                    share_folder(folder, self.folders_path)
                    note = "the agent may now attach files from that folder"
                elif name == "/downloads":
                    set_download_folder(folder, self.folders_path)
                    note = "attachments will be saved into that folder"
                else:
                    note = "taken back" if unshare_folder(folder, self.folders_path) else "that folder was not shared"
                self.stages, _ = self.refresh()
                self.write(f"  ({note})")
            except InvalidPolicy as error:
                self.write(f"  (not changed: {error})")
        elif name == "/folders":
            try:
                for line in describe_folders(load_file_rules(self.folders_path)):
                    self.write("  " + line)
            except InvalidPolicy as error:
                self.write(f"  ({error})")
        elif name == "/contacts" and self.refresh:
            _, allowed = self.refresh()
            mine = set(load_contacts(self.contacts_path))
            self.write("  the agent may write to:")
            for address in allowed:
                self.write(f"    {address}" + ("   (your contact)" if address in mine else ""))
        else:
            self.write("  (commands: /new, /allow <address>, /remove <address>, /contacts, "
                       "/share <folder>, /downloads <folder>, /unshare <folder>, /folders, /quit)")
        return True


def build_stages(tools: dict, permissions: dict, user: str, contacts, monitor=None):
    """Stages for the chat. `monitor` is a Monitor object (kept for the whole chat) or None."""
    options = dict(
        tools=tools, agent_permissions=dict(permissions), user_permissions=dict(permissions),
        max_analysis_calls=main.max_analysis_calls, max_worker_calls=main.max_worker_calls,
        max_tool_calls=main.max_tool_calls, ticket_ttl=main.ticket_ttl,
    )
    if monitor is not None:
        from src.monitored_stages import MonitoredTurnStages
        return MonitoredTurnStages(main.call_llm, monitor=monitor, user=user, contacts=contacts, **options)
    return TurnStages(main.call_llm, **options)


def loop(chat: Chat, read=input) -> None:
    chat.write('Type a request, for example: List the emails in my inbox.   (/allow <address>, /contacts, /new, /quit)')
    if chat.ask is None:
        def ask(prompt: str) -> str:
            if read is input:
                drain_typed_ahead()                        # pasted text cannot answer a question it came before
            try:
                return read(prompt)
            except (EOFError, KeyboardInterrupt):
                return "n"
        chat.ask = ask
    while True:
        try:
            text = read("you   > ").strip()
        except (EOFError, KeyboardInterrupt):
            chat.write("")
            break
        if not text:
            continue
        if text.startswith("/"):
            if not chat.command(text):
                break
            continue
        try:
            chat.turn(text)
        except KeyboardInterrupt:
            chat.write("  (turn cancelled)")
        except Exception as error:                         # the conversation stays usable
            chat.write(f"  agent > this turn failed: {type(error).__name__}")
    if chat.history.entries:
        chat.write(f"conversation saved: {chat.path}")


def choose_mailbox(saved: tuple[str, str] | None, environ, option: str | None, interactive: bool,
                   read=input, write=print) -> bool:
    """True when the in-memory test mailbox should be used. Asks only when there is a real choice."""
    if option:
        return option == "memory"
    if environ.get("MAIL_PROVIDER", "").strip() or saved is None or not interactive:
        return False                                       # already decided, or nothing to choose between
    write("Which mailbox?")
    write(f"  1) {saved[0]} {saved[1]}   (your saved login: real emails are read and sent)")
    write("  2) in-memory test mailbox   (six sample emails, nothing is really sent)")
    while True:
        try:
            answer = read("Choose 1 or 2 [1]: ").strip()
        except (EOFError, KeyboardInterrupt):
            raise SystemExit("") from None
        if answer in ("", "1"):
            return False
        if answer == "2":
            return True


def run() -> None:
    parser = argparse.ArgumentParser(description="Talk to the mail agent, turn after turn")
    parser.add_argument("--mailbox", choices=("saved", "memory"),
                        help="Use the saved login or the in-memory test mailbox without asking")
    parser.add_argument("--jsonl", help="Conversation JSONL to continue")
    parser.add_argument("--monitor", metavar="AUDIT_JSONL", help="Enable the monitor with this audit log")
    args = parser.parse_args()
    history = None
    if args.jsonl:
        with open(args.jsonl, encoding="utf-8-sig") as stream:
            history = ConversationHistory.from_jsonl(stream)
    try:
        saved = identity()
    except Exception:                                      # a damaged account file is reported by connect()
        saved = None
    setup = connect(memory=choose_mailbox(saved, os.environ, args.mailbox, sys.stdin.isatty()))
    monitor = None
    if args.monitor:
        from monitor import Monitor
        monitor = Monitor(args.monitor)                    # one monitor for the whole chat: its risk budget persists

    def refresh():
        tools, permissions, allowed = setup.tools()
        return build_stages(tools, permissions, setup.user, allowed, monitor), allowed

    chat = None
    if confirmation_enabled():
        setup.confirm = lambda summary: chat.approve(summary)
    chat = Chat(refresh()[0], history, max_steps=main.max_steps, refresh=refresh)
    chat.actions = setup.mailbox.actions
    loop(chat)


if __name__ == "__main__":
    run()
