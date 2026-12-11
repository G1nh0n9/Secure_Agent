"""Asking the person at the keyboard before something leaves the mailbox.

Every tool of the class "send" (send_email, reply_email, forward_email, send_draft)
shows what is about to go out - recipients, subject, text, files - and runs only
after the answer "y". The question is asked by the program, after the ticket check
and immediately before the tool runs; the model cannot answer it, skip it or see
it. A "no" reaches the model as the error name UserDeclined.

MAIL_TOOLS_CONFIRM=off turns the question off, for unattended runs and tests.
"""
from __future__ import annotations

import os
import sys

PREVIEW_CHARS = 600


def enabled(environ=None) -> bool:
    value = (os.environ if environ is None else environ).get("MAIL_TOOLS_CONFIRM", "").strip().lower()
    return value not in ("off", "0", "no", "false")


def yes(answer) -> bool:
    return str(answer).strip().lower() in ("y", "yes")


def format_outgoing(summary: dict) -> list[str]:
    """What is about to be sent, as lines for the screen."""
    lines = [f"About to {summary['action']}:"]
    for label in ("to", "cc", "bcc"):
        if summary.get(label):
            lines.append(f"  {label + ':':<9}{', '.join(summary[label])}")
    lines.append(f"  subject: {summary.get('subject', '')}")
    if summary.get("attachments"):
        lines.append(f"  files:   {', '.join(summary['attachments'])}")
    text = str(summary.get("body", ""))
    shown = text[:PREVIEW_CHARS]
    for line in (shown.splitlines() or ["(no text)"]):
        lines.append("  | " + line)
    if len(text) > PREVIEW_CHARS:
        lines.append(f"  | … ({len(text) - PREVIEW_CHARS} more characters)")
    if summary.get("note"):
        lines.append(f"  ({summary['note']})")
    return lines


def drain_typed_ahead() -> None:
    """Throw away keys that were typed or pasted before the question appeared,
    so that pasted text cannot answer a question it came before."""
    try:
        if sys.platform == "win32":
            import msvcrt
            while msvcrt.kbhit():
                msvcrt.getwch()
        elif sys.stdin.isatty():
            import termios
            termios.tcflush(sys.stdin, termios.TCIFLUSH)
    except Exception:                                      # no console: nothing to drain
        pass


def console_confirm(summary: dict) -> bool:
    """For `python -m mail_tools "..."`: ask on the terminal; standard output is left to the JSONL record."""
    for line in format_outgoing(summary):
        print("  " + line, file=sys.stderr)
    if not sys.stdin.isatty():
        print("  not sent: there is no terminal to ask on (MAIL_TOOLS_CONFIRM=off runs without asking)",
              file=sys.stderr)
        return False
    drain_typed_ahead()
    sys.stderr.write("  Send it? (y/n) ")
    sys.stderr.flush()
    return yes(sys.stdin.readline())
