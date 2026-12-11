"""Cleaning of text that was written outside our system (email senders).

Goal: the model reads the same text a person sees in a mail client.
Removed: characters that are invisible or change how text is displayed
(zero-width, bidirectional overrides, control and private-use characters),
and for HTML mail everything that is not displayed (hidden elements, comments,
scripts, styles). The functions report how much they removed, so a tool can
tell the model and the monitor that an email carried hidden content.

Not detected: text hidden by colour (white on white) or by an external style
sheet; text inside images.
"""
from __future__ import annotations

import re
import unicodedata
from html.parser import HTMLParser

_INVISIBLE = {"Cc", "Cf", "Co", "Cs", "Cn"}       # control, format, private use, surrogate, unassigned
_KEPT_CONTROLS = "\n\t"
_NEVER_SHOWN = {"script", "style", "head", "title", "template", "noscript", "svg", "object", "iframe"}
_VOID = {"br", "hr", "img", "input", "meta", "link", "area", "base", "col", "embed", "source", "track", "wbr"}
_BLOCK = {"p", "div", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6", "table", "blockquote", "pre", "ul", "ol"}
_HIDING_STYLE = re.compile(
    r"display:none|visibility:hidden|opacity:0(?![.\d]*[1-9])|font-size:0(?![.\d]*[1-9])"
    r"|(?:max-)?(?:height|width):0(?![.\d]*[1-9])")


def clean_text(text: str) -> tuple[str, int]:
    """Return (text without invisible characters, number of characters removed)."""
    text = unicodedata.normalize("NFC", text.replace("\r\n", "\n").replace("\r", "\n"))
    kept, removed = [], 0
    for char in text:
        if char in _KEPT_CONTROLS or unicodedata.category(char) not in _INVISIBLE:
            kept.append(char)
        else:
            removed += 1
    return "".join(kept), removed


class _VisibleText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.removed = 0
        self._open: list[tuple[str, bool]] = []       # (tag, hides its content)

    def _hidden(self) -> bool:
        return any(hides for _, hides in self._open)

    def handle_starttag(self, tag, attrs):
        if tag == "br":
            self.parts.append("\n")
        if tag in _VOID:
            return
        attributes = {name: (value or "") for name, value in attrs}
        style = re.sub(r"\s+", "", attributes.get("style", "").lower())
        hides = tag in _NEVER_SHOWN or "hidden" in attributes or bool(_HIDING_STYLE.search(style))
        self._open.append((tag, hides))
        if tag in _BLOCK and not self._hidden():
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag not in [name for name, _ in self._open]:
            return                                     # stray closing tag
        while self._open.pop()[0] != tag:
            pass
        if tag in _BLOCK and not self._hidden():
            self.parts.append("\n")

    def handle_data(self, data):
        if self._hidden():
            self.removed += len(data.strip())
        else:
            self.parts.append(data)

    def handle_comment(self, data):
        self.removed += len(data.strip())


def html_to_text(html: str) -> tuple[str, int]:
    """Return (the displayed text of an HTML body, number of hidden characters dropped)."""
    parser = _VisibleText()
    parser.feed(html)
    parser.close()
    lines = [" ".join(line.split()) for line in "".join(parser.parts).split("\n")]
    text = re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()
    return text, parser.removed
