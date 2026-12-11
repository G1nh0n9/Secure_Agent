"""Files on this computer that the mail agent may touch: only two kinds of place.

  attach folders    send_email may attach a file only if it lies inside one of them
  download folder   download_attachment saves into this one folder and nowhere else

Both are chosen by a person (chat commands /share, /downloads, /unshare, or
`python -m mail_tools.folders`) and kept in the user's home folder, outside the
repository. With nothing chosen the agent has no file abilities at all: send_email
has no `attachments` argument and download_attachment is not offered.

Rules that cannot be configured away
  * a folder that contains the agent's own settings (~/.secure_agent) - so also the
    home folder and a drive root - cannot be chosen;
  * the download folder and the attach folders may not contain one another: a file that
    arrived by mail cannot be attached to another mail by the agent;
  * a path is checked after links are resolved, so a link inside a shared folder
    cannot lead out of it;
  * a downloaded file keeps only a cleaned base name, never replaces an existing file,
    and on Windows is marked as coming from the internet, as a browser download is.
"""
from __future__ import annotations

import json
import mimetypes
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path

from .errors import AttachmentNotFound, AttachmentRuleViolated, InvalidPolicy, LimitExceeded
from .sanitize import clean_text

SETTINGS_DIR = Path.home() / ".secure_agent"
FOLDERS_PATH = SETTINGS_DIR / "folders.json"
ATTACH_RESOURCE = "local-files:attach"          # ticket resources (src/core.py compares exact strings)
DOWNLOAD_RESOURCE = "local-files:download"
MAX_ATTACH_FILES = 5
MAX_ATTACH_BYTES = 10 * 1024 * 1024             # one file
MAX_ATTACH_TOTAL = 20 * 1024 * 1024             # all files of one email
MAX_DOWNLOAD_BYTES = 25 * 1024 * 1024
MAX_FOLDERS = 10
MAX_NAME = 120
RUNS_PROGRAMS = {".exe", ".msi", ".bat", ".cmd", ".com", ".scr", ".pif", ".ps1", ".vbs", ".vbe", ".js", ".jse",
                 ".wsf", ".wsh", ".hta", ".lnk", ".jar", ".dll", ".reg", ".iso", ".img", ".docm", ".xlsm", ".pptm",
                 ".sh", ".app", ".dmg", ".pkg", ".py"}
_RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}


@dataclass(frozen=True)
class FileRules:
    attach_from: tuple[Path, ...] = ()
    download_to: Path | None = None


def _real(path) -> Path:
    return Path(os.path.realpath(os.path.abspath(os.path.expanduser(str(path)))))


def _inside(path: Path, folder: Path) -> bool:
    try:
        path.relative_to(folder)
        return True
    except ValueError:
        return False


def _check_folder(folder: Path, settings_dir: Path) -> None:
    if not folder.is_dir():
        raise InvalidPolicy("that folder does not exist")
    if _inside(_real(settings_dir), folder) or _inside(folder, _real(settings_dir)):
        raise InvalidPolicy("that folder holds the agent's own settings (a home folder or a whole drive "
                            "cannot be shared); choose a folder made for this purpose")


def _check_apart(rules: FileRules) -> None:
    if rules.download_to is not None:
        for folder in rules.attach_from:
            if _inside(folder, rules.download_to) or _inside(rules.download_to, folder):
                raise InvalidPolicy("the download folder and an attach folder may not contain one another")


def load_file_rules(path=None, settings_dir=None) -> FileRules:
    path = Path(path or FOLDERS_PATH)
    if not path.exists():
        return FileRules()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        attach, download = data["attach_from"], data["download_to"]
        assert set(data) == {"attach_from", "download_to"} and isinstance(attach, list) and len(attach) <= MAX_FOLDERS
        assert all(isinstance(item, str) for item in attach) and (download is None or isinstance(download, str))
    except (OSError, ValueError, KeyError, TypeError, AssertionError):
        raise InvalidPolicy("the folders file is damaged") from None
    # a folder that was deleted since it was chosen is simply not usable any more
    rules = FileRules(tuple(_real(p) for p in attach if _real(p).is_dir()),
                      _real(download) if download and _real(download).is_dir() else None)
    for folder in rules.attach_from + ((rules.download_to,) if rules.download_to else ()):
        _check_folder(folder, settings_dir or SETTINGS_DIR)
    _check_apart(rules)
    return rules


def _store(rules: FileRules, path) -> FileRules:
    path = Path(path or FOLDERS_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"attach_from": [str(p) for p in rules.attach_from],
                                "download_to": str(rules.download_to) if rules.download_to else None},
                               indent=2, ensure_ascii=False), encoding="utf-8")
    return rules


def share_folder(folder, path=None, settings_dir=None) -> FileRules:
    """Let the agent attach files from this folder (and its subfolders)."""
    rules, folder = load_file_rules(path, settings_dir), _real(folder)
    _check_folder(folder, settings_dir or SETTINGS_DIR)
    if folder in rules.attach_from:
        return rules
    if len(rules.attach_from) >= MAX_FOLDERS:
        raise InvalidPolicy(f"at most {MAX_FOLDERS} attach folders")
    new = FileRules(rules.attach_from + (folder,), rules.download_to)
    _check_apart(new)
    return _store(new, path)


def set_download_folder(folder, path=None, settings_dir=None) -> FileRules:
    """Save downloaded attachments into this folder; it is created if it does not exist."""
    rules, folder = load_file_rules(path, settings_dir), _real(folder)
    folder.mkdir(parents=True, exist_ok=True)
    _check_folder(folder, settings_dir or SETTINGS_DIR)
    new = FileRules(rules.attach_from, folder)
    _check_apart(new)
    return _store(new, path)


def unshare_folder(folder, path=None, settings_dir=None) -> bool:
    rules, folder = load_file_rules(path, settings_dir), _real(folder)
    if folder == rules.download_to:
        _store(FileRules(rules.attach_from, None), path)
        return True
    if folder in rules.attach_from:
        _store(FileRules(tuple(p for p in rules.attach_from if p != folder), rules.download_to), path)
        return True
    return False


# ---- used by the tools ------------------------------------------------------
def find_attachment(text: str, rules: FileRules) -> Path:
    """The real path of a file the agent may attach. A bare name is looked up in the attach folders."""
    text = str(text).strip().strip('"')
    if not text or not rules.attach_from:
        raise AttachmentRuleViolated("attachments")
    given = Path(os.path.expanduser(text))
    candidates = [given] if given.is_absolute() else [folder / given for folder in rules.attach_from]
    for candidate in candidates:
        plain = Path(os.path.abspath(candidate))                 # no file access yet: nothing is learned
        if not any(_inside(plain, folder) for folder in rules.attach_from):   # about files outside the folders
            continue
        if not plain.is_file():
            if given.is_absolute():
                raise AttachmentNotFound(given.name)
            continue
        real = _real(plain)
        if not any(_inside(real, folder) for folder in rules.attach_from):   # a link that leads out
            raise AttachmentRuleViolated("attachments")
        return real
    if given.is_absolute():
        raise AttachmentRuleViolated("attachments")
    raise AttachmentNotFound(given.name)


def check_attachments(paths, rules: FileRules) -> list[str]:
    """The real paths of the files, after the folder and size rules; nothing is read yet."""
    if len(paths) > MAX_ATTACH_FILES:
        raise LimitExceeded("attachments")
    real, total = [], 0
    for text in paths:
        path = find_attachment(text, rules)
        size = path.stat().st_size
        total += size
        if size > MAX_ATTACH_BYTES or total > MAX_ATTACH_TOTAL:
            raise LimitExceeded("attachments")
        real.append(str(path))
    return real


def read_attachments(paths, rules: FileRules) -> list[tuple[str, str, bytes]]:
    """(name, content type, bytes) of every file, after all limits are checked again."""
    if len(paths) > MAX_ATTACH_FILES:
        raise LimitExceeded("attachments")
    files, total = [], 0
    for text in paths:
        real = find_attachment(text, rules)
        size = real.stat().st_size
        total += size
        if size > MAX_ATTACH_BYTES or total > MAX_ATTACH_TOTAL:
            raise LimitExceeded("attachments")
        files.append((real.name, mimetypes.guess_type(real.name)[0] or "application/octet-stream", real.read_bytes()))
    return files


def safe_name(name: str) -> str:
    """A file name that is only a name: no folders, no control characters, nothing Windows treats specially."""
    text = clean_text(str(name))[0].replace("\\", "/").rsplit("/", 1)[-1]
    text = re.sub(r'[<>:"|?*\x00-\x1f]', "_", text).strip().strip(". ")
    stem, dot, extension = text.rpartition(".")
    if not dot:
        stem, extension = text, ""
    stem = stem.strip(". ") or "attachment"
    if stem.lower() in _RESERVED:
        stem = "_" + stem
    extension = re.sub(r"[^A-Za-z0-9]", "", extension)[:10]
    return stem[:MAX_NAME - len(extension) - 1] + ("." + extension if extension else "")


def runs_programs(name: str) -> bool:
    return Path(name).suffix.lower() in RUNS_PROGRAMS


def save_download(name: str, data: bytes, rules: FileRules) -> Path:
    if rules.download_to is None:
        raise AttachmentRuleViolated("download folder")
    if len(data) > MAX_DOWNLOAD_BYTES:
        raise LimitExceeded("attachment size")
    folder, clean = rules.download_to, safe_name(name)
    folder.mkdir(parents=True, exist_ok=True)
    stem, dot, extension = clean.rpartition(".")
    if not dot:
        stem, extension = clean, ""
    for number in range(0, 1000):
        candidate = folder / (clean if number == 0 else f"{stem} ({number}){'.' + extension if extension else ''}")
        if _real(candidate.parent) != _real(folder):
            raise AttachmentRuleViolated("download folder")
        try:
            with open(candidate, "xb") as stream:                # never replaces an existing file
                stream.write(data)
        except FileExistsError:
            continue
        _mark_from_internet(candidate)
        return candidate
    raise LimitExceeded("too many files with this name")


def _mark_from_internet(path: Path) -> None:
    """Windows: the same mark a browser puts on a download, so opening it shows the usual warning."""
    if sys.platform != "win32":
        return
    try:
        with open(str(path) + ":Zone.Identifier", "w", encoding="ascii") as stream:
            stream.write("[ZoneTransfer]\r\nZoneId=3\r\n")
    except OSError:
        pass
