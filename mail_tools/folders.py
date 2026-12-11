"""Choose the folders the agent may attach files from and download into.

    python -m mail_tools.folders share <folder>        the agent may attach files from it
    python -m mail_tools.folders downloads <folder>    attachments are saved into it
    python -m mail_tools.folders unshare <folder>
    python -m mail_tools.folders list

The chat has the same actions: /share, /downloads, /unshare, /folders.
Only a person can change these; see files.py for the rules.
"""
import sys

from .errors import InvalidPolicy
from .files import load_file_rules, set_download_folder, share_folder, unshare_folder


def describe(rules) -> list[str]:
    lines = ["attach from:"] + [f"  {folder}" for folder in rules.attach_from] if rules.attach_from else \
            ["attach from: (nothing shared: the agent cannot attach files)"]
    lines.append(f"download to: {rules.download_to}" if rules.download_to
                 else "download to: (not set: the agent cannot download attachments)")
    return lines


def run(argv=None) -> None:
    argv = sys.argv[1:] if argv is None else argv
    try:
        if len(argv) == 2 and argv[0] == "share":
            rules = share_folder(argv[1])
        elif len(argv) == 2 and argv[0] == "downloads":
            rules = set_download_folder(argv[1])
        elif len(argv) == 2 and argv[0] == "unshare":
            if not unshare_folder(argv[1]):
                print("that folder was not shared")
            rules = load_file_rules()
        elif argv == ["list"]:
            rules = load_file_rules()
        else:
            sys.exit("usage: python -m mail_tools.folders share|downloads|unshare <folder>  |  list")
    except InvalidPolicy as error:
        sys.exit(f"folders: {error}")
    print("\n".join(describe(rules)))


if __name__ == "__main__":
    run()
