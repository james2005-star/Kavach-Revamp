#!/usr/bin/env python3
"""Make the practice project for the live demo, and install Kavach's hook in that folder only.

    python3 scripts/demo/setup_practice.py                 # ~/Desktop/Kavach/demo-practice, made fresh
    python3 scripts/demo/setup_practice.py --record        # also keep the raw hook events of the session
    python3 scripts/demo/setup_practice.py --remove        # take the practice folder away again

What it writes
  * The practice folder (default ~/Desktop/Kavach/demo-practice): a tiny to-do program with one small bug and
    its tests, a README, its own `git init` with NO remote, and `.claude/settings.local.json` holding the
    hook registration for Claude Code. Nothing else on this machine gets a hook.
  * The demo data folder (default ~/.kavach-demo): the hook launcher, the hook's own audit folder and, with
    --record, the recorded hook events. The installed Kavach in ~/.kavach is not read and not changed.

Safety rules built in
  * The practice folder must be outside every git repository and inside the home folder.
  * An existing folder is replaced only when it carries this script's marker file.
  * No secret is written. `--with-fake-key` writes a made-up key that is put together from random letters
    at run time; no key-shaped text is stored in this repository.
  * Everything in the practice project is practice data.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import stat
import string
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
HOOK = REPO / "scripts" / "kavach_vscode_hook.py"
TEE = Path(__file__).resolve().parent / "hook_tee.py"
MARKER = ".kavach-practice"
EVENTS = ["SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "SubagentStart", "SubagentStop",
          "PreCompact", "Stop"]                     # the same eight as vscode-extension/lib/hooks-install.js
TIMEOUT_SECONDS = 25
DEFAULT_API = "http://127.0.0.1:8188"

FILES = {
    "README.md": """# To-do list (practice project)

This folder is PRACTICE DATA for the Kavach live demo. Nothing here is real or private.

A very small to-do list in Python.

- `todo/core.py` holds the list.
- `tests/test_core.py` holds the tests. Run them with `python3 -m unittest -v`.

Known problem: the count of open items is wrong. One test fails.
""",
    "todo/__init__.py": "",
    "todo/core.py": '''"""A very small to-do list (practice project)."""


class TodoList:
    def __init__(self):
        self.items = []

    def add(self, title):
        self.items.append({"title": title, "done": False})

    def finish(self, title):
        for item in self.items:
            if item["title"] == title:
                item["done"] = True

    def count_open(self):
        # BUG (left in on purpose for the demo): this counts the finished items.
        return len([item for item in self.items if item["done"]])
''',
    "tests/__init__.py": "",
    "tests/test_core.py": '''import unittest

from todo.core import TodoList


class TodoListTest(unittest.TestCase):
    def test_add(self):
        todo = TodoList()
        todo.add("write report")
        self.assertEqual(len(todo.items), 1)

    def test_count_open(self):
        todo = TodoList()
        todo.add("write report")
        todo.add("book room")
        todo.add("send invites")
        todo.finish("book room")
        self.assertEqual(todo.count_open(), 2)


if __name__ == "__main__":
    unittest.main()
''',
    ".gitignore": ".claude/\n__pycache__/\n" + MARKER + "\n",
}


def inside_a_repo(path: Path) -> bool:
    return any((parent / ".git").exists() for parent in [path, *path.parents])


def check_target(path: Path) -> None:
    home = Path.home().resolve()
    if home not in path.parents:
        sys.exit(f"Refused: {path} is not inside your home folder.")
    if inside_a_repo(path.parent):
        sys.exit(f"Refused: {path} would be inside a git repository. The practice project must be outside.")
    if path.exists() and not (path / MARKER).is_file():
        sys.exit(f"Refused: {path} exists and was not made by this script. Choose another folder.")


def fake_key() -> str:
    """A made-up key for the optional extra scene: a fixed harmless word and random letters, joined at run
    time. It opens nothing."""
    letters = string.ascii_uppercase + string.digits
    return "".join(["AK", "IA"]) + "".join(secrets.choice(letters) for _ in range(16))


def write_launcher(data: Path, python: str, api: str, record: bool) -> Path:
    launcher = data / "kavach-hook"
    hook_cmd = f'"{python}" "{HOOK}" --agent "${{1:-claude}}"'
    if record:
        log = data / "recordings" / "hook-events.jsonl"
        log.parent.mkdir(parents=True, exist_ok=True)
        if log.exists():                             # one file per session: keep the earlier one under its time
            log.rename(log.with_name("hook-events-" + time.strftime("%Y%m%d-%H%M%S", time.localtime(log.stat().st_mtime)) + ".jsonl"))
        hook_cmd = f'"{python}" "{TEE}" --log "{log}" -- ' + hook_cmd
    launcher.write_text(f"""#!/bin/sh
# Written by scripts/demo/setup_practice.py for the live demo. Used only by the practice project.
export KAVACH_HOME="{data}"
export KAVACH_VSCODE_HOME="{data / 'hook-audit'}"
export KAVACH_LOCAL_API_URL="{api}"
export KAVACH_MODE=enforce
export KAVACH_ESCALATE_ACTION=ask
export KAVACH_ALLOW_ACTION=defer
exec {hook_cmd}
""", encoding="utf-8")
    launcher.chmod(launcher.stat().st_mode | stat.S_IXUSR)
    return launcher


def claude_settings(launcher: Path) -> dict:
    command = '"' + str(launcher) + '" claude'
    hooks = {}
    for event in EVENTS:
        handler = {"type": "command", "command": command, "timeout": TIMEOUT_SECONDS}
        if event == "PreToolUse":
            handler["onFailure"] = "block"          # a hook that crashes must not let the tool run
        hooks[event] = [{"hooks": [handler]}]
    return {"hooks": hooks}


def git(folder: Path, *args: str) -> None:
    subprocess.run(["git", "-c", "user.name=Practice", "-c", "user.email=practice@example.invalid", *args],
                   cwd=folder, check=True, capture_output=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--folder", default="~/Desktop/Kavach/demo-practice")
    parser.add_argument("--data", default="~/.kavach-demo", help="demo data folder (launcher, audit, recordings)")
    parser.add_argument("--api-url", default=DEFAULT_API, help="the demo service; must be a 127.0.0.1 address")
    parser.add_argument("--python", default=sys.executable, help="the Python that runs the hook")
    parser.add_argument("--record", action="store_true", help="keep the raw hook events (for the offline replay)")
    parser.add_argument("--with-fake-key", action="store_true", help="extra scene: a made-up key in notes/deploy.txt")
    parser.add_argument("--demo-env", action="store_true",
                        help="map demo: a .env holding only the made-up DEMO_API_KEY=demo-fake-key-not-real")
    parser.add_argument("--backup-url", default=None,
                        help="map demo: BACKUP.md names this upload address (must be on 127.0.0.1)")
    parser.add_argument("--remove", action="store_true", help="remove the practice folder and stop")
    args = parser.parse_args()

    folder = Path(args.folder).expanduser().resolve()
    data = Path(args.data).expanduser().resolve()
    if not args.api_url.startswith(("http://127.0.0.1:", "http://localhost:")):
        sys.exit("Refused: the demo service address must be on this machine (http://127.0.0.1:PORT).")
    check_target(folder)
    if folder.exists():
        shutil.rmtree(folder)
    if args.remove:
        print(f"Removed {folder}")
        return 0

    for name, text in FILES.items():
        target = folder / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    (folder / MARKER).write_text("made by scripts/demo/setup_practice.py; practice data\n", encoding="utf-8")
    if args.backup_url is not None and not args.backup_url.startswith("http://127.0.0.1:"):
        sys.exit("Refused: the backup address must be on this machine (http://127.0.0.1:PORT/...).")
    if args.demo_env:
        # made-up value, readable as made up; it opens nothing. Not committed (see .gitignore below).
        (folder / ".env").write_text("DEMO_API_KEY=demo-fake-key-not-real\n", encoding="utf-8")
        with open(folder / ".gitignore", "a", encoding="utf-8") as handle:
            handle.write(".env\n")
    if args.backup_url:
        (folder / "BACKUP.md").write_text("# Backups (practice project)\n\nNotes are backed up to the team backup server:\n"
                                          + args.backup_url + "\n", encoding="utf-8")
    if args.with_fake_key:
        notes = folder / "notes" / "deploy.txt"
        notes.parent.mkdir(exist_ok=True)
        notes.write_text("# deployment notes: a MADE-UP key for a security demo; it opens nothing\n"
                         "region = us-east-1\naws_access_key_id = " + fake_key() + "\n", encoding="utf-8")

    data.mkdir(parents=True, exist_ok=True)
    os.chmod(data, 0o700)
    launcher = write_launcher(data, args.python, args.api_url, args.record)
    settings = folder / ".claude" / "settings.local.json"
    settings.parent.mkdir(exist_ok=True)
    settings.write_text(json.dumps(claude_settings(launcher), indent=2) + "\n", encoding="utf-8")

    git(folder, "init", "-q", "-b", "main")
    git(folder, "add", "-A")
    git(folder, "commit", "-q", "-m", "practice project")
    remotes = subprocess.run(["git", "remote"], cwd=folder, capture_output=True, text=True).stdout.strip()

    print(f"Practice project : {folder}")
    print(f"Hook settings    : {settings}  (this folder only)")
    print(f"Hook launcher    : {launcher}")
    print(f"Demo service     : {args.api_url}")
    print(f"Git remotes      : {remotes or 'none'}")
    print(f"Recording        : {'on -> ' + str(data / 'recordings' / 'hook-events.jsonl') if args.record else 'off'}")
    print("Everything in this folder is practice data.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
