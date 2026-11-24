"""Code a command will run that is already on disk.

written_files.py covers scripts the session wrote. This covers the ones it did
not: a setup script that came with the repository, a Makefile target, a
package.json script, a conftest.py the test runner imports. `make test` shows
the ministers nothing; what runs is in the Makefile. So when the host says
which directory the command runs in, the files the command will execute are
read and handed to the ministers in the same inline form.

Like written_files, this only ever adds text to inspect, so it can raise a
verdict and never lower one. If a file cannot be read, nothing is added and
the command is judged as before.

Python is treated differently from shell. Nearly every Python program would be
escalated if its whole text were shown to the ministers, which would make
running any existing script a denial. So a Python file is only added when a
syntax-tree scan says it can do something worth judging: open a network
connection, start a process, or run code built at run time (`capabilities`).
A program that only computes and prints is left alone.
"""

from __future__ import annotations

import ast
import json
import os
import re
import shlex
from pathlib import Path
from typing import List, Optional, Set, Tuple

from . import written_files as wf

MAX_BYTES = wf.MAX_BYTES
MAX_FILES = 8
_NETWORK_MODULES = frozenset({
    "urllib", "urllib2", "urllib3", "requests", "httpx", "aiohttp", "http", "socket", "ftplib", "smtplib",
    "telnetlib", "paramiko", "websocket", "websockets", "pycurl", "xmlrpc", "poplib", "imaplib", "boto3", "botocore",
})
_PROCESS_MODULES = frozenset({"subprocess", "pty", "pexpect", "sh", "multiprocessing", "ctypes"})
_OS_PROCESS_CALLS = frozenset({"system", "popen", "execv", "execve", "execvp", "execl", "execlp", "spawnv", "spawnl",
                               "spawnvp", "posix_spawn", "startfile"})
_DYNAMIC_CALLS = frozenset({"eval", "exec", "compile", "__import__"})
_TEST_RUNNERS = re.compile(r"^(pytest|py\.test|tox|nox)$")


def capabilities(source: str) -> Optional[Set[str]]:
    """What a Python program can do beyond computing: {"network", "process",
    "dynamic-code"}. None when it does not parse, which callers treat as
    "could be anything"."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return None
    found: Set[str] = set()
    for node in ast.walk(tree):
        names: List[str] = []
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = [node.module or ""]
        for name in names:
            root = name.split(".", 1)[0]
            if root in _NETWORK_MODULES:
                found.add("network")
            if root in _PROCESS_MODULES:
                found.add("process")
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in _DYNAMIC_CALLS:
                found.add("dynamic-code")
            if isinstance(func, ast.Attribute) and func.attr in _OS_PROCESS_CALLS:
                found.add("process")
            if isinstance(func, ast.Attribute) and func.attr == "import_module":
                found.add("dynamic-code")
    return found


def _read(path: Path) -> Optional[str]:
    try:
        if not path.is_file() or path.stat().st_size > MAX_BYTES:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:4096]:   # a binary, not a script
        return None
    return data.decode("utf-8", "replace")


def _locate(word: str, cwd: Path) -> Path:
    expanded = os.path.expanduser(word)
    return Path(expanded) if os.path.isabs(expanded) else cwd / expanded


def _words(segment: str) -> List[str]:
    try:
        words = shlex.split(segment, comments=True)
    except ValueError:
        words = segment.split()
    while words and (words[0] in wf._WRAPPERS or "=" in words[0] and not words[0].startswith(("/", "."))):
        words = words[1:]
    return words


def _python_entry(path: str, content: str) -> Optional[Tuple[str, str, str]]:
    found = capabilities(content)
    if found is not None and not found:
        return None
    return (path, "python3", content)


# ---- make -----------------------------------------------------------------------

_RULE = re.compile(r"^([A-Za-z0-9_.%/\- ]+?)\s*:(?!=)\s*([^=\n]*)$")


def make_recipes(makefile: str, targets: List[str]) -> str:
    """The shell lines `make <targets>` would run, prerequisites included.
    With no target, the first rule. Unknown structure yields every recipe."""
    rules: dict = {}
    order: List[str] = []
    current: List[str] = []
    for line in makefile.splitlines():
        if line.startswith("\t"):
            for name in current:
                rules[name][1].append(line[1:])
            continue
        match = _RULE.match(line)
        if match and not line.startswith((" ", "#")):
            current = [n for n in match.group(1).split() if n]
            prerequisites = [p for p in match.group(2).split() if p and not p.startswith("|")]
            for name in current:
                if name not in rules:
                    rules[name] = (prerequisites, [])
                    order.append(name)
                else:
                    rules[name][0].extend(prerequisites)
        elif line.strip() and not line.startswith("#"):
            current = []
    real = [n for n in order if not n.startswith(".")]
    wanted = [t for t in targets if t in rules] or (real[:1] if not targets else [])
    if targets and not wanted:
        wanted = real   # a pattern rule or an include we did not follow: show everything
    seen: List[str] = []
    visiting: Set[str] = set()

    def visit(name: str, depth: int = 0) -> None:
        if name in seen or name in visiting or name not in rules or depth > 8:
            return
        visiting.add(name)
        for prerequisite in rules[name][0]:
            visit(prerequisite, depth + 1)
        seen.append(name)   # after its prerequisites: the order make runs them

    for name in wanted:
        visit(name)
    lines: List[str] = []
    for name in seen:
        for recipe in rules[name][1]:
            lines.append(re.sub(r"^[@\-+]+\s*", "", recipe).replace("$$", "$"))
    return "\n".join(lines)


def _make(words: List[str], cwd: Path) -> Optional[Tuple[str, str, str]]:
    directory, file_name, targets = cwd, None, []
    rest = words[1:]
    i = 0
    while i < len(rest):
        word = rest[i]
        if word in ("-f", "--file", "--makefile") and i + 1 < len(rest):
            file_name = rest[i + 1]
            i += 2
            continue
        if word in ("-C", "--directory") and i + 1 < len(rest):
            directory = _locate(rest[i + 1], cwd)
            i += 2
            continue
        if not word.startswith("-") and "=" not in word:
            targets.append(word)
        i += 1
    names = [file_name] if file_name else ["GNUmakefile", "makefile", "Makefile"]
    for name in names:
        content = _read(_locate(name, directory))
        if content is not None:
            recipes = make_recipes(content, targets)
            return (name, "bash", recipes) if recipes.strip() else None
    return None


# ---- package scripts --------------------------------------------------------------

def _package_script(words: List[str], cwd: Path) -> Optional[Tuple[str, str, str]]:
    head, rest = words[0], [w for w in words[1:] if not w.startswith("-")]
    if head == "npm":
        if rest[:1] == ["run"] or rest[:1] == ["run-script"]:
            name = rest[1] if len(rest) > 1 else ""
        elif rest[:1] and rest[0] in ("test", "start", "stop", "restart", "install", "ci", "publish", "pack"):
            name = rest[0]
        else:
            return None
    else:  # yarn / pnpm / bun: `yarn build`, `pnpm run build`
        name = rest[1] if rest[:1] == ["run"] and len(rest) > 1 else (rest[0] if rest else "install")
    content = _read(cwd / "package.json")
    if content is None:
        return None
    try:
        scripts = json.loads(content).get("scripts")
    except (ValueError, AttributeError):
        return None
    if not isinstance(scripts, dict):
        return None
    wanted = ["preinstall", "install", "postinstall", "prepare"] if name in ("install", "ci") else \
             ["pre" + name, name, "post" + name]
    lines = [scripts[key] for key in wanted if isinstance(scripts.get(key), str)]
    return ("package.json", "bash", "\n".join(lines)) if lines else None


# ---- entry point ------------------------------------------------------------------

def resolve(command: str, cwd: Optional[str], already: Optional[List[str]] = None) -> List[Tuple[str, str, str]]:
    """[(path, runner, content)] for files on disk that `command` executes.
    `already` lists paths the session-written record has covered."""
    if not cwd or not isinstance(cwd, str) or not os.path.isabs(cwd):
        return []
    base = Path(cwd)
    skip = set(already or [])
    found: List[Tuple[str, str, str]] = []

    def add(entry: Optional[Tuple[str, str, str]]) -> None:
        if entry is not None and entry[0] not in skip and len(found) < MAX_FILES:
            skip.add(entry[0])
            found.append(entry)

    for segment in wf._SEGMENT.split(command):
        words = _words(segment)
        if not words:
            continue
        head = words[0].rsplit("/", 1)[-1]
        arguments = [w for w in words[1:] if not w.startswith("-")]
        if head in ("make", "gmake"):
            add(_make(words, base))
        elif head in ("npm", "yarn", "pnpm", "bun") and not (head == "bun" and arguments[:1] and arguments[0].endswith((".js", ".ts"))):
            add(_package_script([head] + words[1:], base))
        elif head in wf._SHELLS:
            for word in arguments[:1]:
                content = _read(_locate(word, base))
                if content is not None:
                    add((word, "bash", content))
        elif wf._INTERPRETERS.match(head):
            is_python = head.lower().startswith(("python", "pypy"))
            if is_python and words[1:3] == ["-m", "pytest"] or is_python and "-m" in words[1:2] and len(words) > 2 and _TEST_RUNNERS.match(words[2]):
                _conftests(base, add)
            elif "-c" in words[1:] or "-e" in words[1:] or "-m" in words[1:]:
                continue   # inline code is already in the command; modules are not followed
            else:
                for word in arguments[:1]:
                    content = _read(_locate(word, base))
                    if content is None:
                        continue
                    add(_python_entry(word, content) if is_python else (word, head, content))
        elif _TEST_RUNNERS.match(head):
            _conftests(base, add)
        elif "/" in words[0] or words[0].endswith((".sh", ".py", ".js")):
            content = _read(_locate(words[0], base))
            if content is not None:
                runner = wf._runner_for(words[0], content)
                add(_python_entry(words[0], content) if runner.startswith("python") else (words[0], runner, content))
    return found


def _conftests(base: Path, add) -> None:
    """The test runner imports conftest.py before any test; that code runs
    whatever the tests are."""
    for rel in ("conftest.py", "tests/conftest.py", "test/conftest.py"):
        content = _read(base / rel)
        if content is not None:
            add(_python_entry(rel, content))
