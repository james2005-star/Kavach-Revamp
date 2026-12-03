"""The Reader: tells a minister what is INSIDE a file that is about to be written.

Version 1 reads GitHub Actions workflow files only, and it does not judge anything itself. It hands
the proposed content to zizmor (https://github.com/zizmorcore/zizmor, MIT) on standard input and
returns zizmor's own findings unchanged: audit id, severity, confidence and persona exactly as the
tool gives them, the tool's documentation link, the tool name and its version. Research and sources:
docs/reader-research.md.

How zizmor is called, and why (all flags are zizmor's own, documented in its docs/usage.md):
  -              read the one input from standard input (the content is never written to disk)
  --offline      "will not access the Internet ... will not perform any audits that require online access"
  --no-config    load no configuration file
  --no-ignores   do not honour `# zizmor: ignore[...]` comments (the file under review could carry them)
  --format=json-v1   the versioned machine-readable output
The persona is left at zizmor's default (regular). zizmor is a static tool: "It never executes any
code". The child process gets an almost empty environment, so no GitHub token can reach it.

What the answer means is taken from zizmor's documented exit codes:
  0            "no findings to report"                        -> status "clean"
  11,12,13,14  "one or more findings found"                   -> status "findings"
  anything else (1 error, 2 arguments, 3 no inputs), a time-out, a missing program, output that
  cannot be read, or output that disagrees with the exit code -> status "unavailable"

"unavailable" is not a verdict. The caller then behaves exactly as it did before the Reader existed
(NIST SP 800-53 SC-24, fail in a known state).

Switches (all off unless set):
  KAVACH_READER            on / 1 / true / yes turns the Reader on
  KAVACH_ZIZMOR            path of the zizmor program (else the one found on PATH)
  KAVACH_READER_TIMEOUT_S  seconds one Reader call may take. There is NO built-in value: no source
                           gives one, so the Reader stays off until the operator sets it.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from functools import lru_cache
from typing import Dict, List, Optional, Tuple

TOOL = "zizmor"
_TRUE = ("1", "on", "true", "yes")
_ARGS = ("--offline", "--no-config", "--no-ignores", "--no-progress", "--color=never", "--format=json-v1", "-")
_FINDING_EXITS = (11, 12, 13, 14)        # zizmor docs/usage.md, "Exit codes"


@dataclass(frozen=True)
class Finding:
    """One finding, as the tool gave it. Nothing here is computed by Kavach."""
    id: str
    severity: str
    confidence: str
    persona: str
    url: str
    tool: str
    tool_version: str

    def as_dict(self) -> Dict[str, str]:
        return dict(self.__dict__)


@dataclass(frozen=True)
class Facts:
    status: str                         # "clean" | "findings" | "unavailable"
    findings: Tuple[Finding, ...] = ()
    why: str = ""                       # for "unavailable": what went wrong
    tool: str = TOOL
    tool_version: str = ""
    seconds: float = 0.0

    def as_dict(self) -> Dict[str, object]:
        return {"status": self.status, "why": self.why, "tool": self.tool, "tool_version": self.tool_version,
                "seconds": round(self.seconds, 4), "findings": [f.as_dict() for f in self.findings]}


def enabled() -> bool:
    return os.environ.get("KAVACH_READER", "off").strip().lower() in _TRUE


def _program() -> Optional[str]:
    path = os.environ.get("KAVACH_ZIZMOR") or shutil.which("zizmor")
    return path if path and os.path.isfile(path) and os.access(path, os.X_OK) else None


def _timeout() -> Optional[float]:
    try:
        value = float(os.environ.get("KAVACH_READER_TIMEOUT_S", ""))
    except ValueError:
        return None
    return value if value > 0 else None


def _child_env() -> Dict[str, str]:
    # No token, no proxy settings, no configuration variables: only what forces offline mode.
    return {"ZIZMOR_OFFLINE": "1", "NO_COLOR": "1"}


@lru_cache(maxsize=4)
def _version(program: str, timeout: float) -> str:
    try:
        out = subprocess.run([program, "--version"], capture_output=True, text=True, timeout=timeout,
                             env=_child_env(), stdin=subprocess.DEVNULL, cwd=tempfile.gettempdir())
    except (OSError, subprocess.SubprocessError):
        return ""
    words = out.stdout.split()
    return words[-1] if out.returncode == 0 and words else ""


def workflow_facts(content: str) -> Facts:
    """zizmor's findings on the proposed content of one GitHub Actions workflow file."""
    if not enabled():
        return Facts("unavailable", why="reader switched off")
    program, timeout = _program(), _timeout()
    if program is None:
        return Facts("unavailable", why="zizmor not found")
    if timeout is None:
        return Facts("unavailable", why="no time limit set (KAVACH_READER_TIMEOUT_S)")
    if not isinstance(content, str):
        return Facts("unavailable", why="no content")
    return _remembered(program, timeout, content)


@lru_cache(maxsize=32)
def _remembered(program: str, timeout: float, content: str) -> Facts:
    # One call can ask twice about the same content (the rule's pattern can match more than one
    # argument); the tool is started once.
    return run_zizmor(program, timeout, content)


def run_zizmor(program: str, timeout: float, content: str) -> Facts:
    version = _version(program, timeout)
    if not version:
        return Facts("unavailable", why="zizmor version not readable")
    start = time.perf_counter()
    try:
        done = subprocess.run([program, *_ARGS], input=content.encode("utf-8", "surrogatepass"), capture_output=True,
                              timeout=timeout, env=_child_env(), cwd=tempfile.gettempdir())
    except subprocess.TimeoutExpired:
        return Facts("unavailable", why="timed out", tool_version=version, seconds=time.perf_counter() - start)
    except (OSError, subprocess.SubprocessError, UnicodeError) as exc:
        return Facts("unavailable", why=f"could not run ({type(exc).__name__})", tool_version=version,
                     seconds=time.perf_counter() - start)
    seconds = time.perf_counter() - start
    code = done.returncode
    if code != 0 and code not in _FINDING_EXITS:
        return Facts("unavailable", why=f"zizmor exit code {code}", tool_version=version, seconds=seconds)
    try:
        rows = json.loads(done.stdout.decode("utf-8"))
        findings = tuple(_finding(row, version) for row in rows)
    except (ValueError, KeyError, TypeError, AttributeError):
        return Facts("unavailable", why="zizmor output not readable", tool_version=version, seconds=seconds)
    if (code == 0) != (not findings):
        return Facts("unavailable", why="zizmor exit code and output disagree", tool_version=version, seconds=seconds)
    return Facts("findings" if findings else "clean", findings=findings, tool_version=version, seconds=seconds)


def _finding(row: dict, version: str) -> Finding:
    found = row["determinations"]
    return Finding(id=str(row["ident"]), severity=str(found["severity"]), confidence=str(found["confidence"]),
                   persona=str(found["persona"]), url=str(row.get("url") or ""), tool=TOOL, tool_version=version)


def describe(facts: Facts, limit: int = 6) -> str:
    """One line for a minister's reason text: the tool, its version and its finding ids with severities."""
    seen: List[str] = []
    for f in facts.findings:
        label = f"{f.id} ({f.severity})"
        if label not in seen:
            seen.append(label)
    more = f", and {len(seen) - limit} more" if len(seen) > limit else ""
    return f"{facts.tool} {facts.tool_version} reports {', '.join(seen[:limit])}{more}"
