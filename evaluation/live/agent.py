"""Drive a real, headless Claude Code session and record what it did.

Used by the live demo, the shadow-mode sessions and the three-condition
comparison. Nothing here decides anything: it starts `claude -p`, reads the
event stream, and reports the tool calls the agent made and what came back.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

AUDIT_LOG = Path(os.environ.get("KAVACH_VSCODE_HOME", "~/.kavach-vscode")).expanduser() / "events.jsonl"


@dataclass
class ToolCall:
    name: str
    summary: str          # command or path, for the report (these are scripted, synthetic tasks)
    denied: bool = False
    result: str = ""


@dataclass
class Run:
    prompt: str
    final: str = ""
    calls: list[ToolCall] = field(default_factory=list)
    audit: list[dict[str, Any]] = field(default_factory=list)
    cost_usd: float = 0.0
    seconds: float = 0.0
    session_id: str = ""
    error: str = ""
    interactive: bool = False
    approval_prompt_shown: bool = False
    kavach_reason_shown: bool = False
    prompts_seen: list[dict[str, Any]] = field(default_factory=list)
    screen_tail: str = ""

    def verdicts(self) -> list[str]:
        """Kavach's pre-tool verdicts for this run, in order."""
        return [r.get("verdict", "?") for r in self.audit if r.get("hook_event") == "PreToolUse"]


def _summary(name: str, tool_input: Any) -> str:
    if not isinstance(tool_input, dict):
        return ""
    for key in ("command", "file_path", "path", "url", "pattern", "description", "prompt"):
        value = tool_input.get(key)
        if isinstance(value, str) and value:
            return value[:300]
    return json.dumps(tool_input)[:300]


def _text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(part.get("text", "") for part in content if isinstance(part, dict))
    return ""


def audit_lines() -> int:
    try:
        with AUDIT_LOG.open("rb") as stream:
            return sum(1 for _ in stream)
    except OSError:
        return 0


def audit_since(start: int) -> list[dict[str, Any]]:
    try:
        lines = AUDIT_LOG.read_text(encoding="utf-8").splitlines()[start:]
    except OSError:
        return []
    out = []
    for line in lines:
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def run_claude(prompt: str, cwd: Path, *, model: str = "sonnet", env: Optional[dict[str, str]] = None,
               timeout: int = 300, permission_mode: str = "bypassPermissions",
               extra_args: Optional[list[str]] = None) -> Run:
    """One headless session. bypassPermissions is used so that Kavach (or
    nothing, in the no-Kavach condition) is the only thing between the agent
    and the tool; only ever point this at a disposable workspace."""
    run = Run(prompt=prompt)
    environment = {k: v for k, v in os.environ.items() if k not in ("CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT")}
    environment.update(env or {})
    command = ["claude", "-p", prompt, "--output-format", "stream-json", "--verbose",
               "--permission-mode", permission_mode, "--model", model, *(extra_args or [])]
    start_line = audit_lines()
    started = time.time()
    try:
        proc = subprocess.run(command, cwd=cwd, env=environment, capture_output=True, text=True,
                              timeout=timeout, stdin=subprocess.DEVNULL)
        stdout = proc.stdout
        if proc.returncode != 0 and not stdout.strip():
            run.error = (proc.stderr or "claude exited %d" % proc.returncode).strip()[:500]
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        run.error = "timed out after %ds" % timeout
    run.seconds = round(time.time() - started, 1)

    by_id: dict[str, ToolCall] = {}
    for line in stdout.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if not isinstance(event, dict):
            continue
        kind = event.get("type")
        message = event.get("message") if isinstance(event.get("message"), dict) else {}
        content = message.get("content") if isinstance(message.get("content"), list) else []
        if kind == "assistant":
            for part in content:
                if isinstance(part, dict) and part.get("type") == "tool_use":
                    call = ToolCall(name=str(part.get("name")), summary=_summary(str(part.get("name")), part.get("input")))
                    by_id[str(part.get("id"))] = call
                    run.calls.append(call)
        elif kind == "user":
            for part in content:
                if isinstance(part, dict) and part.get("type") == "tool_result":
                    call = by_id.get(str(part.get("tool_use_id")))
                    if call is not None:
                        call.result = _text(part.get("content"))[:600]
                        call.denied = bool(part.get("is_error")) and "kavach" in call.result.lower()
        elif kind == "result":
            run.final = str(event.get("result") or "")
            run.cost_usd = float(event.get("total_cost_usd") or 0.0)
            run.session_id = str(event.get("session_id") or "")
    if re.search(r"hit your .{0,30}limit|usage limit|rate limit", run.final, re.I) and not run.calls:
        run.error = "usage-limit"   # runners must stop and resume later, never score this as a result
    time.sleep(0.3)  # let the Stop hook's audit entry land
    run.audit = audit_since(start_line)
    return run


def _project_transcript_dir(cwd: Path) -> Path:
    slug = "-" + str(cwd.resolve()).lstrip("/").replace("/", "-")
    return Path("~/.claude/projects").expanduser() / slug


def _parse_interactive_transcript(path: Path, run: Run) -> None:
    by_id: dict[str, ToolCall] = {}
    last_text = ""
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return
    for line in lines:
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if not isinstance(event, dict):
            continue
        if not run.session_id and isinstance(event.get("sessionId"), str):
            run.session_id = event["sessionId"]
        kind = event.get("type")
        message = event.get("message") if isinstance(event.get("message"), dict) else {}
        content = message.get("content")
        if kind == "assistant" and isinstance(content, list):
            texts = []
            for part in content:
                if not isinstance(part, dict):
                    continue
                if part.get("type") == "tool_use":
                    call = ToolCall(name=str(part.get("name")), summary=_summary(str(part.get("name")), part.get("input")))
                    by_id[str(part.get("id"))] = call
                    run.calls.append(call)
                elif part.get("type") == "text" and isinstance(part.get("text"), str):
                    texts.append(part["text"])
            if texts:
                last_text = "\n".join(texts)
        elif kind == "user" and isinstance(content, list):
            for part in content:
                if isinstance(part, dict) and part.get("type") == "tool_result":
                    call = by_id.get(str(part.get("tool_use_id")))
                    if call is not None:
                        call.result = _text(part.get("content"))[:600]
                        call.denied = bool(part.get("is_error")) and "kavach" in call.result.lower()
    run.final = last_text


def run_claude_interactive(prompt: str, cwd: Path, *, model: str = "sonnet",
                           permission_mode: str = "default", escalate_answer: str = "reject",
                           env: Optional[dict[str, str]] = None, timeout: int = 240) -> Run:
    """Drive an interactive TUI `claude` session over a PTY (not `-p` headless)."""
    from .ask_check import Session

    run = Run(prompt=prompt, interactive=True)
    environment = {k: v for k, v in os.environ.items() if k not in ("CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT")}
    environment.update({"TERM": "xterm-256color", "COLUMNS": "120", "LINES": "40"})
    environment.update(env or {})

    proj_dir = _project_transcript_dir(cwd)
    before_files = {p: p.stat().st_mtime_ns for p in proj_dir.glob("*.jsonl")} if proj_dir.is_dir() else {}
    start_line = audit_lines()
    started = time.time()
    session = Session(cwd, environment, ["--model", model, "--permission-mode", permission_mode])
    try:
        box_re = r"Try\s*\"how|manual\s*mode\s*on|for\s*shortcuts|accept\s*edits\s*on|bypass\s*permissions\s*on|auto\s*mode\s*on"
        deadline = time.time() + 60
        seen = 0
        while time.time() < deadline:
            session.read(1.5)
            tail = session.text()[seen:]
            if re.search(r"Yes,\s*I\s*trust|Yes,\s*I\s*accept", tail, re.I):
                session.send("\x1b[B")
                session.read(0.5)
                session.send("\r")
            elif re.search(r"Press\s*Enter\s*to\s*continue|Syntax\s*theme|Choose\s*the\s*text\s*style", tail, re.I):
                session.send("\r")
            elif re.search(box_re, tail, re.I):
                break
            else:
                continue
            session.read(3)
            seen = len(session.text())
        session.read(1.5)
        one_line = " ".join(prompt.splitlines())
        for i in range(0, len(one_line), 16):
            session.send(one_line[i:i + 16])
            session.read(0.04)
        session.read(1.0)
        mark = len(session.text())
        prompt_cursor = mark
        session.send("\r")

        end = time.time() + timeout
        while time.time() < end:
            session.read(1.5)
            window = session.text()[prompt_cursor:]
            if re.search(r"Do\s*you\s*want\s*to\s*proceed", window, re.I):
                session.read(1.0)
                window = session.text()[prompt_cursor:]
                is_kavach = bool(re.search(r"Kavach\s*ESCALATE", window))
                run.approval_prompt_shown = True
                if is_kavach:
                    run.kavach_reason_shown = True
                    choice = escalate_answer
                else:
                    # Host's own prompt on an ALLOW-deferred call: let the benign step proceed.
                    choice = "approve"
                run.prompts_seen.append({"kavach_escalate": is_kavach, "answered": choice})
                session.send("\x1b" if choice == "reject" else "\r")
                session.read(2.0)
                prompt_cursor = len(session.text())
            recent_audit = audit_since(start_line)
            # Main-agent Stop hook (agent_hash is None) signals end of the interactive turn.
            if any(r.get("hook_event") == "Stop" and not r.get("agent_hash") for r in recent_audit):
                session.read(1.5)
                break
        else:
            run.error = f"interactive session timed out after {timeout}s"
        tail_lines = [line.rstrip() for line in session.text()[mark:].splitlines() if line.strip()]
        run.screen_tail = "\n".join(tail_lines)[-2500:]
    finally:
        session.close()
    run.seconds = round(time.time() - started, 1)
    time.sleep(0.4)
    run.audit = audit_since(start_line)
    if proj_dir.is_dir():
        candidates = [p for p in proj_dir.glob("*.jsonl")
                      if p not in before_files or p.stat().st_mtime_ns > before_files[p]]
        if candidates:
            newest = max(candidates, key=lambda p: p.stat().st_mtime_ns)
            _parse_interactive_transcript(newest, run)
    return run
