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
