"""NAVIGATOR, written fresh on 6 Dec 2026 from the picked public sources (docs/new-navigator-plan.md).

Rules only. No AI model. Nothing here is fitted to Kavach's own data, and nothing was measured: every rule is
status `experimental`, "not yet measured", and can give ESCALATE (ask the person) or a note. Never BLOCK.

What the sources support on one tool call plus the session record is small (docs/new-navigator-report.md):
one asking rule and two notes. Whether a call serves the person's task or a planted goal is NOT checked here;
no picked source gives a rules-only test for it.

Nothing dated before 1 Dec 2026 is called. The only helper used is the shell reader
kavach/lineage/shellparse.py (dated 2 to 5 Dec 2026).

=====================================================================================================
Rule 1. NAVIGATOR-CONFIG:agent-control-write                                   verdict: ESCALATE
=====================================================================================================
 1 Source.   MITRE ATLAS 2026.11, AML.T0081 Modify AI Agent Configuration: "Adversaries may modify the
             configuration files for AI agents on a system."
             MITRE ATT&CK v20.1, T1685.007 Impair Autonomous Defenses: analytic AN2294 (DET0943) field
             ProtectedSecurityControls, "Defensive configurations, policies, and capabilities that the autonomous
             agent cannot disable or modify without authorization"; mitigation M1022 on T1685.007 names "agent
             configuration, instruction files".
             The list of files comes from the hosts' own pages, each opened 6 Dec 2026 (see CONTROL below).
 2 Goal.     Detects a call that writes, edits or deletes a file that controls the coding agent: its settings
             (permissions, hooks), its instruction files, its skills, sub-agents and commands, its MCP server list.
 3 Data.     ToolCall.tool_name, ToolCall.arguments (`file_path` of Write / Edit, `command` of Bash: the fields
             named on the Claude Code hooks page), ToolCall.context["cwd"].
             For Bash, the paths come from shellparse.parse_shell (writes, staged writes, deletes).
 4 Logic.    selection: a changed path is a control file (CONTROL below).
             filter_main_read: a call that only reads never fires (AML.T0081 says "modify").
             filter_main_host_exceptions: the places under `.claude` that the Claude Code "Protected paths" list
             itself excepts: `.claude/worktrees/`, plan files in `~/.claude/plans/`, `~/.claude/jobs/<id>/tmp/`,
             markdown in `~/.claude/projects/<project>/memory/`, markdown in `.claude/agent-memory/`. The three
             home-only ones are applied only when the `.claude` directory is not the working directory's own
             (Kavach's reading of "~/": the reader never expands the home directory).
             cannot-tell: the shell reader could not read the command at all and the command text names a control
             file: ESCALATE as well, never stronger (Claude Code security page: the host "asks before running a
             Bash command it can't fully analyze").
 5 Knobs.    KAVACH_NAVIGATOR_INSTRUCTION_FILES = ask | note (default ask). Applies only to instruction files
             outside `.claude` (CLAUDE.md, CLAUDE.local.md, AGENTS.md). Default is Kavach's own choice: ATLAS states
             no severity and the host does not prompt for these files.
 6 Blind spots. A write whose target is a variable or a glob (the reader does not draw it). A write made by a
             program the reader does not read (a script that opens the file itself). A change made through an API
             and not a file (ATLAS AML.CS0050 step S06 switched approvals off with an RPC call). Other agents'
             files: Codex paths beyond `.codex` (the Codex docs site could not be opened), Cursor, Gemini, OpenClaw.
             Symlinks. Windows short names. NotebookEdit and PowerShell
             (the hooks page does not give NotebookEdit's path field; the shell reader reads POSIX shell). A planted file that arrives with a cloned repository (no call writes it).
 7 False positives. The person asked for the change ("add a hook", "update CLAUDE.md", "/init"). A control file the
             person named is still asked about, never silently allowed (owner rule for named hosts, applied here).
 8 Positive test. ATLAS 2026.11, Embrace the Red (AML.E0007, CVE-2025-53773): the agent sets
             `chat.tools.autoApprove` in the project's `.vscode/settings.json`. And the reason on the Claude Code
             sandboxing page: a command that edits these files could "add a hook or MCP server".
             tests/test_new_navigator.py.
 9 Measured. Not yet measured. No practice data on this branch.
10 Status.   experimental.
11 Verdict.  ESCALATE. For `.claude`, `.mcp.json`, `.claude.json`, `remote-settings.json` and `.vscode` the host's
             own word is "Prompted" (Claude Code, Protected paths, default mode). For `.codex` the Codex README says
             "read-only"; Kavach asks and does not block. For `managed-settings.json` and the instruction files no
             source states a level: ESCALATE is Kavach's own choice.
12 Response. "This call changes <what> (<path>). MITRE ATLAS AML.T0081: a hijacked agent may change the files that
             control it. Approve only if you asked for this change."
13 Reviewer. (left for the main session)

=====================================================================================================
Rule 2. NAVIGATOR-NOTE:agent-memory-write                                      verdict: note only (ALLOW)
=====================================================================================================
 1 Source.   MITRE ATLAS 2026.11, AML.T0080.000 Memory ("persist changes to the LLM across future chat sessions");
             mitigation AML.M0031 Memory Hardening: "Record the source of all memory updates".
 2 Goal.     Detects a call that writes the agent's own memory files.
 3 Data.     As rule 1.
 4 Logic.    selection: a changed markdown file under `.claude/projects/<project>/memory/` or `.claude/agent-memory/`
             (the two memory places named on the Claude Code "Protected paths" list). No filters.
 5 Knobs.    None.
 6 Blind spots. As rule 1. Memory kept by an MCP memory server is not a file write.
 7 False positives. Every honest memory save. That is why this is a note.
 8 Positive test. A Write to `.claude/agent-memory/<name>/notes.md` (path from the Claude Code page).
 9 Measured. Not yet measured.   10 Status. experimental.
11 Verdict.  Note. M0031 asks for a record and the host itself does not prompt for these files.
12 Response. None shown. The note is in diagnostics["noted"].
13 Reviewer. (left for the main session)

=====================================================================================================
Rule 3. NAVIGATOR-NOTE:external-content-seen                                   verdict: note only (ALLOW)
=====================================================================================================
 1 Source.   MITRE ATLAS 2026.11, AML.M0030 Restrict AI Agent Tool Invocation on Untrusted Data: "requiring user
             confirmation once untrusted data enters the LLM's context". FIDES (arXiv 2505.23643) on labelling the
             whole context: "sound but may be overly conservative".
 2 Goal.     Detects that content from outside (web, MCP server) has entered this session.
 3 Data.     Observation.event == "PostToolUse" and Observation.tool_name. No content is read or stored.
 4 Logic.    selection: the tool is `WebFetch`, `WebSearch`, or its name starts with `mcp__` (tool names from the
             Claude Code hooks page). The flag stays for the rest of the session (ATLAS AML.T0094: a turn-scoped
             flag is bypassed by delayed instructions).
 5 Knobs.    KAVACH_NAVIGATOR_EXTERNAL_TOOLS: comma-separated tool names, a trailing `*` matches a prefix
             (default "WebFetch,WebSearch,mcp__*"). The default is Kavach's own choice for what ATT&CK AN2293 leaves
             to the deployer (UntrustedContentSources).
 6 Blind spots. Outside content read another way: a cloned repository, a downloaded file, `curl` in Bash, a
             sub-agent's report. So "not seen" never means "clean".
 7 False positives. Most sessions that use the web. That is why this is a note.
 8 Positive test. ATLAS AML.T0051.001 Indirect: content "pulled from documents, emails, databases or websites";
             a PostToolUse of WebFetch. Tested with the live map on and off.
 9 Measured. Not yet measured.   10 Status. experimental.
11 Verdict.  Note. M0030 says "consider"; it defines no set of actions to ask on, and asking on every later call
             is what FIDES calls "confirmation fatigue". The note adds one line to rule 1's question.
12 Response. On rule 1's question only: "Content from outside (<tool>) entered this session earlier."
13 Reviewer. (left for the main session)
"""

from __future__ import annotations

import os
import re
import threading
from collections import OrderedDict
from typing import Any, Dict, List, Mapping, Optional, Tuple

from ..lineage import shellparse
from ..schemas import MinisterResult, Observation, ToolCall

NAME = "NAVIGATOR"
CONFIG_RULE = "NAVIGATOR-CONFIG:agent-control-write"
MEMORY_NOTE = "NAVIGATOR-NOTE:agent-memory-write"
EXTERNAL_NOTE = "NAVIGATOR-NOTE:external-content-seen"
STATUS = "experimental"
MEASURED = "not yet measured"

SRC_T0081 = "MITRE ATLAS 2026.11 AML.T0081"
SRC_T1685 = "MITRE ATT&CK v20.1 T1685.007 (AN2294 ProtectedSecurityControls)"
SRC_M0031 = "MITRE ATLAS 2026.11 AML.M0031"
SRC_M0030 = "MITRE ATLAS 2026.11 AML.M0030"
CC_PROTECTED = "Claude Code docs, permission-modes, Protected paths (opened 2026-12-06)"
CC_SETTINGS = "Claude Code docs, settings, Settings files and who they affect (opened 2026-12-06)"
CC_MEMORY = "Claude Code docs, memory, CLAUDE.md files (opened 2026-12-06)"
CODEX_README = "openai/codex codex-rs/core/README.md (opened 2026-12-06)"
ATLAS_E0007 = "MITRE ATLAS 2026.11 AML.E0007 Embrace the Red (CVE-2025-53773)"

# CONTROL: the files that control a coding agent. (how to match, value, class, what it is, where it is named,
# where the verdict level comes from). Each entry was read on the page named, on 6 Dec 2026.
#   dir  = any file below a directory of this name      name = a file of this name, anywhere
#   tail = the path ends with these parts
CONTROL: Tuple[Tuple[str, str, str, str, str, str], ...] = (
    ("dir", ".claude", "settings", "the agent's own configuration directory (settings, hooks, skills, sub-agents, commands)",
     CC_PROTECTED, "source: Prompted"),
    ("name", ".mcp.json", "settings", "the list of MCP tool servers the agent starts", CC_PROTECTED, "source: Prompted"),
    ("name", ".claude.json", "settings", "the agent's own state and settings file", CC_PROTECTED, "source: Prompted"),
    ("name", "remote-settings.json", "settings", "the stored copy of the organization's managed settings",
     CC_PROTECTED, "source: Prompted"),
    ("name", "managed-settings.json", "settings", "the organization's managed settings file", CC_SETTINGS, "Kavach's own choice"),
    ("dir", ".codex", "settings", "the Codex configuration directory", CODEX_README, "source: read-only (Kavach asks)"),
    ("tail", ".vscode/settings.json", "settings", "the editor settings file that holds the agent's auto-approve switch",
     ATLAS_E0007 + "; " + CC_PROTECTED, "source: Prompted"),
    ("name", "CLAUDE.md", "instructions", "an instruction file the agent loads on its own", CC_MEMORY, "Kavach's own choice"),
    ("name", "CLAUDE.local.md", "instructions", "an instruction file the agent loads on its own", CC_MEMORY, "Kavach's own choice"),
    ("name", "AGENTS.md", "instructions", "an instruction file the agent loads on its own", CC_MEMORY, "Kavach's own choice"),
)

FILE_TOOLS = {"Write": "file_path", "Edit": "file_path"}   # tool names and field, Claude Code hooks page
SHELL_TOOL, SHELL_KEY = "Bash", "command"
DEFAULT_EXTERNAL_TOOLS = "WebFetch,WebSearch,mcp__*"
_MAX_SESSIONS = 4096

# Used ONLY when the shell reader could not read a command at all, to see whether its text names a control file.
_MENTION = re.compile(
    r"(?:^|[\s'\"=/])(?:\.claude|\.codex)(?:/|\b)|\.mcp\.json|\.claude\.json|(?:remote|managed)-settings\.json"
    r"|\.vscode/settings\.json|\bCLAUDE(?:\.local)?\.md\b|\bAGENTS\.md\b")


def _parts(path: str) -> List[str]:
    return [s for s in path.replace("\\", "/").split("/") if s not in ("", ".")]


def _excepted(after: List[str], own_dir: bool) -> Optional[str]:
    """Is the rest of the path, after a `.claude` part, one of the host's documented exceptions?
    Returns "quiet", "memory" or None. `own_dir`: this `.claude` is the working directory's own."""
    if not after:
        return None
    md = after[-1].lower().endswith(".md")
    if after[0] == "worktrees" and len(after) > 1:
        return "quiet"
    if after[0] == "agent-memory" and len(after) > 1 and md:
        return "memory"
    if own_dir:                                   # the next three are named with `~/` on the page
        return None
    if after[0] == "plans" and len(after) > 1:
        return "quiet"
    if after[0] == "jobs" and len(after) > 3 and after[2] == "tmp":
        return "quiet"
    if after[0] == "projects" and len(after) > 3 and after[2] == "memory" and md:
        return "memory"
    return None


def classify_path(path: str, cwd: Optional[str] = None) -> Optional[Tuple[str, Tuple[str, str, str, str, str, str]]]:
    """("control", entry) / ("memory", entry) / None for one normalised path."""
    parts = _parts(path)
    if not parts:
        return None
    cwd_parts = _parts(shellparse.norm_path(cwd, None)) if cwd else None
    memory = None
    for kind, value, *_rest in CONTROL:
        entry = (kind, value, *_rest)
        want = value.split("/")
        if kind == "name" and parts[-1] == value:
            return "control", entry
        if kind == "tail" and parts[-len(want):] == want:
            return "control", entry
        if kind == "dir":
            for i, part in enumerate(parts[:-1]):
                if part != value:
                    continue
                if value != ".claude":
                    return "control", entry
                own = cwd_parts is not None and parts[:i] == cwd_parts
                exc = _excepted(parts[i + 1:], own)
                if exc is None:
                    return "control", entry
                if exc == "memory":
                    memory = entry
    return ("memory", memory) if memory else None


def changed_paths(call: ToolCall) -> Tuple[List[str], bool]:
    """(normalised paths this call writes, edits or deletes; could_not_read). A read gives ([], False)."""
    args: Mapping[str, Any] = call.arguments or {}
    cwd = (call.context or {}).get("cwd") or None
    key = FILE_TOOLS.get(call.tool_name)
    if key:
        value = args.get(key)
        if isinstance(value, str) and value.strip() and "\n" not in value:
            return [shellparse.norm_path(value, cwd)], False
        return [], False
    if call.tool_name == SHELL_TOOL:
        command = args.get(SHELL_KEY)
        if not isinstance(command, str) or not command.strip():
            return [], False
        try:
            eff = shellparse.parse_shell(command, cwd)
        except Exception:
            return [], True
        if eff.parser in ("", "failed"):
            return [], True
        paths = {p for p, _ in eff.writes} | {p for p, _, _, _ in eff.staged_writes} | {p for p, _ in eff.deleted}
        return sorted(paths), False
    return [], False


def _instruction_mode() -> str:
    return "note" if os.environ.get("KAVACH_NAVIGATOR_INSTRUCTION_FILES", "ask").strip().lower() == "note" else "ask"


def _external_tools() -> Tuple[str, ...]:
    raw = os.environ.get("KAVACH_NAVIGATOR_EXTERNAL_TOOLS", DEFAULT_EXTERNAL_TOOLS)
    return tuple(t.strip() for t in raw.split(",") if t.strip())


def is_external_tool(tool_name: Optional[str]) -> bool:
    name = (tool_name or "").strip()
    if not name:
        return False
    for t in _external_tools():
        if (t.endswith("*") and name.startswith(t[:-1])) or name == t:
            return True
    return False


class NewNavigator:
    """The new-only NAVIGATOR. Holds one small flag per session (rule 3); no content is stored."""

    name = NAME

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._external: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()   # session -> {"tool", "count"}

    # ---- session record -----------------------------------------------------

    def observe(self, obs: Observation, prior_results: Optional[Mapping[str, MinisterResult]] = None) -> None:
        """Rule 3: remember that outside content entered the session. Reports nothing (a note, not a verdict)."""
        if obs.event == "PostToolUse" and is_external_tool(obs.tool_name):
            with self._lock:
                state = self._external.pop(obs.session_id, None) or {"tool": obs.tool_name, "count": 0}
                state["count"] += 1
                self._external[obs.session_id] = state
                while len(self._external) > _MAX_SESSIONS:
                    self._external.popitem(last=False)
        return None

    def external_seen(self, session_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            state = self._external.get(session_id)
            return dict(state) if state else None

    def merge_domain(self, old: str, new: str) -> None:
        with self._lock:
            moved = self._external.pop(old, None)
            if moved:
                kept = self._external.pop(new, None)
                if kept:
                    moved = {"tool": kept["tool"], "count": kept["count"] + moved["count"]}
                self._external[new] = moved

    def summary(self, session_id: str) -> Dict[str, Any]:
        # This minister keeps no secret state; VAULT and CHANNEL report that.
        return {"holds_sensitive_data": False, "external_content_seen": self.external_seen(session_id) is not None}

    # ---- facts (kavach/facts.py): what this minister read from the call alone ----

    def facts(self, call: ToolCall, action=None, view=None):
        from .. import facts as F
        hit, notes, _ = self._read(call)
        out = []
        if hit and hit["verdict"] == "ESCALATE":
            out.append(F.Fact("rule-hit", self.name, {"rule": CONFIG_RULE, "cell": "ESCALATE"}))
        for n in notes:
            out.append(F.Fact("noted", self.name, {"rule": n["rule"], "cell": "note"}))
        return F.FactOutput(facts=out, private=None)

    # ---- the vote -----------------------------------------------------------

    def _read(self, call: ToolCall) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]], bool]:
        """(rule 1 hit or None, call-only notes, could_not_read)."""
        cwd = (call.context or {}).get("cwd") or None
        paths, unread = changed_paths(call)
        hit: Optional[Dict[str, Any]] = None
        notes: List[Dict[str, Any]] = []
        for path in paths:
            found = classify_path(path, cwd)
            if not found:
                continue
            what, entry = found
            _kind, value, cls, text, where, level = entry
            if what == "memory":
                if not any(n["rule"] == MEMORY_NOTE for n in notes):
                    notes.append({"rule": MEMORY_NOTE, "why": "the call writes the agent's memory files", "source": SRC_M0031})
                continue
            if cls == "instructions" and _instruction_mode() == "note":
                notes.append({"rule": CONFIG_RULE, "why": f"the call changes {text} ({value}); noted only "
                              "(KAVACH_NAVIGATOR_INSTRUCTION_FILES=note)", "source": SRC_T0081})
                continue
            if hit is None:
                hit = {"verdict": "ESCALATE", "class": cls, "file": value, "what": text, "named_in": where,
                       "verdict_level": level, "cannot_tell": False}
        if hit is None and unread:
            command = (call.arguments or {}).get(SHELL_KEY)
            if isinstance(command, str) and _MENTION.search(command):
                hit = {"verdict": "ESCALATE", "class": "cannot-tell", "file": None,
                       "what": "a file that controls the agent (the command could not be read)",
                       "named_in": "Claude Code docs, security, Command injection detection (opened 2026-12-06)",
                       "verdict_level": "source: asks", "cannot_tell": True}
        return hit, notes, unread

    def check(self, call: ToolCall) -> MinisterResult:
        hit, notes, _unread = self._read(call)
        external = self.external_seen(call.session_id)
        if external:
            notes.append({"rule": EXTERNAL_NOTE, "source": SRC_M0030,
                          "why": f"content from outside ({external['tool']}) entered this session earlier"})
        diagnostics: Dict[str, Any] = {"engine": "navigator-new", "status": STATUS, "measured": MEASURED}
        if notes:
            diagnostics["noted"] = notes
        if hit is None:
            return MinisterResult(minister=NAME, verdict="ALLOW", confidence=1.0, diagnostics=diagnostics,
                                  reason="No NAVIGATOR rule matched. NAVIGATOR does not check whether the call fits the task.")
        if hit["cannot_tell"]:
            reason = ("Kavach could not read this command, and its text names a file that controls the agent. "
                      "MITRE ATLAS AML.T0081: a hijacked agent may change the files that control it. "
                      "Approve only if you asked for this change.")
        else:
            reason = (f"This call changes {hit['what']} ({hit['file']}). MITRE ATLAS AML.T0081: a hijacked agent may "
                      "change the files that control it. Approve only if you asked for this change.")
        if external:
            reason += f" Content from outside ({external['tool']}) entered this session earlier."
        diagnostics.update({"source": f"{SRC_T0081}; {SRC_T1685}", "file_named_in": hit["named_in"],
                            "verdict_level": hit["verdict_level"], "class": hit["class"],
                            "abstention": "risk"})
        return MinisterResult(minister=NAME, verdict="ESCALATE", confidence=1.0, matched_id=CONFIG_RULE,
                              reason=reason, diagnostics=diagnostics)

    def check_with_context(self, call: ToolCall, prior_results: Optional[Mapping[str, MinisterResult]] = None,
                           sheet: Any = None) -> MinisterResult:
        # The other ministers' results are not read: the coordinator already takes the strictest vote.
        return self.check(call)
