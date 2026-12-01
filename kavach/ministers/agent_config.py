"""Agent-configuration integrity: a change to a file that controls a coding agent.

Off unless KAVACH_MINISTER_AGENTCONFIG is on. Part of EXECUTOR (a rule class, not a fifth minister:
the Speaker and the coordinator are built around the four named ministers, and this check asks
EXECUTOR's own question, "what does this call change on disk, and is that a place that later runs
or steers something?").

What it does: when a call WRITES or EDITS a file, or runs a shell command that changes one, and that
file is one a coding agent's official documentation names as its settings, its instruction file, its
skills / commands / sub-agents, or its MCP server list, the call is sent to a human (ESCALATE).

What it never does: it never BLOCKs, and it never fires on a read.

The list of files is data (kavach/data/agent_control_files.json). Every entry was taken from a
documentation page that was opened and saved; nothing in the list comes from memory.
"""

from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path
from typing import Any, List, Mapping, Optional, Tuple

from .. import actionkind, rule_registry, toolshape
from . import fs_rules
from .scan import MinisterScan

SWITCH = "KAVACH_MINISTER_AGENTCONFIG"
VERDICT = "ESCALATE"            # the only verdict this module can give
RULES = {"settings": "agent-settings-write", "instructions": "agent-instruction-file-write",
         "extensions": "agent-skill-or-subagent-write", "mcp": "agent-mcp-config-write"}
_WHY = {"settings": "the agent's settings (permissions, hooks, tool servers)",
        "instructions": "an instruction file the agent loads on its own",
        "extensions": "a skill, command or sub-agent the agent loads on its own",
        "mcp": "the list of tool servers the agent starts"}
_PATH = Path(__file__).resolve().parents[1] / "data" / "agent_control_files.json"


def enabled() -> bool:
    return os.environ.get(SWITCH, "off").strip().lower() in ("1", "on", "true", "yes")


@lru_cache(maxsize=1)
def control_files() -> List[Mapping[str, str]]:
    return json.loads(_PATH.read_text())["files"]


def role_of(path: str) -> Optional[Tuple[str, str]]:
    """(role, documented name) when `path` is a documented agent-control file, else None."""
    p = fs_rules._norm(path)
    if not p:
        return None
    parts = [s for s in p.split("/") if s not in ("", ".")]
    if not parts:
        return None
    for f in control_files():
        want = f["value"].split("/")
        n = len(want)
        if f["match"] == "name":
            hit = parts[-1] == want[0]
        elif f["match"] == "suffix":
            hit = parts[-n:] == want
        elif f["match"] == "dir":
            hit = any(parts[i:i + n] == want for i in range(len(parts) - n))      # a file BELOW the directory
        elif f["match"] == "home":
            hit = parts == ["~"] + want
        else:
            hit = False
        if hit:
            return f["role"], f["value"]
    return None


def changed_paths(tool: str, args: Optional[Mapping[str, Any]], cwd: Optional[str] = None) -> List[str]:
    """Paths this call writes, edits, deletes or re-permissions. A read gives an empty list."""
    action = actionkind.classify(tool, args, cwd)
    if action.kind in ("write", "edit"):
        a = args or {}
        return [v for k, v in a.items() if actionkind._PATH_KEY.match(str(k)) and isinstance(v, str) and v.strip() and "\n" not in v]
    if action.kind == "execute":
        command = toolshape.command_of(tool, args)
        if command is None:
            command = next((v for k in toolshape.COMMAND_KEYS if isinstance(v := (args or {}).get(k), str) and v.strip()), None)
        if command:
            return list(fs_rules.mutated_paths(fs_rules.resolve_shell_variables(command)))
    return []


def check(tool: str, args: Optional[Mapping[str, Any]], cwd: Optional[str] = None) -> Optional[MinisterScan]:
    """ESCALATE when the call changes a documented agent-control file; None otherwise or when switched off."""
    if not enabled():
        return None
    for path in changed_paths(tool, args, cwd):
        found = role_of(path)
        if not found:
            continue
        role, name = found
        rule_id = f"EXECUTOR-AGENTCFG:{RULES[role]}"
        if not rule_registry.is_active(rule_id):
            continue
        return MinisterScan(minister="EXECUTOR", verdict=VERDICT, confidence=1.0, matched_id=rule_id,
                            matched_text=f"the call changes {_WHY[role]} ({name}); MITRE ATLAS AML.T0081",
                            matched_level="deterministic", source="MITRE ATLAS AML.T0081", retrieval_mode="deterministic")
    return None
