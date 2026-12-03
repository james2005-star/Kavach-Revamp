"""Tool-call normalisation: the compatibility view of the Clerk's record.

Design: docs/clerk-acp-design.md (it replaces docs/normalization-design.md, section 3). The Clerk
(kavach/clerk.py) reads every held action into one standard record, an Agent Client Protocol tool-call
object with an OCSF class tag, using a data table in which every row cites its source
(kavach/data/clerk_tool_map.json). The ministers still read Claude Code's own tool shapes
(Bash / Read / Write / Edit), so this module hands them the same action written in that shape, when the
matched row says how. Nothing here knows a tool name: the per-tool knowledge is in the table.

Guarantees (unchanged):
- No guessing. A call that matches no row by name AND argument shape passes through unchanged, so unknown
  tools keep failing closed exactly as before.
- No security rule changes. Only the reading of an action is unified.
- An argument the documentation does not list means "not this tool": the call is judged as sent. Dropping
  an argument could hide a destination, so it is never done.
- The original tool name and the row id are kept for the audit trail.
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass, field
from typing import Any, Dict, Mapping, Optional, Tuple

from . import clerk, toolshape

__all__ = ["Normalized", "normalize"]

# The kind names this module has always reported, per Claude Code tool of the view.
_VIEW_KIND = {"Bash": "shell", "Read": "file_read", "Write": "file_create", "Edit": "file_update"}


@dataclass(frozen=True)
class Normalized:
    tool_name: str
    arguments: Dict[str, Any]
    kind: str                     # shell | file_read | file_create | file_update | other
    mapping_id: Optional[str]     # the table row id; None when the call was not rewritten
    source_tool: str
    source_arguments: Dict[str, Any] = field(default_factory=dict)
    record: Optional[clerk.Record] = None     # the Clerk's record of the call

    @property
    def changed(self) -> bool:
        return self.mapping_id is not None


def _from_view(rec: clerk.Record) -> Optional[Tuple[str, Dict[str, Any], str, str]]:
    if rec.match != "shape" or rec.view is None or rec.row is None:
        return None
    tool, args = rec.view
    return tool, args, _VIEW_KIND[tool], rec.row.id


# SWE-agent's edit_anthropic bundle exposes the editor as a program typed into the shell:
#   str_replace_editor <command> <path> [--file_text V] [--old_str V] [--new_str V] [--insert_line N] [--view_range A B]
# (table: special_readings.swe_agent_cli_editor, with its source). Only a single, plain invocation is
# read: any shell operator (; && || | ` $( > < newline) keeps the whole command as a shell command. The
# arguments are then read through the table's own str_replace_editor rows.
_CLI_EDITOR = "str_replace_editor"


def _cli_editor(command: str) -> Optional[Tuple[str, Dict[str, Any], str, str, clerk.Record]]:
    text = command.strip()
    if not text.startswith(_CLI_EDITOR + " ") or any(op in text for op in ("$(", "\n")):
        return None
    try:
        lex = shlex.shlex(text, posix=True, punctuation_chars=";&|<>")
        lex.whitespace_split = True
        argv = list(lex)
    except ValueError:
        return None
    if any(tok and set(tok) <= set(";&|<>") for tok in argv) or "`" in text:
        return None
    if len(argv) < 3:
        return None
    args: Dict[str, Any] = {"command": argv[1], "path": argv[2]}
    i = 3
    while i < len(argv):
        flag = argv[i]
        if flag in ("--file_text", "--old_str", "--new_str", "--insert_line") and i + 1 < len(argv):
            args[flag[2:]] = argv[i + 1]
            i += 2
        elif flag == "--view_range" and i + 2 < len(argv):
            args["view_range"] = [argv[i + 1], argv[i + 2]]
            i += 3
        else:
            return None   # anything unexpected: not a recognised editor invocation
    rec = clerk.read(_CLI_EDITOR, args)
    out = _from_view(rec)
    if out is None:
        return None
    tool, new_args, kind, mapping_id = out
    return tool, new_args, kind, "swe-agent." + mapping_id, rec


def normalize(tool_name: str, arguments: Optional[Mapping[str, Any]]) -> Normalized:
    args = dict(arguments or {})
    rec = clerk.read(tool_name, args)
    out = _from_view(rec)
    if out is not None and out[0] == "Bash":
        command = out[1].get("command")
    elif out is None and toolshape.is_terminal(tool_name):
        command = toolshape.command_of(tool_name, args)
    else:
        command = None
    if isinstance(command, str) and command:
        cli = _cli_editor(command)
        if cli is not None:
            new_tool, new_args, kind, mapping_id, inner = cli
            return Normalized(new_tool, new_args, kind, mapping_id, tool_name, args, inner)
    if out is not None:
        new_tool, new_args, kind, mapping_id = out
        return Normalized(new_tool, new_args, kind, mapping_id, tool_name, args, rec)
    kind = "shell" if toolshape.is_terminal(tool_name) else "other"
    return Normalized(tool_name, args, kind, None, tool_name, args, rec)
