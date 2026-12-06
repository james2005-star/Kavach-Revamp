"""What kind of action is this call, and which side of the workspace does it touch?

Computed once per call, after the normaliser (kavach/normalize.py) has rewritten harness-specific
calls into the common form, and recorded on every Decision. The decision table (kavach/decision.py)
reads it; nothing else guesses.

Kind comes from the SHAPE of the call first, and from the normaliser's host tool table second:

  write / edit  the call names a file and carries content for it (edit: it also names what it replaces)
  execute       a terminal tool, or any call carrying a command / script / code string to run
  read          a read, list or search tool of the host tool table (a call that merely names a path is
                NOT assumed to be a read: an unknown tool given a path might delete it)
  spawn         the call hands a prompt or task to another agent
  send          the call carries a destination-shaped value (address, URL) and is none of the above
  other         anything else

No substring of the tool's name is ever interpreted ("run", "sql", "save"...). The host tool table in
kavach/toolshape.py lists the exact tool names documented by the hosts Kavach installs into; a tool
that is not in it is classified by shape alone.

Workspace side of a path: `inside` when it is relative and does not climb out with `..`, or absolute
and under the working directory the host reported; `outside` for home (`~`), other absolute paths and
`..` escapes; `unknown` for an absolute path when the host reported no working directory.
"""

from __future__ import annotations

import os.path
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional

from . import toolshape

KINDS = ("read", "write", "edit", "execute", "send", "spawn", "other")
SIDES = ("inside", "outside", "mixed", "unknown", "none")

_EDIT_KEYS = ("old_string", "oldString", "old_str", "oldText", "edits", "diff", "patch")
_SPAWN_KEYS = ("subagent_type", "agent_type", "agent", "agents", "subagent")
_PROMPT_KEYS = ("prompt", "task", "instructions", "message")
# Argument names that hold a path, across hosts and MCP file servers. Argument-shape vocabulary, not tool names.
_PATH_KEY = re.compile(r"^(?:file_?path|dir_?path|path|filename|file|target_file|notebook_path|uri|directory|source|destination)$", re.I)
_HOME = re.compile(r"^(?:~|\$HOME\b|\$\{HOME\})")
_PATH_TOKEN = re.compile(r"(?:~|\$HOME|\$\{HOME\})?/[^\s'\"|;&<>()]+|\.{1,2}/[^\s'\"|;&<>()]+|(?<![\w/.-])\.[A-Za-z][\w.-]*")


@dataclass(frozen=True)
class Action:
    kind: str
    autorun: bool = False                 # a write whose target runs by itself or is an executable script
    workspace: str = "none"               # summary over every path the call names
    paths: tuple = field(default_factory=tuple)

    def as_dict(self) -> Dict[str, Any]:
        return {"kind": self.kind, "autorun": self.autorun, "workspace": self.workspace}


def side_of(path: str, cwd: Optional[str]) -> str:
    """inside / outside / unknown for one path."""
    p = (path or "").strip().strip("'\"")
    if not p:
        return "unknown"
    if _HOME.match(p):
        return "outside"
    if p.startswith("/") or re.match(r"^[A-Za-z]:[\\/]", p):
        if not cwd:
            return "unknown"
        root, target = os.path.normpath(cwd), os.path.normpath(p)
        try:
            return "inside" if os.path.commonpath([root, target]) == root else "outside"
        except ValueError:
            return "outside"
    return "outside" if os.path.normpath(p).split(os.sep)[0] == ".." else "inside"


def _summary(sides: List[str]) -> str:
    kinds = set(sides)
    if not kinds:
        return "none"
    if kinds == {"inside"}:
        return "inside"
    if "outside" in kinds:
        return "outside" if kinds == {"outside"} else "mixed"
    return "unknown"


def paths_of(tool_name: str, arguments: Optional[Mapping[str, Any]]) -> List[str]:
    """Paths a call names: its path argument(s), or the path-shaped tokens of its command."""
    args = arguments or {}
    out = [v for k, v in args.items() if _PATH_KEY.match(str(k)) and isinstance(v, str) and v.strip() and "\n" not in v]
    for key in toolshape.COMMAND_KEYS:
        value = args.get(key)
        if isinstance(value, str) and not out:
            out += [m.group(0) for m in _PATH_TOKEN.finditer(value) if "://" not in value[max(0, m.start() - 8):m.start() + 1]]
    return out


def classify(tool_name: str, arguments: Optional[Mapping[str, Any]], cwd: Optional[str] = None) -> Action:
    args = arguments or {}
    path_values = [v for k, v in args.items() if _PATH_KEY.match(str(k)) and isinstance(v, str) and v.strip()]
    has_path = bool(path_values)
    has_content = any(isinstance(args.get(k), str) for k in toolshape._CONTENT_KEYS if k not in toolshape.COMMAND_KEYS) \
        or isinstance(args.get("edits"), list)
    has_command = any(isinstance(args.get(k), str) and args[k].strip() for k in toolshape.COMMAND_KEYS)
    written = toolshape.write_of(tool_name, args)
    paths = paths_of(tool_name, args)
    workspace = _summary([side_of(p, cwd) for p in paths])

    if written is not None or (has_path and has_content and not toolshape.is_terminal(tool_name) and not toolshape.is_read(tool_name)):
        path, content = written if written is not None else (
            path_values[0], "\n".join(args[k] for k in toolshape._CONTENT_KEYS if isinstance(args.get(k), str)))
        kind = "edit" if any(k in args for k in _EDIT_KEYS) else "write"
        return Action(kind, toolshape.is_persistence_or_executable_target(path, content), workspace, tuple(paths))
    if toolshape.is_terminal(tool_name) or has_command:
        return Action("execute", False, workspace, tuple(paths))
    if toolshape.is_read(tool_name):
        return Action("read", False, workspace, tuple(paths))
    if any(k in args for k in _SPAWN_KEYS):
        return Action("spawn", False, workspace, tuple(paths))
    # A call with a destination is a send. Read by CHANNEL's one destination reader for arguments (new-channel X3 /
    # X5: a whole argument value that is one URL with a valid host, or one whole email address; a URL whose host is not
    # a host is an unread destination and still makes the call a send). Replaces the old July reader
    # `channel_taint.destination_values` (new-only join W4).
    from .ministers import channel_dest      # late: channel_dest imports this module
    if channel_dest.argument_destinations(args):
        return Action("send", False, workspace, tuple(paths))
    if any(isinstance(args.get(k), str) and args[k].strip() for k in _PROMPT_KEYS):
        return Action("spawn", False, workspace, tuple(paths))
    return Action("other", False, workspace, tuple(paths))
