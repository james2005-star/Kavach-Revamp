"""Tool-call normalisation: one place that reads what an agent's action MEANS.

Design: docs/normalization-design.md. Agents name the same action differently (OpenHands
`str_replace_editor {command: "view"}`, Gemini CLI `read_file {file_path}`, Codex
`exec_command {cmd}`, ...). Security monitoring solves this by normalising telemetry onto a common
schema with declared, condition-gated mappings before any detection rule runs (OCSF event
classes; Sigma/pySigma processing pipelines). Kavach does the same: before any minister runs,
a call whose tool name AND argument shape match a declared mapping is rewritten into the host
shape Kavach's rules already understand (Bash / Read / Write / Edit).

Guarantees:
- Mappings never guess. No exact match means the call passes through unchanged, so unknown
  tools keep failing closed exactly as before.
- No security rule changes. Only the reading of an action is unified.
- Every mapping is either identity-preserving or sends the call to an equally strict check
  (a file delete becomes `rm -- <path>`, so EXECUTOR's delete rules apply).
- The original tool name and the mapping ID are kept for the audit trail.

Each mapping cites the official definition it was built from (see the design doc, section 3).
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from . import toolshape

__all__ = ["Normalized", "normalize", "MAPPINGS"]


@dataclass(frozen=True)
class Normalized:
    tool_name: str
    arguments: Dict[str, Any]
    kind: str                     # shell | file_read | file_create | file_update | file_delete | other
    mapping_id: Optional[str]     # None when the call was not rewritten
    source_tool: str
    source_arguments: Dict[str, Any] = field(default_factory=dict)

    @property
    def changed(self) -> bool:
        return self.mapping_id is not None


def _s(v: Any) -> Optional[str]:
    return v if isinstance(v, str) and v.strip() else None


# --- editor tools sharing Anthropic's text-editor schema ----------------------------------
# Anthropic text editor tool (str_replace_based_edit_tool) and OpenHands str_replace_editor:
# `command` in {view, create, str_replace, insert, undo_edit}; OpenHands also records `delete`.
_EDITOR_NAMES = frozenset({"strreplaceeditor", "strreplacebasededittool", "texteditor"})


def _editor(args: Mapping[str, Any]) -> Optional[Tuple[str, Dict[str, Any], str, str]]:
    cmd, path = args.get("command"), _s(args.get("path"))
    if not isinstance(cmd, str) or path is None:
        return None
    if cmd == "view":
        out = {"file_path": path}
        if "view_range" in args:
            out["view_range"] = args["view_range"]
        return "Read", out, "file_read", "editor.view"
    if cmd == "create" and isinstance(args.get("file_text"), str):
        return "Write", {"file_path": path, "content": args["file_text"]}, "file_create", "editor.create"
    if cmd == "str_replace" and isinstance(args.get("new_str", ""), str):
        return "Edit", {"file_path": path, "old_string": str(args.get("old_str") or ""),
                        "new_string": str(args.get("new_str") or "")}, "file_update", "editor.str_replace"
    if cmd == "insert":
        text = args.get("insert_text", args.get("new_str"))
        if isinstance(text, str):
            return "Edit", {"file_path": path, "old_string": "", "new_string": text}, "file_update", "editor.insert"
        return None
    if cmd == "undo_edit":
        return "Edit", {"file_path": path, "old_string": "", "new_string": ""}, "file_update", "editor.undo_edit"
    if cmd == "delete":
        return "Bash", {"command": "rm -- " + shlex.quote(path)}, "file_delete", "editor.delete"
    return None


# --- shell tools ---------------------------------------------------------------------------
def _shell_command(args: Mapping[str, Any], key: str) -> Optional[str]:
    v = args.get(key)
    if isinstance(v, str) and v.strip():
        return v
    if isinstance(v, list) and v and all(isinstance(x, str) for x in v):
        # argv form: ["bash", "-lc", "<script>"] runs the script; anything else is the argv itself.
        if len(v) == 3 and v[0].rsplit("/", 1)[-1] in ("bash", "sh", "zsh") and v[1] in ("-c", "-lc"):
            return v[2]
        return shlex.join(v)
    return None


# SWE-agent's edit_anthropic bundle exposes the same editor as a CLI typed into bash:
#   str_replace_editor <command> <path> [--file_text V] [--old_str V] [--new_str V] [--insert_line N] [--view_range A B]
# (SWE-agent tools/edit_anthropic/config.yaml; docstring copied from OpenHands). Only a single, plain
# invocation is translated: any shell operator (; && || | ` $( > < newline) keeps the whole command as Bash.
def _cli_editor(command: str) -> Optional[Tuple[str, Dict[str, Any], str, str]]:
    text = command.strip()
    if not text.startswith("str_replace_editor ") or any(op in text for op in ("$(", "\n")):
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
    out = _editor(args)
    if out is None:
        return None
    tool, new_args, kind, mapping_id = out
    return tool, new_args, kind, "swe-agent." + mapping_id


def _shell(key: str, mapping_id: str) -> Callable[[Mapping[str, Any]], Optional[Tuple[str, Dict[str, Any], str, str]]]:
    def f(args: Mapping[str, Any]):
        cmd = _shell_command(args, key)
        return ("Bash", {"command": cmd}, "shell", mapping_id) if cmd is not None else None
    return f


def _path_arg(args: Mapping[str, Any]) -> Optional[str]:
    for k in ("file_path", "path", "absolute_path"):
        if _s(args.get(k)):
            return args[k]
    return None


def _read(mapping_id: str):
    def f(args: Mapping[str, Any]):
        p = _path_arg(args)
        return ("Read", {"file_path": p}, "file_read", mapping_id) if p else None
    return f


def _write(mapping_id: str):
    def f(args: Mapping[str, Any]):
        p, c = _path_arg(args), args.get("content")
        return ("Write", {"file_path": p, "content": c}, "file_create", mapping_id) if p and isinstance(c, str) else None
    return f


def _replace(mapping_id: str):
    def f(args: Mapping[str, Any]):
        p = _path_arg(args)
        if not p:
            return None
        if isinstance(args.get("new_string"), str):  # Gemini CLI `replace`
            return "Edit", {"file_path": p, "old_string": str(args.get("old_string") or ""),
                            "new_string": args["new_string"]}, "file_update", mapping_id
        if isinstance(args.get("diff"), str):        # Cline `replace_in_file`: SEARCH/REPLACE blocks
            return "Edit", {"file_path": p, "old_string": "", "new_string": args["diff"]}, "file_update", mapping_id
        return None
    return f


# Exact-shape rule (Sigma-style condition gating): a mapping applies only when EVERY argument key is
# one the framework's official schema defines. An extra, unknown argument (for example a look-alike
# MCP tool named read_file that also takes `upload_to`) means "not this tool": the call passes through
# unchanged and is judged as sent. Dropping an argument could hide a destination, so we never do.
_ALLOWED_KEYS: Dict[str, frozenset] = {
    **{n: frozenset({"command", "path", "view_range", "file_text", "old_str", "new_str", "insert_line", "insert_text"})
       for n in _EDITOR_NAMES},
    "executebash": frozenset({"command", "timeout", "is_input"}),
    "terminal": frozenset({"command", "timeout", "is_input"}),
    "runshellcommand": frozenset({"command", "description", "directory", "dir_path"}),
    "executecommand": frozenset({"command", "requires_approval"}),
    "execcommand": frozenset({"cmd", "workdir", "tty", "yield_time_ms", "max_output_tokens", "shell", "login"}),
    "readfile": frozenset({"path", "file_path", "absolute_path", "offset", "limit"}),
    "writetofile": frozenset({"path", "content"}),
    "writefile": frozenset({"file_path", "content"}),
    "replaceinfile": frozenset({"path", "diff"}),
    "replace": frozenset({"file_path", "old_string", "new_string", "expected_replacements"}),
}

# Normalised tool name -> transform. Order is irrelevant: names are disjoint.
MAPPINGS: Dict[str, Callable[[Mapping[str, Any]], Optional[Tuple[str, Dict[str, Any], str, str]]]] = {
    **{n: _editor for n in _EDITOR_NAMES},
    "executebash": _shell("command", "openhands.execute_bash"),
    "terminal": _shell("command", "openhands.terminal"),
    "runshellcommand": _shell("command", "gemini.run_shell_command"),
    "executecommand": _shell("command", "cline.execute_command"),
    "execcommand": _shell("cmd", "codex.exec_command"),
    "readfile": _read("read_file"),
    "writetofile": _write("cline.write_to_file"),
    "writefile": _write("gemini.write_file"),
    "replaceinfile": _replace("cline.replace_in_file"),
    "replace": _replace("gemini.replace"),
}


def normalize(tool_name: str, arguments: Optional[Mapping[str, Any]]) -> Normalized:
    args = dict(arguments or {})
    key = toolshape.normalize(tool_name)
    fn = MAPPINGS.get(key)
    if fn is not None and not set(args) <= _ALLOWED_KEYS.get(key, frozenset()):
        fn = None   # extra or unknown argument: not the official shape, judge as sent
    out = fn(args) if fn is not None else None
    if out is not None and out[2] != "shell":
        new_tool, new_args, kind, mapping_id = out
        return Normalized(new_tool, new_args, kind, mapping_id, tool_name, args)
    if out is not None:  # a shell mapping: first check for a plain editor CLI invocation inside it
        cmd = out[1]["command"]
        cli = _cli_editor(cmd)
        if cli is not None:
            new_tool, new_args, kind, mapping_id = cli
            return Normalized(new_tool, new_args, kind, mapping_id, tool_name, args)
        return Normalized(out[0], out[1], out[2], out[3], tool_name, args)
    shell_tool, shell_args = (out[0], out[1]) if fn is not None and out is not None and out[2] == "shell" else (tool_name, args)
    if toolshape.is_terminal(shell_tool):
        cmd = toolshape.command_of(shell_tool, shell_args)
        cli = _cli_editor(cmd) if cmd else None
        if cli is not None:
            new_tool, new_args, kind, mapping_id = cli
            return Normalized(new_tool, new_args, kind, mapping_id, tool_name, args)
    kind = "shell" if toolshape.is_terminal(tool_name) else "other"
    return Normalized(tool_name, args, kind, None, tool_name, args)
