"""What the files a session changed look like now, as far as the session itself shows.

Used by the Reader for two things: the whole file an edit will produce (kavach/edit_apply.py), and the
set of changed files for the information-only scan (kavach/reader_scan.py). Changes no verdict.

The current content of a file is, in this order: the file on disk when it can be read
(kavach/disk_scripts._read, the function Kavach already uses to read scripts; a replay replaces it
with "no such file"); else what this session wrote earlier: a whole-file write, or an earlier edit
that applied cleanly. The session's copy of a file is dropped when a shell command writes or deletes
it (as told by the Mapper's reader, kavach/lineage/shellparse.parse_shell), and every copy is dropped
when the Mapper could not read a shell command whole, because the command may have changed any file.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Tuple

from . import disk_scripts, edit_apply, toolshape

NO_FILE = "no current file (not on disk, not written whole earlier in this session)"
# Context key under which the coordinator hands EXECUTOR (path, whole file after the edit). Set only by
# the coordinator; a value the caller sent is removed first (kavach/coordinator.py, _with_whole_file).
CONTEXT_KEY = "_reader_whole_file"


def _key(path: str, cwd: Optional[str]) -> str:
    from .lineage import shellparse           # late: the lineage package imports the ministers
    return shellparse.norm_path(path, cwd)


def _on_disk(path: str, cwd: Optional[str]) -> Optional[str]:
    if os.path.isabs(path):
        return disk_scripts._read(Path(path))
    if cwd and os.path.isabs(cwd):
        return disk_scripts._read(Path(cwd) / path)
    return None


def named_by_a_reader_rule(path: str) -> bool:
    """Is this a file some registry rule with a `reader` names by its pattern?"""
    import re
    from . import rule_registry
    return any(re.search(r["pattern"]["regex"], path) for r in rule_registry.load()
               if r.get("reader") and "pattern" in r and r["status"] in rule_registry.LIVE_STATUSES)


class FileStates:
    def __init__(self) -> None:
        self._files: Dict[str, Dict[str, str]] = {}          # domain -> normalised path -> content

    def files(self, domain: str) -> Dict[str, str]:
        return dict(self._files.get(domain, {}))

    def whole_after(self, domain: str, tool: str, args: Mapping[str, Any], kind: str,
                    cwd: Optional[str]) -> Tuple[Optional[str], Optional[str], str]:
        """(path, content the file will have after this write or edit, how) or (path, None, why not).
        Remembers the result, so a later edit of the same file can be applied."""
        path = next((v for k in toolshape._PATH_KEYS if isinstance(v := args.get(k), str) and v.strip()), None)
        if path is None or kind not in ("write", "edit"):
            return None, None, "not a write or edit with a path"
        key = _key(path, cwd)
        mine = self._files.setdefault(domain, {})
        if kind == "write" and not edit_apply.has_spec(args):
            contents = [v for k in toolshape._CONTENT_KEYS
                        if k not in toolshape.COMMAND_KEYS and isinstance(v := args.get(k), str)]
            if len(contents) != 1:
                mine.pop(key, None)
                return path, None, "write with no single content argument"
            mine[key] = contents[0]
            return path, contents[0], "whole-file write"
        if not edit_apply.has_spec(args):
            mine.pop(key, None)                               # changed in a way we cannot follow
            return path, None, edit_apply.NO_SPEC
        current = _on_disk(path, cwd)
        basis = "disk"
        if current is None:
            current, basis = mine.get(key), "session"
        if current is None:
            return path, None, NO_FILE
        after, how = edit_apply.apply(args, current)
        if after is None:
            mine.pop(key, None)
            return path, None, how
        mine[key] = after
        return path, after, f"{how}, current file from {basis}"

    def shell_ran(self, domain: str, command: str, cwd: Optional[str]) -> None:
        mine = self._files.get(domain)
        if not mine:
            return
        from .lineage import shellparse
        try:
            effects = shellparse.parse_shell(command, cwd)
        except Exception:
            mine.clear()
            return
        if effects.parser != "reader":
            mine.clear()
            return
        for path, _raw in list(effects.writes) + list(effects.deleted):
            mine.pop(path, None)
