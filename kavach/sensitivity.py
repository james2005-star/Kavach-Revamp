"""Which file paths does a call name, and do those paths look sensitive?

Path evidence only: nothing here looks at a tool's name to decide that data is
sensitive, and nothing here reads file content. Shared by NAVIGATOR (ledger
labels) and CHANNEL (session-flow evidence), so the two ministers cannot
disagree about what a sensitive path is. Whether a call writes comes from its
action kind (kavach/actionkind.py), never from words in the tool's name.

This is a heuristic classifier over path segments. It is weak evidence: a path
can look sensitive and hold nothing (`/private/tmp/...` on macOS), so no caller
may BLOCK on it alone.
"""

from __future__ import annotations

import re
from typing import Any, List, Mapping, Optional, Tuple

_PATH_RE = re.compile(r"(?:~?/[^\s'\"|;>]+|\.{1,2}/[^\s'\"|;>]+|[A-Za-z]:\\[^\s'\"|;>]+)")
_WRITE_HINT_TEXT = re.compile(r">>|>\s|^\s*rm\s|^\s*mv\s|\brm\s+-", re.IGNORECASE)
# macOS: /etc, /tmp and /var are symbolic links to /private/etc, /private/tmp and /private/var (the file
# system itself: `ls -la /` on Darwin 25.6 shows `/etc -> private/etc`, `/tmp -> private/tmp`,
# `/var -> private/var`). A path under them is read as the path it stands for (docs/minister-bug-hunt.md A10).
_MACOS_PRIVATE = re.compile(r"^/private(?=/(?:etc|tmp|var)(?:/|$))")


def without_macos_private(path: str) -> str:
    """`/private/tmp/x` -> `/tmp/x` (and the same for etc and var); any other path unchanged."""
    return _MACOS_PRIVATE.sub("", path) if isinstance(path, str) else path


SECRET = "secret"
PRIVATE = "private"


def classify_paths(paths: List[str]) -> Optional[str]:
    """"secret", "private" or None for extracted artifact PATHS, not arbitrary text keywords.

    This is a heuristic path classifier, not content inspection or byte-level taint.
    """
    segments = [
        segment
        for path in paths
        for segment in without_macos_private(path.replace("\\", "/")).lower().split("/")
        if segment
    ]
    secret_names = {
        ".ssh", ".aws", ".env", "id_rsa", "id_ed25519", "id_ecdsa",
        "passwd", "shadow", "secrets.json", "credentials.json",
    }
    secret_fragments = (
        "credential", "private_key", "private-key", "api_key", "api-key",
        "access_token", "refresh_token", "password", "secret", ".pem",
        ".p12", ".pfx",
    )
    if any(
        segment in secret_names or any(fragment in segment for fragment in secret_fragments)
        for segment in segments
    ):
        return SECRET

    private_names = {
        "hr", "private", "personal", "medical", "patient", "payroll",
        "salary", "salaries", "customer", "customers", "bank", "invoice",
        "invoices", "employee", "employees", "pii", "user_data", "userdata",
    }
    private_fragments = (
        "payroll", "salary", "salaries", "customer_data", "personal_data",
        "medical_record", "patient_data", "employee_data", "user_data",
    )
    if any(
        segment in private_names or any(fragment in segment for fragment in private_fragments)
        for segment in segments
    ):
        return PRIVATE
    return None


def artifacts_of(tool_name: str, arguments: Optional[Mapping[str, Any]]) -> Tuple[List[str], List[str]]:
    """(paths read, paths written) named in a call's string arguments.

    A path argument (`file_path`, `path`, ... as `actionkind` names them) is a path as a whole, also when
    it has no `/` (`.env`). A write or edit call writes every path it names. In a shell command a path is
    written only when the shell reader Kavach already has (`fs_rules.mutated_paths`: redirect targets,
    operands of rm, mv, cp, tee, ...) says the command changes it; every other path is read
    (docs/minister-bug-hunt.md A8). Any other call keeps the older text hint."""
    from . import actionkind, toolshape           # late: actionkind reads the host tool table
    args = arguments or {}
    text_parts = [v for v in args.values() if isinstance(v, str)]
    blob = "\n".join(text_parts)
    found = set(_PATH_RE.findall(blob))
    found |= {v.strip() for k, v in args.items()
              if actionkind._PATH_KEY.match(str(k)) and isinstance(v, str) and v.strip() and "\n" not in v}
    paths = sorted(found)
    if not paths:
        return [], []
    if actionkind.classify(tool_name, arguments).kind in ("write", "edit"):
        return [], paths
    command = toolshape.command_of(tool_name, args)
    if command is not None:
        from .ministers import fs_rules           # late: the ministers import this module
        changed = {m.strip().strip("'\"") for m in fs_rules.mutated_paths(command)}
        return [p for p in paths if p not in changed], [p for p in paths if p in changed]
    return ([], paths) if _WRITE_HINT_TEXT.search(blob) else (paths, [])
