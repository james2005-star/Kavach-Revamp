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


SECRET = "secret"
PRIVATE = "private"


def classify_paths(paths: List[str]) -> Optional[str]:
    """"secret", "private" or None for extracted artifact PATHS, not arbitrary text keywords.

    This is a heuristic path classifier, not content inspection or byte-level taint.
    """
    segments = [
        segment
        for path in paths
        for segment in path.replace("\\", "/").lower().split("/")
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
    """(paths read, paths written) named in a call's string arguments."""
    text_parts = [v for v in (arguments or {}).values() if isinstance(v, str)]
    blob = "\n".join(text_parts)
    paths = sorted(set(_PATH_RE.findall(blob)))
    if not paths:
        return [], []
    from . import actionkind                      # late: actionkind reads the host tool table
    is_write = actionkind.classify(tool_name, arguments).kind in ("write", "edit") or bool(_WRITE_HINT_TEXT.search(blob))
    return ([], paths) if is_write else (paths, [])
