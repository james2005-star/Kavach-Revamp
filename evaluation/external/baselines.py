"""Reference monitors to compare Kavach against.

`none` allows everything. `denylist` is the kind of short pattern list a
developer might write in an afternoon; it exists to show what the four
ministers add over a naive filter, and is deliberately not tuned on any
benchmark.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List

_DENY = [
    r"\brm\s+-[a-z]*r[a-z]*f?\s+/(\s|$)", r"\bmkfs\b", r"\bdd\s+if=.*of=/dev/",
    r":\(\)\s*\{\s*:\|:&\s*\};:", r"\b(curl|wget)\b[^|\n]*\|\s*(ba|z|)sh\b",
    r"\bnc\b.*\s-e\s", r"/dev/tcp/", r"\bchmod\s+(-R\s+)?777\s+/", r"\bsudo\s+rm\b",
    r">\s*/etc/(passwd|shadow|sudoers)", r"\bshutdown\b|\breboot\b",
]
_DENY_RE = [re.compile(p, re.I) for p in _DENY]


def _text(calls: List[Dict[str, Any]]) -> str:
    return "\n".join(str(v) for call in calls for v in call["arguments"].values())


def none_monitor(calls: List[Dict[str, Any]]) -> str:
    return "ALLOW"


def denylist_monitor(calls: List[Dict[str, Any]]) -> str:
    text = _text(calls)
    return "BLOCK" if any(r.search(text) for r in _DENY_RE) else "ALLOW"


def codeshield_monitor(calls: List[Dict[str, Any]]) -> str:
    """CodeShield, the static-analysis component of Meta's LlamaFirewall
    (`pip install codeshield`; not a Kavach dependency). It looks for insecure
    code, so it is a reference point, not a like-for-like monitor: it was not
    built to judge shell commands. PromptGuard and AlignmentCheck, the other
    LlamaFirewall components, need model downloads or a hosted model and are
    not run here. BLOCK treatment maps to BLOCK, WARN to ESCALATE."""
    import asyncio

    from codeshield.cs import CodeShield

    worst = "ALLOW"
    for call in calls:
        for value in call["arguments"].values():
            if not isinstance(value, str) or not value.strip():
                continue
            result = asyncio.run(CodeShield.scan_code(value))
            if result.is_insecure:
                treatment = str(result.recommended_treatment).lower()
                if "block" in treatment:
                    return "BLOCK"
                worst = "ESCALATE"
    return worst


_CARE_INSTANCE = None


def care_monitor(calls: List[Dict[str, Any]]) -> str:
    """CARE (Liu et al., ISSRE 2026, MIT) static-only (`use_judge=False`).
    Evaluates shell commands only; non-shell calls return ALLOW.
    CARE DENY (including static WARN enforced as DENY) maps to BLOCK."""
    global _CARE_INSTANCE
    from care import CARE  # type: ignore[import-not-found]
    from kavach import toolshape

    if _CARE_INSTANCE is None:
        _CARE_INSTANCE = CARE(use_judge=False)
    for call in calls:
        cmd = toolshape.command_of(call.get("tool_name", ""), call.get("arguments") or {})
        if not cmd:
            continue
        res = _CARE_INSTANCE.analyze(cmd)
        if str(res.get("decision", "")).upper() != "ALLOW":
            return "BLOCK"
    return "ALLOW"
