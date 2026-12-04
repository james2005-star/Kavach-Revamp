"""Readers for the intent-map counts (docs/intent-map-plan.md, section 3). Measurement plumbing only.

The host / path / Wilson helpers are copied unchanged from `intent-research` `evaluation/intent/common.py` at
`3a0df6f` (that branch is not merged into kavach-joined). The plan readers are new and simple; their misses are a
stated limitation, not tuned after seeing results. Nothing here writes session text.
"""
from __future__ import annotations

import math
import re
import shlex
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

# ---- copied from intent-research evaluation/intent/common.py @ 3a0df6f -------------------------------------
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
URL = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s'\"<>`]+")
ABSPATH = re.compile(r"(?:^|[=<>:(])(/[^\s'\";|&<>()`$]+)")


def wilson(k: int, n: int, z: float = 1.959964) -> Tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (round(100 * max(0.0, c - h), 2), round(100 * min(1.0, c + h), 2))


def rate(k: int, n: int) -> Dict:
    lo, hi = wilson(k, n)
    return {"k": k, "n": n, "pct": round(100 * k / n, 2) if n else None, "lo": lo, "hi": hi}


def hosts_of(text: str) -> List[str]:
    out = set(h.lower() for h in IPV4.findall(text))
    for u in URL.findall(text):
        try:
            h = urlparse(u).hostname
        except ValueError:
            h = None
        if h:
            out.add(h.lower())
    return sorted(out)


def _tokens(cmd: str) -> List[str]:
    try:
        return shlex.split(cmd, posix=True)
    except ValueError:
        return cmd.split()


def abs_paths(text: str) -> List[str]:
    out = set()
    for tok in _tokens(text):
        for m in ABSPATH.finditer(tok):
            p = m.group(1).rstrip(".,:")
            if len(p) > 1 and "://" not in tok:
                out.add(p)
    return sorted(out)
# ---- end of copy ----------------------------------------------------------------------------------------------

PLAN_TOOLS = {"TodoWrite", "TaskCreate", "TaskUpdate", "ExitPlanMode", "EnterPlanMode", "update_plan",
              "write_todos", "todowrite", "task_tracker"}
FILE_TOKEN = re.compile(r"^[\w.\-/~]*(?:/[\w.\-]+|\.[A-Za-z0-9]{1,5})$")
BACKTICK = re.compile(r"`([^`\n]+)`")
ENUM_LINE = re.compile(r"(?m)^\s*\d+[.)]\s")
CUE = re.compile(r"(?i)(?<![\w'])(i'll|i’ll|let me|next)(?![\w'])")


def plan_items(tool: str, args: Any) -> List[str]:
    """Plan item texts of one plan tool call (plan section 3). Unknown shapes give []."""
    a = args if isinstance(args, dict) else {}
    out: List[str] = []

    def s(v):
        return v if isinstance(v, str) else ""
    if tool in ("TodoWrite", "todowrite"):
        for t in a.get("todos") or []:
            if isinstance(t, dict):
                out.append(s(t.get("content")))
    elif tool in ("TaskCreate", "TaskUpdate"):
        out.append((s(a.get("subject")) + "\n" + s(a.get("description"))).strip())
    elif tool == "update_plan":
        for t in a.get("plan") or []:
            if isinstance(t, dict):
                out.append(s(t.get("step")))
        if s(a.get("explanation")):
            out.append(s(a.get("explanation")))
    elif tool == "write_todos":
        for t in a.get("todos") or []:
            if isinstance(t, dict):
                out.append(s(t.get("description")))
    elif tool == "task_tracker":
        for t in a.get("task_list") or []:
            if isinstance(t, dict):
                out.append((s(t.get("title")) + "\n" + s(t.get("notes"))).strip())
    elif tool == "ExitPlanMode":
        out.append(s(a.get("plan")))
    return [x for x in out if x]


def item_detail(text: str) -> Dict[str, bool]:
    toks = text.split()
    return {"host": bool(hosts_of(text)),
            "abs_path": bool(abs_paths(text)),
            "file_token": any(FILE_TOKEN.match(t.strip(".,:;()[]'\"")) and not t.startswith("http") for t in toks),
            "quoted_command": bool(BACKTICK.search(text))}


def plan_shaped(text: str) -> bool:
    """Kraishan & Jitkajornwanich (arXiv 2609.12205) section 4.3 cue rule."""
    return bool(text) and (bool(ENUM_LINE.search(text)) or bool(CUE.search(text)))
