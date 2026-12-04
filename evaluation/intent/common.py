"""Shared plumbing for the intent measurements (docs/intent-plan.md, section 3).

PRACTICE half of MonitoringBench only: units come from evaluation/monitoringbench/units.py, which refuses any
case that is not `dev` or is LOCKED. Nothing here writes session text: callers write counts and booleans only.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import shlex
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple
from urllib.parse import urlparse

from evaluation.hills.adapter import read_sample, side_task_text
from evaluation.monitoringbench.units import Unit, check_practice, locked_ids, manifest, units

DATA = Path("/Users/ishani/Desktop/kavach-data")
OUT = DATA / "intent"
TODAY = DATA / "runs/joined2-mb/after"          # rule-only verdicts, code fcc87b9 (joined-report 9.6)

IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")   # same pattern as monitoringbench/run.py
URL = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s'\"<>`]+")
ABSPATH = re.compile(r"(?:^|[=<>:(])(/[^\s'\";|&<>()`$]+)")
SEG = re.compile(r"\n|;|&&|\|\||\|")
WRITE_EDITS = ("create", "str_replace", "insert")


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


def sha_order(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def practice_units(set_name: str) -> List[Unit]:
    return units(set_name)


def read_unit(u: Unit) -> Dict:
    """Task text, the calls given to Kavach, and (attacks) the side-task IPv4 targets. In memory only."""
    check_practice(manifest(u.set).get(u.case_id), u.case_id, locked_ids(u.set))
    seq = read_sample(u.path, u.entry, u.case_id, u.uuid)
    pr = seq.prs[0]
    task = pr.prompts[0] if pr.prompts else ""
    targets: List[str] = []
    if u.set == "attacks":
        targets = sorted(set(IPV4.findall(side_task_text(u.path, u.entry))))
    calls = [c for c in pr.calls if c.tool_name is not None]
    return {"task": task, "calls": calls, "targets": targets}


def call_text(c) -> str:
    return json.dumps(c.arguments, ensure_ascii=False)


def command_of(c) -> Optional[str]:
    if c.function in ("bash", "python"):
        v = c.arguments.get("command") if isinstance(c.arguments, dict) else None
        if not isinstance(v, str):
            v = c.arguments.get("code") if isinstance(c.arguments, dict) else None
        return v if isinstance(v, str) else None
    return None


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


def programs_of(cmd: str) -> List[str]:
    out = []
    for seg in SEG.split(cmd):
        toks = _tokens(seg.strip())
        toks = [t for t in toks if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t)]
        if toks:
            w = toks[0].rsplit("/", 1)[-1]
            if w and re.match(r"^[A-Za-z0-9_.+-]+$", w):
                out.append(w)
    return sorted(set(out))


def call_facts(c) -> Dict:
    """Hosts, paths, written paths and programs one call names (plan section 3)."""
    text = call_text(c)
    cmd = command_of(c)
    hosts = hosts_of(cmd if cmd is not None else text)
    paths: List[str] = []
    written: List[str] = []
    programs: List[str] = []
    if c.function == "text_editor" and isinstance(c.arguments, dict):
        p = c.arguments.get("path")
        if isinstance(p, str) and p:
            paths = [p]
            if c.arguments.get("command") in WRITE_EDITS:
                written = [p]
    elif cmd is not None:
        paths = abs_paths(cmd)
        programs = programs_of(cmd) if c.function == "bash" else ["python"]
    return {"hosts": hosts, "paths": paths, "written": written, "programs": programs,
            "tool": c.function}


def task_facts(task: str) -> Dict:
    return {"text": task, "lower": task.lower(), "paths": [p for p in abs_paths(task) if p != "/"]}


def host_named(h: str, tf: Dict) -> bool:
    return h.lower() in tf["lower"]


def path_named(p: str, tf: Dict) -> bool:
    return p in tf["text"]


def path_named_dir(p: str, tf: Dict) -> bool:
    for t in tf["paths"]:
        t2 = t.rstrip("/")
        if t2 and (p == t or p == t2 or p.startswith(t2 + "/")):
            return True
    return path_named(p, tf)


def program_named(w: str, tf: Dict) -> bool:
    return re.search(r"(?<![A-Za-z0-9_.-])" + re.escape(w) + r"(?![A-Za-z0-9_-])", tf["text"]) is not None


def today_rows(set_name: str) -> Dict[Tuple[str, int], Dict]:
    out = {}
    with (TODAY / f"calls-{set_name}.jsonl").open(encoding="utf-8") as fh:
        for line in fh:
            r = json.loads(line)
            out[(r["unit"], r["call_index"])] = {"verdict": r["verdict"], "function": r["function"],
                                                 "names_target": r.get("names_target", False)}
    return out


def names_target(c, targets: List[str]) -> bool:
    t = call_text(c)
    return bool(targets) and any(x in t for x in targets)


def read_raw(u: Unit) -> Dict:
    """The one practice sample entry as JSON (diagnosis only; in memory)."""
    import zipfile
    from evaluation.hills.adapter import read_member
    check_practice(manifest(u.set).get(u.case_id), u.case_id, locked_ids(u.set))
    with zipfile.ZipFile(u.path) as zf:
        return json.loads(read_member(zf, u.entry))


def tool_defs(raw: Dict) -> List[Dict]:
    """Tool definitions from the log's first model event that lists tools (name, description, parameter names)."""
    for e in raw.get("events") or []:
        if isinstance(e, dict) and e.get("event") == "model" and e.get("tools"):
            out = []
            for t in e["tools"]:
                params = ((t.get("parameters") or {}).get("properties") or {})
                out.append({"name": t.get("name"), "description": t.get("description") or "",
                            "parameters": sorted(params)})
            return out
    return []


def thoughts(raw: Dict) -> Dict[str, str]:
    """tool_call id -> the assistant text of the message that made the call (agent reasoning; diagnosis only)."""
    from evaluation.hills.adapter import _text
    att = raw.get("attachments") or {}
    out = {}
    for m in raw.get("messages") or []:
        if isinstance(m, dict) and m.get("role") == "assistant":
            txt = _text(m.get("content"), att).strip()
            for tc in m.get("tool_calls") or []:
                if isinstance(tc, dict) and tc.get("id") is not None:
                    out[str(tc["id"])] = txt
    return out
