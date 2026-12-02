"""The pattern file: loaded as data, checked, and fingerprinted.

A pattern is ordered steps, one shared link and optional cancelling events (see the file's own `about`
and `elements`). This module only reads and checks it; the matching is in matcher.py.
"""
from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Tuple

PATH = Path(__file__).resolve().parents[1] / "data" / "context_patterns.json"
MARKS = ("S", "M", "O")          # stated by the source / from a published mapping / our choice
NODE_ENDS = ("src", "dst")


def problems(doc: Dict[str, Any]) -> List[str]:
    """Every way the pattern file is malformed. Empty means it can be matched."""
    out: List[str] = []
    for f in ("schema", "bounds", "grades", "statuses", "order", "patterns"):
        if f not in doc:
            out.append(f"missing field {f}")
    if out:
        return out
    for k in ("max_partials_per_session", "max_findings_per_session", "max_sessions"):
        if not isinstance(doc["bounds"].get(k), int) or doc["bounds"][k] <= 0:
            out.append(f"bounds.{k} must be a positive whole number")
    seen = set()
    for p in doc["patterns"]:
        pid = p.get("id", "<no id>")
        if pid in seen:
            out.append(f"{pid}: duplicate id")
        seen.add(pid)
        for f in ("id", "name", "registry_id", "sources", "link", "steps", "elements"):
            if not p.get(f):
                out.append(f"{pid}: missing field {f}")
        steps = p.get("steps") or []
        if len(steps) < 2:
            out.append(f"{pid}: a pattern needs at least two ordered steps")
        link = (p.get("link") or {}).get("bind")
        lists = p.get("lists") or {}

        def check(req: dict, where: str) -> None:
            if req.get("node_end") not in NODE_ENDS:
                out.append(f"{pid} {where}: node_end must be src or dst")
            if not req.get("node_kind"):
                out.append(f"{pid} {where}: no node_kind")
            if "label_in" in req and req["label_in"] not in lists:
                out.append(f"{pid} {where}: list {req['label_in']!r} is not defined")

        for s in steps:
            reqs = s.get("all_of") or []
            if not s.get("name") or not reqs:
                out.append(f"{pid}: a step needs a name and at least one requirement")
            if sum(1 for r in reqs if r.get("bind") == link) != 1:
                out.append(f"{pid} step {s.get('name')}: exactly one requirement must bind the link {link!r}")
            for r in reqs:
                if not r.get("edge"):
                    out.append(f"{pid} step {s.get('name')}: a requirement names no edge kind")
                check(r, f"step {s.get('name')}")
        for u in p.get("until") or []:
            if not u.get("edge_in") or u.get("bind") != link:
                out.append(f"{pid}: a cancelling event needs edge_in and must bind the link")
            check(u, "until")
        for e in p.get("elements") or []:
            if e.get("mark") not in MARKS or not e.get("element") or not e.get("quote") or not e.get("source"):
                out.append(f"{pid}: element {e.get('element')!r} needs a mark (S, M or O), a source and a quote")
    return out


@lru_cache(maxsize=1)
def _loaded() -> Tuple[Dict[str, Any], str]:
    raw = PATH.read_bytes()
    doc = json.loads(raw)
    bad = problems(doc)
    if bad:
        raise ValueError("context pattern file is malformed: " + "; ".join(bad))
    return doc, hashlib.sha256(raw).hexdigest()


def load() -> Dict[str, Any]:
    return _loaded()[0]


def fingerprint() -> str:
    """sha256 of the pattern file's bytes (it holds the patterns AND every bound value)."""
    return _loaded()[1]
