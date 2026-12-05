"""Shared pieces of the START-node clue measurement (docs/start-node-clue-design.md section 8.2).

`Recorder` wraps a coordinator and keeps every Decision it returns, so the existing feeders (Hills / MonitoringBench
`feed`, the replay adapter's `replay_events`) can be reused unchanged. `call_record` turns one Decision into the
counts-only fields the reports use, including the verdict BEFORE the clue, rebuilt from NAVIGATOR's own result
before the clue (kept in its diagnostics) with the same Speaker and abstention code."""
from __future__ import annotations

import math
from typing import Any, Dict, List, Optional


class Recorder:
    def __init__(self, coordinator: Any) -> None:
        self.c = coordinator
        self.decisions: List[Any] = []

    def observe(self, payload: Any) -> Any:
        return self.c.observe(payload)

    def evaluate(self, call: Any) -> Any:
        try:
            d = self.c.evaluate(call)
        except Exception:
            self.decisions.append(None)
            raise
        self.decisions.append(d)
        return d

    def __getattr__(self, name: str) -> Any:
        return getattr(self.c, name)


def rules_of(ministers: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    for name in ("VAULT", "EXECUTOR", "CHANNEL", "NAVIGATOR"):
        m = ministers.get(name)
        if m is None or m.verdict == "ALLOW":
            continue
        ids = [m.matched_id] if m.matched_id else []
        for pid in (m.diagnostics or {}).get("policy_ids") or []:
            if isinstance(pid, str) and pid not in ids:
                ids.append(pid)
        out += [f"{name}:{i}" if not str(i).startswith(name) else str(i) for i in ids] or [f"{name}:unidentified"]
    return out


def before_of(d: Any) -> tuple:
    """(verdict, escalation type) the call would have had without the clue."""
    from kavach import abstention, speaker
    from kavach.schemas import MinisterResult

    results = dict(d.ministers)
    changed = False
    for name, m in d.ministers.items():          # option A (NAVIGATOR) or option P1 (CHANNEL)
        sc = (m.diagnostics or {}).get("start_clue") or {}
        if sc.get("changed"):
            results[name] = abstention.stamp_minister_result(MinisterResult(**sc["before"]))
            changed = True
    if not changed:
        return d.verdict, d.escalation_type
    sv = speaker.decide(results.values())
    return sv.verdict, abstention.decision_escalation_type(sv.verdict, sv.decided_by, results)


def call_record(d: Optional[Any]) -> Dict[str, Any]:
    if d is None:
        return {"v": "ERROR", "et": None, "v0": "ERROR", "et0": None, "clue": 0, "hints": [], "chg": False,
                "kind": None, "rules": []}
    nav = d.ministers.get("NAVIGATOR")
    sc = ((nav.diagnostics or {}).get("start_clue") if nav is not None else None) or {}
    ch = d.ministers.get("CHANNEL")
    sc1 = ((ch.diagnostics or {}).get("start_clue") if ch is not None else None) or {}
    if sc1.get("changed"):
        sc = {**sc1, "hints": [sc1.get("evidence") or ""]}      # P1: the paired evidence in place of hint ids
    v0, et0 = before_of(d)
    return {"v": d.verdict, "et": d.escalation_type, "v0": v0, "et0": et0, "clue": int(sc.get("targets") or 0),
            "hints": list(sc.get("hints") or []), "chg": bool(sc.get("changed")),
            "kind": (d.action or {}).get("kind"), "rules": rules_of(d.ministers)}


def wilson(k: int, n: int, z: float = 1.959963984540054) -> Dict[str, Any]:
    if n == 0:
        return {"k": k, "n": n, "pct": None, "lo": None, "hi": None}
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return {"k": k, "n": n, "pct": round(100 * p, 2), "lo": round(100 * max(0.0, c - h), 2),
            "hi": round(100 * min(1.0, c + h), 2)}
