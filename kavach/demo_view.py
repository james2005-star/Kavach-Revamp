"""Demo-only, read-only window on the live map (branch demo-live; docs/demo/live-demo-plan.md).

Information only. Nothing here returns or changes a verdict, and no minister reads it.

Off unless BOTH switches are on:
    KAVACH_LIVE_MAP=on     the live Mapper itself (kavach/lineage/live.py)
    KAVACH_DEMO_VIEW=on    these routes

Routes (GET only, answered only to a caller on this machine):
    /demo/map                      the viewer page (web/live-map.html), which asks the three below once a second
    /demo/map/sessions             the session trees the live Mapper has seen
    /demo/map/snapshot?session=ID  the map of one session tree as it stands (LiveMapper.snapshot)
    /demo/verdicts?since=N         the last verdicts given at /check: tool name, verdict, deciding minister,
                                   and for every minister that did not allow: its rule id and that rule's
                                   recorded source, copied from kavach/data/rule_registry.json

What is kept of a verdict: the tool name, the verdict, rule ids. No command text, no arguments, no file content.
The map itself carries file and program names; it is meant for the practice project of the demo.
"""
from __future__ import annotations

import json
import os
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse

SWITCH = "KAVACH_DEMO_VIEW"
_TRUE = ("1", "true", "yes", "on")
_ROOT = Path(__file__).resolve().parent
PAGE = _ROOT.parent / "web" / "live-map.html"
REGISTRY = _ROOT / "data" / "rule_registry.json"
# A real caller's address is an IP. "testclient" is what the in-process test client reports.
_LOCAL = ("127.0.0.1", "::1", "testclient")
MAX_VERDICTS = 200
_SOURCE_FIELDS = ("source", "type", "id", "name", "where")


def enabled(env: Optional[dict] = None) -> bool:
    return str((env if env is not None else os.environ).get(SWITCH, "off")).strip().lower() in _TRUE


def _load_sources() -> Dict[str, List[dict]]:
    """rule id -> its recorded sources (the fields that say where the rule comes from, nothing else)."""
    try:
        rules = json.loads(REGISTRY.read_text(encoding="utf-8")).get("rules", [])
    except (OSError, ValueError, AttributeError):
        return {}
    out: Dict[str, List[dict]] = {}
    for rule in rules:
        if isinstance(rule, dict) and isinstance(rule.get("id"), str):
            out[rule["id"]] = [{k: str(s.get(k, "")) for k in _SOURCE_FIELDS}
                               for s in rule.get("sources") or [] if isinstance(s, dict)]
    return out


class VerdictLog:
    """The last MAX_VERDICTS verdicts, numbered in arrival order. `record` swallows its own errors."""

    def __init__(self) -> None:
        self._rows: Deque[dict] = deque(maxlen=MAX_VERDICTS)
        self._n = 0
        self._lock = threading.Lock()
        self._sources = _load_sources()

    def record(self, call: Any, decision: Any) -> None:
        try:
            findings = []
            for name, result in (getattr(decision, "ministers", None) or {}).items():
                verdict = getattr(result, "verdict", None)
                if verdict in (None, "ALLOW"):
                    continue
                rule = getattr(result, "matched_id", None)
                findings.append({"minister": name, "verdict": verdict, "rule": rule,
                                 "sources": self._sources.get(rule or "", [])})
            with self._lock:
                self._n += 1
                self._rows.append({
                    "n": self._n,
                    "ts": time.strftime("%H:%M:%S"),
                    "session": getattr(decision, "domain_id", None) or getattr(decision, "session_id", None),
                    "agent": getattr(decision, "agent_id", None) or "main",
                    "tool": str(getattr(call, "tool_name", "") or "")[:80],
                    "verdict": getattr(decision, "verdict", None),
                    "decided_by": getattr(decision, "decided_by", None),
                    "findings": findings,
                })
        except Exception:
            pass

    def since(self, n: int = 0) -> List[dict]:
        with self._lock:
            return [row for row in self._rows if row["n"] > n]


def install(app: FastAPI, state: Dict[str, Any]) -> VerdictLog:
    """Add the read-only routes to the service. `state["coordinator"]` is read at request time."""
    log = VerdictLog()

    def local_only(request: Request) -> None:
        host = request.client.host if request.client else ""
        if host not in _LOCAL:
            raise HTTPException(status_code=403, detail="The demo view answers only on this machine.")

    def mapper() -> Any:
        live_map = getattr(state.get("coordinator"), "live_map", None)
        if live_map is None:
            raise HTTPException(status_code=404, detail="The live map is off (KAVACH_LIVE_MAP).")
        return live_map

    @app.get("/demo/map", include_in_schema=False)
    def page(request: Request) -> HTMLResponse:
        local_only(request)
        if not PAGE.is_file():
            raise HTTPException(status_code=404, detail="The viewer page is not installed.")
        return HTMLResponse(PAGE.read_text(encoding="utf-8"), headers={"Cache-Control": "no-store"})

    @app.get("/demo/map/sessions", include_in_schema=False)
    def sessions(request: Request) -> Dict[str, Any]:
        local_only(request)
        live_map = mapper()
        rows = []
        for session in live_map.sessions():           # oldest first; the page shows the newest
            snap = live_map.snapshot(session)
            if snap is not None:
                rows.append({"session": session, "events": snap["events"],
                             "nodes": len(snap["nodes"]), "edges": len(snap["edges"])})
        return {"sessions": rows, "map_errors": getattr(live_map, "errors", 0)}

    @app.get("/demo/map/snapshot", include_in_schema=False)
    def snapshot(request: Request, session: str) -> Dict[str, Any]:
        local_only(request)
        snap = mapper().snapshot(session)
        if snap is None:
            raise HTTPException(status_code=404, detail="Nothing has been seen of that session.")
        return snap

    @app.get("/demo/verdicts", include_in_schema=False)
    def verdicts(request: Request, since: int = 0) -> Dict[str, Any]:
        local_only(request)
        return {"verdicts": log.since(since)}

    return log
