"""Demo-only, read-only window on the live map (branch demo-live; docs/demo/run-sheet.md).

Information only. Nothing here returns or changes a verdict, and no minister reads it.

Off unless BOTH switches are on:
    KAVACH_LIVE_MAP=on     the live Mapper itself (kavach/lineage/live.py)
    KAVACH_DEMO_VIEW=on    these routes

Routes (GET only, answered only to a caller on this machine):
    /demo/map                      the viewer page (web/live-map.html), which asks the routes below once a second
    /demo/map/sessions             the session trees the live Mapper has seen, and what this build can show
    /demo/map/snapshot?session=ID  the map of one session tree as it stands (LiveMapper.snapshot)
    /demo/verdicts?since=N         the last verdicts given at /check: who acted, what kind of action, the map
                                   marks the action drew, every minister's vote with its rule id and the
                                   rule's own registry text and recorded source (kavach/data/rule_registry.json)
    /demo/messages?session=ID      who told whom: the task text the main agent gave each sub-agent (its start)
                                   and the start of each sub-agent's report, in time order
    /demo/context?session=ID       the context minister's findings, when this build has it (see `build()`)

What is kept of a verdict: the tool name, the action kind, the verdict and rule ids, and the names of the
map marks the action drew (file, program and host names, as on the map). No command text, no argument
values, no file content, and none of a minister's own reason text (it can quote the command).

What is kept of a message: its first MESSAGE_CHARS characters, in memory only (the last MAX_MESSAGES rows).
The page shows them as plain text. It is meant for the practice project of the demo.
"""
from __future__ import annotations

import json
import os
import re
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
MAX_MESSAGES = 200
MESSAGE_CHARS = 80
MAX_ACTION_MARKS = 12
_SOURCE_FIELDS = ("source", "type", "id", "name", "where")
# Claude Code's sub-agent tool ("Task" in older versions) and the tool a sub-agent may report through
# (https://code.claude.com/docs/en/hooks: SubagentStop, "SubagentHandback ... tool_input.message").
SPAWN_TOOLS = ("Agent", "Task")
HANDBACK_TOOL = "SubagentHandback"
# The Speaker's policy (kavach/speaker.py docstring), in plain words.
FINAL_WHY = {"BLOCK": "A block from any minister wins.",
             "ESCALATE": "No minister blocked, and at least one asked for the person to decide.",
             "ALLOW": "Every minister allowed it."}


def enabled(env: Optional[dict] = None) -> bool:
    return str((env if env is not None else os.environ).get(SWITCH, "off")).strip().lower() in _TRUE


def _load_rules() -> Dict[str, dict]:
    """rule id -> the registry's own words for it: what it asserts, its kind, its recorded sources."""
    try:
        rules = json.loads(REGISTRY.read_text(encoding="utf-8")).get("rules", [])
    except (OSError, ValueError, AttributeError):
        return {}
    out: Dict[str, dict] = {}
    for rule in rules:
        if isinstance(rule, dict) and isinstance(rule.get("id"), str):
            out[rule["id"]] = {
                "kind": str(rule.get("kind") or ""),
                "asserts": str(rule.get("asserts") or ""),
                "sources": [{k: str(s.get(k, "")) for k in _SOURCE_FIELDS}
                            for s in rule.get("sources") or [] if isinstance(s, dict)],
            }
    return out


def _short_source(name: str) -> str:
    """'SigmaHQ rules (Detection Rule License 1.1)' -> 'SigmaHQ rules' (the licence note is dropped)."""
    return re.sub(r"\s*\([^)]*\)\s*$", "", name or "").strip() or name


def explain(rule: Optional[str], verdict: Optional[str], rules: Dict[str, dict]) -> Dict[str, str]:
    """One plain line for one minister's vote, made only from the registry's own text and glue words."""
    if not rule:
        return {"reason": "Nothing matched." if verdict == "ALLOW" else "No rule named.", "detail": ""}
    entry = rules.get(rule)
    if entry is None:
        return {"reason": "Rule " + rule + " (not in the public-source register).", "detail": ""}
    src = (entry["sources"] or [{}])[0]
    cite = "%s, %s" % (_short_source(src.get("source", "")), src.get("id", "")) if src else ""
    if entry["kind"] == "detection" and src.get("name"):
        return {"reason": "Matches the public rule “%s” (%s)." % (src["name"], _short_source(src.get("source", ""))),
                "detail": "The rule: " + entry["asserts"]}
    reason = entry["asserts"][:1].upper() + entry["asserts"][1:] if entry["asserts"] else "Rule " + rule + "."
    detail = ("Grounded in “%s” (%s)." % (src.get("name"), cite)) if src.get("name") else ""
    return {"reason": reason, "detail": detail}


def _plain_text(value: Any, limit: int = MESSAGE_CHARS) -> str:
    text = " ".join(str(value or "").split())
    # correctness-fixes 1c (CWE-532): a kept message never holds a secret value. The whole text is searched (the
    # gitleaks default config, kavach/redact.py) before it is cut, so a value cut at the limit is withheld too.
    from . import redact
    text = redact.text(text, redact.secret_values(observed=_Text(str(value or ""))))
    return text if len(text) <= limit else text[:limit].rstrip() + "…"


class _Text:
    """A bare text in the shape redact.secret_values reads."""

    def __init__(self, text: str) -> None:
        self.text, self.arguments = text, {}


def _akey(domain: str, session_id: str, agent_id: Optional[str]) -> str:
    """The live map's own agent key (kavach/lineage/live.py, LiveMapper._akey)."""
    if session_id == domain:
        return agent_id or "main"
    return session_id if not agent_id else f"{session_id}::{agent_id}"


def build(coordinator: Any) -> Dict[str, Any]:
    """What this build of Kavach can show about how the map is used. Read, never set."""
    try:
        from .ministers import channel_reading  # noqa: F401  (present only once channel-fix is merged)
        channel = "on" if getattr(coordinator, "live_map", None) is not None else "off"
    except ImportError:
        channel = "absent"
    if not hasattr(coordinator, "context"):
        context = "absent"
    else:
        context = "on" if getattr(coordinator, "context", None) is not None else "off"
    return {"channel_reads_map": channel, "context_minister": context}


def _action_marks(live_map: Any, domain: str, akey: str, blocked: bool) -> List[dict]:
    """The map marks the newest call of this agent drew (a blocked call is in the feed at once; an allowed
    one waits in `pending` until its result). Names only, as on the map."""
    if live_map is None:
        return []
    with live_map._lock:
        m = live_map._maps.get(domain)
        if m is None:
            return []
        rec = None
        if blocked:
            rec = next((r for r in reversed(list(m.feed)) if r.get("kind") == "call" and r.get("agent") == akey), None)
        else:
            for ak, call, scratch, sst in reversed(list(m.pending.values())):
                if ak == akey:
                    rec = m._call_record(ak, call, scratch, sst)
                    break
        if rec is None:
            return []
        return [{"id": n.get("id"), "kind": n.get("kind"), "label": str(n.get("label") or "")[:60]}
                for n in (rec.get("nodes") or [])[:MAX_ACTION_MARKS]]


class VerdictLog:
    """The last MAX_VERDICTS verdicts, numbered in arrival order. `record` swallows its own errors."""

    def __init__(self, state: Optional[Dict[str, Any]] = None) -> None:
        self._rows: Deque[dict] = deque(maxlen=MAX_VERDICTS)
        self._n = 0
        self._lock = threading.Lock()
        self._state = state if state is not None else {}
        self._rules = _load_rules()

    def record(self, call: Any, decision: Any) -> None:
        try:
            findings, votes = [], []
            for name, result in (getattr(decision, "ministers", None) or {}).items():
                verdict = getattr(result, "verdict", None)
                rule = getattr(result, "matched_id", None)
                entry = self._rules.get(rule or "")
                vote = {"minister": name, "verdict": verdict, "rule": rule, **explain(rule, verdict, self._rules)}
                diag = getattr(result, "diagnostics", None) or {}
                if verdict not in (None, "ALLOW") and isinstance(diag.get("map_facts"), list):
                    # the live map's facts this vote used, exactly as the minister put them in its evidence
                    vote["map_facts"] = [dict(f) for f in diag["map_facts"][:MAX_ACTION_MARKS] if isinstance(f, dict)]
                if verdict not in (None, "ALLOW") and isinstance(diag.get("session_evidence"), dict):
                    vote["session_evidence"] = {k: diag["session_evidence"].get(k) for k in ("evidence", "seen_in")}
                if name == "CHANNEL":
                    reading = (getattr(result, "diagnostics", None) or {}).get("destination_reading")
                    if isinstance(reading, dict):         # counts and kinds only (channel-fix); never a value
                        vote["map_reading"] = {k: reading[k] for k in ("read", "why", "kinds", "noted") if k in reading}
                votes.append(vote)
                if verdict in (None, "ALLOW"):
                    continue
                findings.append({"minister": name, "verdict": verdict, "rule": rule,
                                 "sources": entry["sources"] if entry else []})
            domain = getattr(decision, "domain_id", None) or getattr(decision, "session_id", None)
            session = getattr(call, "session_id", None) or domain
            akey = _akey(domain, session, getattr(call, "agent_id", None))
            coordinator = self._state.get("coordinator")
            try:
                marks = _action_marks(getattr(coordinator, "live_map", None), domain, akey,
                                      getattr(decision, "verdict", None) == "BLOCK")
            except Exception:
                marks = []
            action = getattr(decision, "action", None) or {}
            with self._lock:
                self._n += 1
                self._rows.append({
                    "n": self._n,
                    "ts": time.strftime("%H:%M:%S"),
                    "session": domain,
                    "agent": getattr(decision, "agent_id", None) or "main",
                    "agent_node": "agent:" + akey,
                    "tool": str(getattr(call, "tool_name", "") or "")[:80],
                    "kind": action.get("kind") if isinstance(action, dict) else None,
                    "marks": marks,
                    "verdict": getattr(decision, "verdict", None),
                    "decided_by": getattr(decision, "decided_by", None),
                    "why": FINAL_WHY.get(getattr(decision, "verdict", None), ""),
                    "votes": votes,
                    "findings": findings,
                })
        except Exception:
            pass

    def since(self, n: int = 0) -> List[dict]:
        with self._lock:
            return [row for row in self._rows if row["n"] > n]


class MessageLog:
    """Who told whom, from hook events the service already receives:

      * PreToolUse of the Agent tool (at /check): its `prompt` is the task the caller gives a sub-agent.
      * SubagentStart (at /observe): the sub-agent's `agent_id`. The hook input names no link to the Agent
        call, so the oldest open task of the same `subagent_type` is taken (then the oldest open task).
      * PostToolUse of the Agent tool (at /observe): its `tool_response.agentId` and the sub-agent's final
        text. This is the documented link; it corrects the guess above when the id is one seen at a start.
      * SubagentHandback (at /check, from a sub-agent): `message` is the report, when the sub-agent uses it.
      * SubagentStop (at /observe): `last_assistant_message`, the sub-agent's final text.

    A sub-agent's report is shown once (the first of handback, stop, Agent result). Every method swallows
    its own errors; nothing here is read by a minister."""

    def __init__(self) -> None:
        self._rows: Deque[dict] = deque(maxlen=MAX_MESSAGES)
        self._n = 0
        self._lock = threading.Lock()
        self._agents: Dict[str, Dict[str, dict]] = {}     # domain -> agent node -> {"n", "type"}
        self._reported: Dict[str, set] = {}               # domain -> agent nodes whose report is shown

    # ---- helpers (lock held)
    def _number(self, domain: str, node: str, agent_type: Optional[str]) -> None:
        if node == "agent:main":
            return
        known = self._agents.setdefault(domain, {})
        if node not in known:
            known[node] = {"n": len(known) + 1, "type": str(agent_type or "")[:40]}
        elif agent_type and not known[node]["type"]:
            known[node]["type"] = str(agent_type)[:40]

    def _add(self, row: dict) -> dict:
        self._n += 1
        row = {"n": self._n, "ts": time.strftime("%H:%M:%S"), **row}
        self._rows.append(row)
        return row

    def _report(self, domain: str, node: Optional[str], text: Any, via: str) -> None:
        if not node or node in self._reported.setdefault(domain, set()):
            return
        task = next((r for r in reversed(self._rows)
                     if r["session"] == domain and r["kind"] == "task" and r.get("to") == node), None)
        self._reported[domain].add(node)
        self._add({"session": domain, "kind": "report", "from": node,
                   "to": task["from"] if task else "agent:main", "text": _plain_text(text), "via": via})

    @staticmethod
    def _key(arguments: Any) -> str:
        try:
            return json.dumps(arguments, sort_keys=True, default=str)
        except (TypeError, ValueError):
            return ""

    # ---- events
    def on_check(self, call: Any, decision: Any) -> None:
        try:
            tool = str(getattr(call, "tool_name", "") or "")
            if tool not in SPAWN_TOOLS and tool != HANDBACK_TOOL and not getattr(call, "agent_id", None):
                return
            domain = getattr(decision, "domain_id", None) or getattr(call, "session_id", "")
            session = getattr(call, "session_id", None) or domain
            node = "agent:" + _akey(domain, session, getattr(call, "agent_id", None))
            args = getattr(call, "arguments", None) or {}
            with self._lock:
                if getattr(call, "agent_id", None):
                    self._number(domain, node, getattr(call, "agent_type", None))
                if tool in SPAWN_TOOLS:
                    sent = getattr(decision, "verdict", None) != "BLOCK"
                    self._add({"session": domain, "kind": "task", "from": node, "to": None,
                               "to_type": str(args.get("subagent_type") or "")[:40],
                               "text": _plain_text(args.get("prompt") or args.get("description")),
                               "sent": sent, "verdict": getattr(decision, "verdict", None),
                               "key": self._key(args), "linked": "pending" if sent else "not sent"})
                elif tool == HANDBACK_TOOL and getattr(call, "agent_id", None) and \
                        getattr(decision, "verdict", None) != "BLOCK":
                    self._report(domain, node, args.get("message"), "handback")
        except Exception:
            pass

    def on_observation(self, obs: Any, result: Any) -> None:
        try:
            event = getattr(obs, "event", "")
            if event not in ("SubagentStart", "SubagentStop", "PostToolUse"):
                return
            domain = getattr(result, "domain_id", None) or getattr(obs, "session_id", "")
            session = getattr(obs, "session_id", None) or domain
            agent_id = getattr(obs, "agent_id", None)
            node = "agent:" + _akey(domain, session, agent_id)
            with self._lock:
                if agent_id:
                    self._number(domain, node, getattr(obs, "agent_type", None))
                if event == "SubagentStart":
                    open_tasks = [r for r in self._rows if r["session"] == domain and r["kind"] == "task"
                                  and r["sent"] and r["to"] is None]
                    want = str(getattr(obs, "agent_type", None) or "")
                    task = next((r for r in open_tasks if r["to_type"] == want), None) or \
                        next(iter(open_tasks), None)
                    if task is not None:
                        task["to"], task["linked"] = node, "by order of start"
                elif event == "SubagentStop":
                    self._report(domain, node, getattr(obs, "text", ""), "stop")
                elif str(getattr(obs, "tool_name", "") or "") in SPAWN_TOOLS:
                    key = self._key(getattr(obs, "arguments", None) or {})
                    task = next((r for r in self._rows if r["session"] == domain and r["kind"] == "task"
                                 and r["key"] == key and r["linked"] != "by the Agent result"), None)
                    if task is None:
                        return
                    agent_ref, text = None, ""
                    try:
                        response = json.loads(getattr(obs, "text", "") or "")
                    except ValueError:
                        response = None
                    if isinstance(response, dict):
                        agent_ref = response.get("agentId")
                        text = " ".join(b.get("text", "") for b in response.get("content") or []
                                        if isinstance(b, dict) and b.get("type") == "text")
                    known = self._agents.get(domain, {})
                    target = "agent:" + _akey(domain, session, agent_ref) if agent_ref else None
                    if target in known:
                        if task["to"] != target:
                            for other in self._rows:          # undo an order guess that took this agent
                                if other is not task and other["kind"] == "task" and other.get("to") == target:
                                    other["to"], other["linked"] = None, "pending"
                        task["to"] = target
                        task["linked"] = "by the Agent result"
                    if task["to"]:
                        self._report(domain, task["to"], text or getattr(obs, "text", ""), "result")
        except Exception:
            pass

    def view(self, session: str) -> Dict[str, Any]:
        with self._lock:
            rows = [{k: v for k, v in r.items() if k != "key"} for r in self._rows if r["session"] == session]
            return {"messages": rows, "agents": dict(self._agents.get(session, {}))}


class DemoLogs:
    """What the service tells the demo view. Both calls are made after the decision is made, and swallow
    their own errors: nothing here can change or delay a verdict."""

    def __init__(self, state: Dict[str, Any]) -> None:
        self.verdicts = VerdictLog(state)
        self.messages = MessageLog()

    def on_check(self, call: Any, decision: Any) -> None:
        self.verdicts.record(call, decision)
        self.messages.on_check(call, decision)

    def on_observation(self, obs: Any, result: Any) -> None:
        self.messages.on_observation(obs, result)


def _context_view(coordinator: Any, session: str) -> Dict[str, Any]:
    """The context minister's findings (branch context-minister-p4 / kavach-joined), trimmed to what the page
    shows: the pattern, its registry id, the steps (who, which call number), the link mark. Advice only."""
    state = build(coordinator)["context_minister"]
    if state != "on":
        return {"state": state, "findings": []}
    out = []
    for f in coordinator.context.findings(session)[-20:]:
        link = f.get("link") or {}
        out.append({
            "id": f.get("id"), "name": f.get("name"), "registry_id": f.get("registry_id"),
            "result": f.get("result"), "agents": ["agent:" + str(a) for a in f.get("agents") or []],
            "steps": [{"step": s.get("step"), "agent": "agent:" + str(s.get("agent")), "n": s.get("n"),
                       "tool": s.get("tool")} for s in f.get("steps") or []],
            "link": {"name": link.get("name"), "node": link.get("value"), "side": link.get("side")},
        })
    return {"state": state, "findings": out}


def install(app: FastAPI, state: Dict[str, Any]) -> DemoLogs:
    """Add the read-only routes to the service. `state["coordinator"]` is read at request time."""
    logs = DemoLogs(state)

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
        return {"sessions": rows, "map_errors": getattr(live_map, "errors", 0),
                "build": build(state.get("coordinator"))}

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
        return {"verdicts": logs.verdicts.since(since)}

    @app.get("/demo/messages", include_in_schema=False)
    def messages(request: Request, session: str) -> Dict[str, Any]:
        local_only(request)
        return logs.messages.view(session)

    @app.get("/demo/context", include_in_schema=False)
    def context(request: Request, session: str) -> Dict[str, Any]:
        local_only(request)
        try:
            return _context_view(state.get("coordinator"), session)
        except Exception:
            return {"state": "error", "findings": []}

    return logs
