"""The live Mapper: the map of a session, grown one event at a time while the agents work.

Information only. Nothing here returns a verdict, and no minister reads the map.

`LiveMap` is the map of one session (one agent tree). It takes four kinds of event:

    agent_start(agent)            an agent appears (with what is known about who started it)
    action(agent, call)           a tool call is about to run
    result(agent, call, ...)      what came back from that call
    note(agent, text)             a message that reports on another agent (a task notification)

and `snapshot()` gives the map as it stands. The drawing rules are the offline drawer's own functions
(`agentmap.draw_call` and the pass functions), so a session replayed event by event ends with the map
the offline drawer gives for the whole log.

How an event is added
    * A call whose result has come back is drawn into the kept graph once, by `draw_call`.
    * A call that is still running is kept as a small pending drawing and laid over the kept graph when
      the map is read. So the map shows an action before it finishes, and when the result says the
      call failed its edges are marked failed without anything having to be taken back.
    * Who-started-whom, reports and data flow between agents depend on the whole session so far; they
      are worked out from short kept lists when the map is read (`draw_spawns`, `draw_reports`,
      `draw_flows`).

Size limit
    A session's map holds at most MAX_NODES nodes and MAX_EDGES edges. The rule: the first node or edge
    that would go over the limit is not added; the map is marked `incomplete` and frozen, and every
    later event of that session is counted but ignored. When a read would go over the limit while the
    pending and whole-session parts are laid on, it stops there and the snapshot is marked incomplete.
    The same events always give the same capped map.

`LiveMapper` holds one LiveMap per session tree and turns the service's own events (a proposed
`ToolCall`, an `Observation`) into the four events above. It is created only when the switch
`KAVACH_LIVE_MAP` is on.
"""
from __future__ import annotations

import json
import os
import threading
import time
from collections import OrderedDict, deque
from typing import Any, Deque, Dict, List, Optional, Tuple

from . import adapters, agentmap
from .agentmap import Graph, MapState, draw_call, draw_flows, draw_reports, draw_spawns

MAX_NODES = 5_000
MAX_EDGES = 20_000
MAX_PENDING = 256          # running calls kept per session; the oldest is drawn as "no result" beyond this
SWITCH = "KAVACH_LIVE_MAP"
_TRUE = ("1", "true", "yes", "on")

# What a call record gains when its result comes back. Everything else is known when it starts.
RESULT_FIELDS = ("result_text", "tur", "child", "is_async", "is_error", "children", "link_sources")


class MapFull(Exception):
    """The next node or edge would go over the size limit."""


class CappedGraph(Graph):
    def __init__(self, max_nodes: int = MAX_NODES, max_edges: int = MAX_EDGES):
        super().__init__()
        self.max_nodes, self.max_edges = max_nodes, max_edges

    def node(self, nid, kind, label, **extra):
        if nid not in self.nodes and len(self.nodes) >= self.max_nodes:
            raise MapFull("nodes")
        return super().node(nid, kind, label, **extra)

    def edge(self, src, dst, kind, basis, ts="", detail=None):
        if (src, dst, kind, basis, detail or "") not in self.edges and len(self.edges) >= self.max_edges:
            raise MapFull("edges")
        return super().edge(src, dst, kind, basis, ts, detail)


class _Trace:
    """What is kept of one agent: its spawn calls (the whole-session passes read them), how many calls
    it has made, and the notes it received."""

    def __init__(self) -> None:
        self.calls: List[dict] = []
        self.n_calls = 0
        self.notes: List[tuple] = []


class _SessionView:
    """The shape the pass functions read (`agents`, `meta`, `spawn_links`, `format`)."""

    def __init__(self, fmt: str) -> None:
        self.format = fmt
        self.agents: "OrderedDict[str, _Trace]" = OrderedDict()
        self.meta: Dict[str, dict] = {}
        self.spawn_links: Dict[str, str] = {}
        self.stats: Dict[str, int] = {}


def _merge(into: Graph, part: Graph) -> None:
    """Lay one drawing over another: nodes join (file bases are united), edge counts add up, the earliest
    time wins. The same result as if both had been drawn into one graph."""
    for nid, n in part.nodes.items():
        have = into.nodes.get(nid)
        if have is None:
            extra = {k: (list(v) if isinstance(v, list) else v) for k, v in n.items()
                     if k not in ("id", "kind", "label")}
            into.node(nid, n["kind"], n["label"], **extra)
        elif "bases" in n:
            have["bases"] = sorted(set(have.get("bases", [])) | set(n["bases"]))
        key = part.raw_key.get(nid)
        if key is not None and (nid not in into.raw_key or key < into.raw_key[nid]):
            into.raw_key[nid] = key
            into.nodes[nid]["raw"] = n["raw"]
    for e in part.edges.values():
        for _ in range(e["count"]):
            into.edge(e["src"], e["dst"], e["kind"], e["basis"], e["first_ts"], e["detail"] or None)


class LiveMap:
    def __init__(self, session: str = "", fmt: str = "live", max_nodes: int = MAX_NODES,
                 max_edges: int = MAX_EDGES) -> None:
        self.session = session
        self.view = _SessionView(fmt)
        self.graph = CappedGraph(max_nodes, max_edges)
        self.state = MapState()
        self.graph.node("agent:main", "agent", "main", agent_type="main")
        self.view.agents["main"] = _Trace()
        self.pending: "OrderedDict[int, Tuple[str, dict, Graph, MapState]]" = OrderedDict()
        self.started_by: Dict[str, Tuple[str, str]] = {}     # child -> (parent, time), from lifecycle events
        self.stopped: Dict[str, bool] = {}
        self.frozen = False
        self.events = 0
        self.ignored_events = 0
        self.late_results = 0

    # ------------------------------------------------------------------ events

    def _trace(self, akey: str) -> _Trace:
        tr = self.view.agents.get(akey)
        if tr is None:
            tr = self.view.agents[akey] = _Trace()
        return tr

    def _count(self) -> bool:
        """Count one event; False when the map is frozen and the event must be ignored."""
        self.events += 1
        if self.frozen:
            self.ignored_events += 1
            return False
        return True

    def agent_start(self, akey: str, meta: Optional[dict] = None, spawn_link: Optional[str] = None,
                    started_by: Optional[str] = None, ts: str = "") -> None:
        if not self._count():
            return
        self._trace(akey)
        if meta:
            self.view.meta.setdefault(akey, {}).update(meta)
        if spawn_link:
            self.view.spawn_links[akey] = spawn_link
        if started_by and akey != started_by:
            self.started_by.setdefault(akey, (started_by, ts))

    def agent_stop(self, akey: str) -> None:
        if self._count():
            self.stopped[akey] = True

    def note(self, akey: str, idx: int, text: str) -> None:
        if self._count():
            self._trace(akey).notes.append((idx, text))

    def action(self, akey: str, call: dict) -> Optional[int]:
        """A call is about to run. Returns a handle for `result`, or None when the map is frozen."""
        if not self._count():
            return None
        tr = self._trace(akey)
        call["_live"] = True
        call["_seq"] = tr.n_calls
        tr.n_calls += 1
        if call.get("name") == "Agent":
            tr.calls.append(call)
        scratch, st = Graph(), MapState()
        draw_call(scratch, st, akey, call, call["_seq"])
        handle = id(call)
        self.pending[handle] = (akey, call, scratch, st)
        if len(self.pending) > MAX_PENDING:          # its result never came: draw it as it is
            old, (okey, ocall, _, _) = next(iter(self.pending.items()))
            del self.pending[old]
            self._settle(okey, ocall)
        return handle

    def result(self, akey: str, handle: Optional[int], **fields: Any) -> None:
        """What came back from a call: any of RESULT_FIELDS."""
        if not self._count():
            return
        entry = self.pending.pop(handle, None) if handle is not None else None
        if entry is None:
            self.late_results += 1
            return
        _, call, _, _ = entry
        for k, v in fields.items():
            if k in RESULT_FIELDS:
                call[k] = v
        self._settle(akey, call)

    def _settle(self, akey: str, call: dict) -> None:
        try:
            draw_call(self.graph, self.state, akey, call, call.get("_seq", 0))
        except MapFull:
            self.frozen = True
        call.pop("_eff", None)
        if call.get("name") != "Agent":
            call.clear()                             # nothing of a finished call is kept but its drawing

    # ------------------------------------------------------------------ reading

    def _derive(self) -> Tuple[Graph, bool]:
        g = CappedGraph(self.graph.max_nodes, self.graph.max_edges)
        for nid, n in self.graph.nodes.items():
            g.nodes[nid] = {k: (list(v) if isinstance(v, list) else v) for k, v in n.items()}
        for k, e in self.graph.edges.items():
            g.edges[k] = dict(e)
        g.raw_key = dict(self.graph.raw_key)
        st = MapState()
        for name in ("writes_by_path", "reads_by_path", "write_hash", "read_hash"):
            src, dst = getattr(self.state, name), getattr(st, name)
            for k, v in src.items():
                dst[k] = list(v)
        incomplete = self.frozen
        try:
            spawn, _ = draw_spawns(g, st, self.view)
            for child, (parent, ts) in sorted(self.started_by.items()):
                if child in spawn or child not in self.view.agents:
                    continue                          # the spawn call itself is in the map already
                g.edge("agent:" + parent, "agent:" + child, "spawned", "log-field", ts, detail="lifecycle")
            for _, _, scratch, pst in self.pending.values():
                _merge(g, scratch)
                for name in ("writes_by_path", "reads_by_path", "write_hash", "read_hash"):
                    for k, v in getattr(pst, name).items():
                        getattr(st, name)[k].extend(v)
            draw_reports(g, st, self.view, spawn)
            draw_flows(g, st)
        except MapFull:
            incomplete = True
        return g, incomplete

    def snapshot(self) -> dict:
        """The map as it stands: sorted nodes and edges (the offline drawer's shapes), plus whether it is
        complete."""
        g, incomplete = self._derive()
        data = agentmap.to_json(self.session, self.view.format, g, {}, [], {})
        return {"session": self.session, "incomplete": incomplete, "frozen": self.frozen,
                "limits": {"nodes": self.graph.max_nodes, "edges": self.graph.max_edges},
                "events": self.events, "ignored_events": self.ignored_events,
                "pending_calls": len(self.pending), "counts": data["counts"],
                "nodes": data["nodes"], "edges": data["edges"]}


# ---------------------------------------------------------------------- the service side

def enabled(env: Optional[dict] = None) -> bool:
    return str((env if env is not None else os.environ).get(SWITCH, "off")).strip().lower() in _TRUE


def from_env() -> Optional["LiveMapper"]:
    """The live Mapper when the switch is on, else None (the default)."""
    return LiveMapper() if enabled() else None


def _now() -> str:
    t = time.time()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + ".%03dZ" % int((t % 1) * 1000)


class LiveMapper:
    """One LiveMap per session tree, fed by the service's own events. Every method swallows its own
    errors: a fault in the map can never change or delay a verdict's outcome."""

    def __init__(self, max_sessions: int = 2_000) -> None:
        self._maps: "OrderedDict[str, LiveMap]" = OrderedDict()
        self._waiting: Dict[Tuple[str, str], Deque[Tuple[str, int]]] = {}
        self._lock = threading.Lock()
        self.max_sessions = max_sessions
        self.errors = 0

    @staticmethod
    def _akey(domain: str, session_id: str, agent_id: Optional[str]) -> str:
        if session_id == domain:
            return agent_id or "main"
        return session_id if not agent_id else f"{session_id}::{agent_id}"

    def _map(self, domain: str) -> LiveMap:
        m = self._maps.get(domain)
        if m is None:
            m = self._maps[domain] = LiveMap(domain)
            while len(self._maps) > self.max_sessions:        # oldest session tree is dropped
                old, _ = self._maps.popitem(last=False)
                for k in [k for k in self._waiting if k[0] == old]:
                    del self._waiting[k]
        return m

    @staticmethod
    def _match(tool_name: str, arguments: Any) -> str:
        try:
            return tool_name + "\x00" + json.dumps(arguments, sort_keys=True, default=str)
        except (TypeError, ValueError):
            return tool_name

    def on_call(self, tool_name: str, arguments: Dict[str, Any], domain: str, session_id: str,
                agent_id: Optional[str] = None, agent_type: Optional[str] = None,
                cwd: Optional[str] = None) -> None:
        """A proposed tool call (the service's /check)."""
        try:
            with self._lock:
                m = self._map(domain)
                akey = self._akey(domain, session_id, agent_id)
                if akey not in m.view.agents:
                    m.agent_start(akey, {"agent_type": agent_type} if agent_type else None,
                                  started_by="main", ts=_now())
                family = "claude" if tool_name in adapters.CLAUDE_MAP else "live"
                cname, cin = adapters.canonical(tool_name, arguments, family)
                call = adapters._new_call(None, cname, tool_name, cin, _now(), cwd, m.events)
                handle = m.action(akey, call)
                if handle is not None:
                    self._waiting.setdefault((domain, akey), deque()).append((self._match(tool_name, arguments), handle))
        except Exception:
            self.errors += 1

    def on_observation(self, event: str, domain: str, session_id: str, agent_id: Optional[str] = None,
                       agent_type: Optional[str] = None, tool_name: Optional[str] = None,
                       arguments: Optional[Dict[str, Any]] = None, text: str = "",
                       parent_session_id: Optional[str] = None, parent_agent_id: Optional[str] = None) -> None:
        """An observation (the service's /observe): what came back, a prompt, an agent starting or stopping."""
        try:
            with self._lock:
                m = self._map(domain)
                akey = self._akey(domain, session_id, agent_id)
                if event == "SubagentStart":
                    parent = self._akey(domain, session_id, None)
                    m.agent_start(akey, {"agent_type": agent_type} if agent_type else None,
                                  started_by=parent, ts=_now())
                elif event == "SessionStart":
                    if parent_session_id:
                        parent = self._akey(domain, parent_session_id, parent_agent_id)
                        m.agent_start(akey, None, started_by=parent, ts=_now())
                    else:
                        m.agent_start(akey)
                elif event == "SubagentStop":
                    m.agent_stop(akey)
                elif event == "PostToolUse":
                    queue = self._waiting.get((domain, akey))
                    want = self._match(tool_name or "", arguments or {})
                    handle = None
                    if queue:
                        for i, (key, h) in enumerate(queue):
                            if key == want:
                                handle = h
                                del queue[i]
                                break
                    m.result(akey, handle, result_text=text)
                else:
                    m.events += 1                     # a prompt, a final answer, a compaction: nothing is drawn
        except Exception:
            self.errors += 1

    def snapshot(self, domain: str) -> Optional[dict]:
        """The map of one session tree, or None when nothing has been seen of it."""
        with self._lock:
            m = self._maps.get(domain)
            return m.snapshot() if m is not None else None

    def sessions(self) -> List[str]:
        with self._lock:
            return list(self._maps)
