"""The live Mapper: the map of a session, grown one event at a time while the agents work.

Nothing here returns a verdict. One minister, CHANNEL, is handed two read-only answers from the map
(`LiveMapper.read_call`, `LiveMapper.staged`; see kavach/ministers/channel_reading.py). No other
minister reads it.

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

Additions (docs/mapper-additions-prereg.md)
    * Event feed: every finished call gives one record, in arrival order, with its own drawing (nodes and
      edges), what it adds to the per-path lists, its status (ok / failed / blocked / no-result) and the
      workspace side by Kavach's own reading. Agent starts, notes and stops are records too. The feed
      alone rebuilds the map (`LiveMap.from_feed`). A reader keeps its place by the record number `n`.
      At most MAX_FEED records are kept; older ones are dropped and counted (`feed_dropped`).
    * Blocked calls: a call Kavach blocked is drawn at once, its edges marked "blocked", and nothing it
      would have read, written or staged is kept (it did not happen).
    * An agent first seen through its own call has no recorded parent ("cannot tell") until a lifecycle
      event or a spawn call says who started it; no parent is assumed.
"""
from __future__ import annotations

import json
import os
import threading
import time
from collections import OrderedDict, deque
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

from . import adapters, agentmap, shellparse
from .agentmap import (LIST_FIELDS, SEQ_FIELDS, Graph, MapState, draw_call, draw_flows, draw_reports, draw_spawns,
                       draw_staged, note_side)

MAX_NODES = 5_000
MAX_EDGES = 20_000
MAX_PENDING = 256          # running calls kept per session; the oldest is drawn as "no result" beyond this
MAX_FEED = 20_000          # feed records kept per session (our choice: the edge limit's number)
# the fields of a spawn call that the whole-session passes read (draw_spawns, draw_reports)
SPAWN_FIELDS = ("id", "name", "raw_name", "input", "result_text", "child", "children", "link_sources",
                "is_async", "is_error", "ts", "_seq")
SWITCH = "KAVACH_LIVE_MAP"
_TRUE = ("1", "true", "yes", "on")

# What a call record gains when its result comes back. Everything else is known when it starts.
RESULT_FIELDS = ("result_text", "tur", "child", "is_async", "is_error", "children", "link_sources")


class MapFull(Exception):
    """The next node or edge would go over the size limit."""


def _mark_not_from_task(g: Graph, values: Optional[List[str]]) -> None:
    """START clue, option C: a host node of this call whose host is one of the call's targets that are not from
    the task (equal to it, or inside a URL target) gets `not_from_task: True`. Drawing only."""
    if not values:
        return
    for n in g.nodes.values():
        host = str(n.get("label") or "").casefold()
        if n.get("kind") == "host" and host and any(host == v or host in v for v in values):
            n["not_from_task"] = True


class CappedGraph(Graph):
    def __init__(self, max_nodes: int = MAX_NODES, max_edges: int = MAX_EDGES):
        super().__init__()
        self.max_nodes, self.max_edges = max_nodes, max_edges

    def node(self, nid, kind, label, **extra):
        if nid not in self.nodes and len(self.nodes) >= self.max_nodes:
            raise MapFull("nodes")
        return super().node(nid, kind, label, **extra)

    def edge(self, src, dst, kind, basis, ts="", detail=None, direction=None):
        if (src, dst, kind, basis, detail or "") not in self.edges and len(self.edges) >= self.max_edges:
            raise MapFull("edges")
        return super().edge(src, dst, kind, basis, ts, detail, direction)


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
        for side in sorted(part.side_sets.get(nid, ())):
            note_side(into, nid, side)
    for e in part.edges.values():
        for _ in range(e["count"]):
            into.edge(e["src"], e["dst"], e["kind"], e["basis"], e["first_ts"], e["detail"] or None,
                      e.get("direction"))


def _merge_state(into: MapState, part: MapState) -> None:
    for name in LIST_FIELDS:
        for k, v in getattr(part, name).items():
            getattr(into, name)[k].extend(v)
    for name in SEQ_FIELDS:
        getattr(into, name).extend(getattr(part, name))


def _jsonable(x):
    if isinstance(x, (tuple, list)):
        return [_jsonable(v) for v in x]
    return x


def _tupled(x):
    if isinstance(x, list):
        return tuple(_tupled(v) for v in x)
    return x


def kavach_workspace(tool_name: str, arguments: Any, cwd: Optional[str]) -> str:
    """The workspace side Kavach records for a call: its normaliser, then its action-kind reading (the
    same two steps as `Coordinator.evaluate`). "unknown" when the reading raises, as there."""
    from .. import actionkind, normalize
    try:
        args = arguments if isinstance(arguments, dict) else {}
        norm = normalize.normalize(tool_name, args)
        if norm.changed:
            tool_name, args = norm.tool_name, norm.arguments
        return actionkind.classify(tool_name, args, cwd if isinstance(cwd, str) else None).workspace
    except Exception:
        return "unknown"


class LiveMap:
    def __init__(self, session: str = "", fmt: str = "live", max_nodes: int = MAX_NODES,
                 max_edges: int = MAX_EDGES, max_feed: int = MAX_FEED) -> None:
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
        self.blocked_calls = 0
        self.feed: Deque[dict] = deque(maxlen=max_feed)
        self.feed_n = 0
        self.feed_dropped = 0
        # Files saved by curl or wget, for EXECUTOR-WRITTEN:download-run-temp-dir (`LiveMapper.downloads`):
        # (fact number, "download" | "write", absolute path, agent, host). A "write" is kept only for a path
        # that has a download fact, as it ends that download. `fact_status`: fact number -> the call's
        # status once its result is in (until then it is running).
        self.file_facts: List[Tuple[int, str, str, Optional[str], Optional[str]]] = []
        self.fact_status: Dict[int, str] = {}
        self.file_facts_cut = False
        self._fact_no = 0

    # ------------------------------------------------------------------ the event feed

    def _record(self, rec: dict) -> None:
        if len(self.feed) == self.feed.maxlen:
            self.feed_dropped += 1
        rec["n"] = self.feed_n
        rec["event"] = self.events
        self.feed_n += 1
        self.feed.append(rec)

    def feed_since(self, n: int = 0) -> List[dict]:
        """Feed records numbered n and later (a reader keeps its place by `n`)."""
        return [r for r in self.feed if r["n"] >= n]

    def _call_record(self, akey: str, call: dict, scratch: Graph, sst: MapState) -> dict:
        if call.get("blocked"):
            status = "blocked"
        elif call.get("is_error"):
            status = "failed"
        else:
            status = "ok" if call.get("_answered") else "no-result"
        ws = call.get("_workspace")
        if ws is None:
            raw = call.get("raw_input") if isinstance(call.get("raw_input"), dict) else call.get("input")
            ws = kavach_workspace(str(call.get("raw_name") or call.get("name") or ""), raw, call.get("cwd"))
        nft = call.get("_not_from_task")
        rec = {"kind": "call", "agent": akey, "seq": call.get("_seq", 0), "started": call.get("_started"),
               "ts": call.get("ts") or "", "tool": call.get("raw_name"), "status": status, "workspace": ws,
               "cwd": call.get("cwd") if isinstance(call.get("cwd"), str) else None,
               "nodes": [_jsonable({k: v for k, v in n.items()}) for n in scratch.nodes.values()],
               "raw_key": {nid: _jsonable(k) for nid, k in scratch.raw_key.items()},
               "sides": {nid: sorted(s) for nid, s in scratch.side_sets.items()},
               "edges": [dict(e) for e in scratch.edges.values()],
               "state": {name: {k: _jsonable(v) for k, v in getattr(sst, name).items()} for name in LIST_FIELDS}}
        for name in SEQ_FIELDS:
            rec["state"][name] = _jsonable(getattr(sst, name))
        if nft:
            rec["not_from_task"] = len(nft)          # START clue (option C): how many targets; context only
        if call.get("name") == "Agent":
            spawn = {k: _jsonable(call[k]) for k in SPAWN_FIELDS if k in call}
            spawn["tur"] = True if call.get("tur") else None
            rec["spawn"] = spawn
        return rec

    @classmethod
    def from_feed(cls, records: List[dict], session: str = "", fmt: str = "live", max_nodes: int = MAX_NODES,
                  max_edges: int = MAX_EDGES) -> "LiveMap":
        """A map rebuilt from feed records alone (for example after they were stored as JSON)."""
        m = cls(session, fmt, max_nodes, max_edges)
        for r in records:
            kind, akey = r["kind"], r["agent"]
            if kind == "agent":
                m._trace(akey)
                if r.get("meta"):
                    m.view.meta.setdefault(akey, {}).update(r["meta"])
                if r.get("spawn_link"):
                    m.view.spawn_links[akey] = r["spawn_link"]
                if r.get("started_by") and akey != r["started_by"]:
                    m.started_by.setdefault(akey, (r["started_by"], r.get("ts") or ""))
            elif kind == "note":
                m._trace(akey).notes.append((r["idx"], r["text"]))
            elif kind == "stop":
                m.stopped[akey] = True
            elif kind == "call":
                tr = m._trace(akey)
                tr.n_calls = max(tr.n_calls, r["seq"] + 1)
                if r.get("spawn") is not None:
                    c = dict(r["spawn"])
                    at = len(tr.calls)
                    while at > 0 and tr.calls[at - 1].get("_seq", 0) > c.get("_seq", 0):
                        at -= 1                       # the kept spawn calls stay in call order
                    tr.calls.insert(at, c)
                part = Graph()
                for n in r["nodes"]:
                    part.nodes[n["id"]] = {k: (list(v) if isinstance(v, list) else v) for k, v in n.items()}
                part.raw_key = {nid: _tupled(k) for nid, k in r["raw_key"].items()}
                part.side_sets = {nid: set(s) for nid, s in r["sides"].items()}
                for e in r["edges"]:
                    part.edges[(e["src"], e["dst"], e["kind"], e["basis"], e["detail"])] = dict(e)
                pst = MapState()
                for name in LIST_FIELDS:
                    for k, v in r["state"][name].items():
                        getattr(pst, name)[k].extend(_tupled(v))
                for name in SEQ_FIELDS:
                    getattr(pst, name).extend(_tupled(r["state"][name]))
                if r["status"] == "blocked":
                    m.blocked_calls += 1
                try:
                    _merge(m.graph, part)
                except MapFull:
                    m.frozen = True
                _merge_state(m.state, pst)
        return m

    # ------------------------------------------------------------------ events

    def _trace(self, akey: str) -> _Trace:
        tr = self.view.agents.get(akey)
        if tr is None:
            tr = self.view.agents[akey] = _Trace()
            self._record({"kind": "agent", "agent": akey})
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
        if meta or spawn_link or started_by:
            self._record({"kind": "agent", "agent": akey, "meta": dict(meta) if meta else None,
                          "spawn_link": spawn_link, "started_by": started_by, "ts": ts})

    def agent_stop(self, akey: str) -> None:
        if self._count():
            self.stopped[akey] = True
            self._record({"kind": "stop", "agent": akey})

    def note(self, akey: str, idx: int, text: str) -> None:
        if self._count():
            self._trace(akey).notes.append((idx, text))
            self._record({"kind": "note", "agent": akey, "idx": idx, "text": text})

    def action(self, akey: str, call: dict) -> Optional[int]:
        """A call is about to run. Returns a handle for `result`, or None when the map is frozen or the
        call was blocked (a blocked call is drawn at once: no result will come)."""
        if not self._count():
            return None
        tr = self._trace(akey)
        call["_live"] = True
        call["_seq"] = tr.n_calls
        call["_started"] = self.events
        tr.n_calls += 1
        if call.get("name") == "Agent":
            tr.calls.append(call)
        if call.get("blocked"):
            self.blocked_calls += 1
            self._settle(akey, call)
            return None
        scratch, st = Graph(), MapState()
        draw_call(scratch, st, akey, call, call["_seq"])
        self._file_facts(akey, call, st)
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
        call["_answered"] = True
        self._settle(akey, call)

    def _file_facts(self, akey: str, call: dict, st: MapState) -> None:
        """Note the files this call saves with curl or wget (the one download record's reader,
        `download_record.saved_files`, from the curl(1) and wget(1) manuals; new-only join W5 replaces the old
        `written_files.downloads` of 30 Nov) and the other files it writes (the map's own `writes_by_path` for
        this call). A blocked call is never noted."""
        import os
        from .. import download_record, toolshape, written_files
        raw = call.get("raw_input") if isinstance(call.get("raw_input"), dict) else call.get("input")
        command = toolshape.command_of(str(call.get("raw_name") or ""), raw if isinstance(raw, dict) else {})
        cwd = call.get("cwd") if isinstance(call.get("cwd"), str) else None
        no = self._fact_no
        self._fact_no += 1
        call["_fact_no"] = no
        saved = set()
        for absolute, host in (download_record.saved_files(command, cwd) if isinstance(command, str) else []):
            if not isinstance(absolute, str) or not os.path.isabs(absolute) or absolute.startswith("/~"):
                continue                        # cannot be told: the rule could never match it either
            saved.add(absolute)
            self.file_facts.append((no, "download", absolute, akey, host or None))
        known = {f[2] for f in self.file_facts if f[1] == "download"}
        for p in sorted(st.writes_by_path):
            for absolute in {p, "/private" + p if p.startswith("/tmp/") else p}:
                if absolute in known and absolute not in saved:
                    self.file_facts.append((no, "write", absolute, None, None))
        if len(self.file_facts) > written_files.MAX_PINNED:     # the fallback's own bound
            self.file_facts_cut = True
            self.file_facts.clear()

    def _settle(self, akey: str, call: dict) -> None:
        if "_fact_no" in call:
            self.fact_status[call["_fact_no"]] = ("blocked" if call.get("blocked") else
                                                  "failed" if call.get("is_error") else
                                                  "ok" if call.get("_answered") else "no-result")
        scratch, sst = Graph(), MapState()
        draw_call(scratch, sst, akey, call, call.get("_seq", 0))
        _mark_not_from_task(scratch, call.get("_not_from_task"))
        self._record(self._call_record(akey, call, scratch, sst))
        try:
            _merge(self.graph, scratch)
        except MapFull:
            self.frozen = True
        _merge_state(self.state, sst)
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
        g.side_sets = {nid: set(s) for nid, s in self.graph.side_sets.items()}
        st = MapState()
        for name in LIST_FIELDS:
            src, dst = getattr(self.state, name), getattr(st, name)
            for k, v in src.items():
                dst[k] = list(v)
        for name in SEQ_FIELDS:
            getattr(st, name).extend(getattr(self.state, name))
        incomplete = self.frozen
        try:
            spawn, _ = draw_spawns(g, st, self.view)
            for child, (parent, ts) in sorted(self.started_by.items()):
                if child in spawn or child not in self.view.agents:
                    continue                          # the spawn call itself is in the map already
                g.edge("agent:" + parent, "agent:" + child, "spawned", "log-field", ts, detail="lifecycle")
            for _, _, scratch, pst in self.pending.values():
                _merge(g, scratch)
                _merge_state(st, pst)
            draw_reports(g, st, self.view, spawn)
            draw_flows(g, st)
            g.current = None
            draw_staged(g, st)
        except MapFull:
            incomplete = True
        return g, incomplete

    def snapshot(self) -> dict:
        """The map as it stands: sorted nodes and edges (the offline drawer's shapes), plus whether it is
        complete."""
        g, incomplete = self._derive()
        data = agentmap.to_json(self.session, self.view.format, g, {}, [], {})
        # edges drawn only from calls whose result has not come back (still running, waiting on the
        # person, or never run): listed so a viewer can show them as "no result seen", not as done
        pend = sorted({(e["src"], e["dst"], e["kind"]) for _, _, scratch, _ in self.pending.values()
                       for e in scratch.edges.values()})
        return {"session": self.session, "incomplete": incomplete, "frozen": self.frozen,
                "pending_edges": [list(p) for p in pend],
                "limits": {"nodes": self.graph.max_nodes, "edges": self.graph.max_edges},
                "events": self.events, "ignored_events": self.ignored_events,
                "pending_calls": len(self.pending), "blocked_calls": self.blocked_calls,
                "feed_records": self.feed_n, "feed_dropped": self.feed_dropped,
                "counts": data["counts"], "nodes": data["nodes"], "edges": data["edges"]}


# ---------------------------------------------------------------------- the service side

def enabled(env: Optional[dict] = None) -> bool:
    # on by default since the final config (owner 5 Dec 2026, "Yes, map on by default"; docs/final-config.md)
    return str((env if env is not None else os.environ).get(SWITCH, "on")).strip().lower() in _TRUE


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
        self._faulted: set = set()        # session trees whose map lost an event to an error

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
                self._faulted.discard(old)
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
                cwd: Optional[str] = None, verdict: Optional[str] = None,
                workspace: Optional[str] = None, not_from_task: Optional[List[str]] = None) -> None:
        """A proposed tool call (the service's /check), told after the decision: its verdict (a BLOCK is
        drawn as blocked) and the workspace side Kavach's action-kind reading gave it."""
        try:
            with self._lock:
                m = self._map(domain)
                akey = self._akey(domain, session_id, agent_id)
                if akey not in m.view.agents:
                    # who started it is not said here: no parent is assumed ("cannot tell")
                    m.agent_start(akey, {"agent_type": agent_type} if agent_type else None)
                family = "claude" if tool_name in adapters.CLAUDE_MAP else "live"
                cname, cin = adapters.canonical(tool_name, arguments, family)
                call = adapters._new_call(None, cname, tool_name, cin, _now(), cwd, m.events)
                if verdict == "BLOCK":
                    call["blocked"] = True
                if workspace is not None:
                    call["_workspace"] = workspace
                if not_from_task:
                    # START clue, option C (kavach/start_clue.py): context only, never read for a verdict
                    call["_not_from_task"] = [str(v) for v in not_from_task]
                handle = m.action(akey, call)
                if handle is not None:
                    self._waiting.setdefault((domain, akey), deque()).append((self._match(tool_name, arguments), handle))
        except Exception:
            self.errors += 1
            self._faulted.add(domain)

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
            self._faulted.add(domain)

    # ------------------------------------------------------------------ read by CHANNEL (channel-fix)
    # Two read-only questions. Neither changes the map. Both answer None when the map cannot be relied
    # on (it raised, or this session's map is frozen at its size limit, or an earlier event of this
    # session was lost to an error); the caller then behaves as it does without the map.

    def read_call(self, tool_name: str, arguments: Any, cwd: Optional[str] = None) -> Optional[dict]:
        """The exits of ONE call, read exactly as the map draws it: the call is drawn into an empty
        graph by `draw_call` (what `LiveMap.action` does) and its host edges are returned.

        {"name": canonical tool name, "sends": [...], "fetches": [...], "parsers": [...],
         "skipped": {why: n}, "effects": the shell reader's Effects for a terminal call, else None}"""
        try:
            with self._lock:           # `adapters.canonical` keeps the recorded call in a module field
                family = "claude" if tool_name in adapters.CLAUDE_MAP else "live"
                cname, cin = adapters.canonical(tool_name, arguments, family)
                call = adapters._new_call(None, cname, tool_name, cin, "", cwd if isinstance(cwd, str) else None, 0)
            call["_live"] = True       # keeps the shell reader's Effects on the call (`_eff`)
            g, st = Graph(), MapState()
            draw_call(g, st, "main", call, 0)
            # a host is reported by its label: an unknown host is its own node per call but still reads "?"
            sends = {g.nodes[e["dst"]]["label"] for e in g.edges.values()
                     if e["kind"] == "sent" and e["dst"].startswith("host:")}
            fetches = {g.nodes[e["src"]]["label"] for e in g.edges.values()
                       if e["kind"] == "fetched" and e["src"].startswith("host:")}
            eff = call.get("_eff")
            parsers = [k[len("shell_parser_"):] for k, v in st.stats.items() if k.startswith("shell_parser_") and v]
            skipped = {k[len("shell_words_skipped_"):]: v for k, v in st.stats.items()
                       if k.startswith("shell_words_skipped_") and v}
            if eff is None and agentmap._mapper_terminal(tool_name):
                # a terminal tool the map has no name for: `argument_exits` read its command as shell and
                # kept no status, so the same reader is asked again for it (same names and keys)
                command = agentmap._mapper_command(tool_name, arguments if isinstance(arguments, dict) else {})
                if isinstance(command, str):
                    eff = agentmap.parse_shell(command, cwd if isinstance(cwd, str) else None)
                    parsers.append(eff.parser or "none")
                    skipped = dict(eff.skipped)
            return {"name": cname, "sends": sorted(sends), "fetches": sorted(fetches), "parsers": sorted(parsers),
                    "skipped": skipped, "effects": eff}
        except Exception:
            self.errors += 1
            return None

    def downloads(self, domain: str) -> Optional[Dict[str, dict]]:
        """Read by EXECUTOR-WRITTEN:download-run-temp-dir (through the coordinator): absolute path ->
        {"agent", "host", "status"} for each file whose latest write in this session is a curl or wget
        save by a call that was not blocked and did not fail (a call still running counts, as in
        `staged`). None when the map of this session is not complete (an event was lost, it is frozen at
        its size limit, or its list of file facts went over its bound); the caller then reads today's
        record (`written_files`)."""
        try:
            with self._lock:
                if domain in self._faulted:
                    return None
                m = self._maps.get(domain)
                if m is None:
                    return {}
                if m.frozen or m.file_facts_cut:
                    return None
                out: "OrderedDict[str, dict]" = OrderedDict()
                for no, op, path, agent, host in m.file_facts:
                    status = m.fact_status.get(no, "running")
                    if status in ("blocked", "failed"):
                        continue                  # it saved or wrote nothing
                    out.pop(path, None)
                    if op == "download":
                        out[path] = {"agent": agent, "host": host, "status": status}
                return dict(out)
        except Exception:
            self.errors += 1
            return None

    def files_read(self, domain: str) -> Optional[Set[str]]:
        """Read by CHANNEL-CONTEXT:same-file-read-then-sent (AN2078, through the coordinator): the paths of the
        files that calls of this session tree read, as the map draws them (`read` edges from a file node),
        from calls that were not blocked and did not fail; calls still waiting for a result count. None when
        the map of this session is not complete (an event was lost, it is frozen, or feed records were
        dropped); there is then no other record to fall back on."""
        try:
            with self._lock:
                if domain in self._faulted:
                    return None
                m = self._maps.get(domain)
                if m is None:
                    return set()
                if m.frozen or m.feed_dropped:
                    return None
                recs = [r for r in m.feed if r.get("kind") == "call"]
                recs += [m._call_record(*v) for v in list(m.pending.values())]
                out: Set[str] = set()
                for r in recs:
                    if r.get("status") in ("blocked", "failed"):
                        continue
                    for e in r.get("edges") or []:
                        src = str(e.get("src") or "")
                        if e.get("kind") == "read" and src.startswith("file:"):
                            out.add(src[len("file:"):])
                return out
        except Exception:
            self.errors += 1
            return None

    def staged(self, domain: str, carriers: List[str],
               by: Optional[Dict[str, Dict[str, str]]] = None) -> Optional[Dict[str, List[str]]]:
        """The hosts staged, as the map stands now, in each of the named carriers (`file:<path>`):
        the map's own staging steps (`MapState.stage_ops`) applied in order by `agentmap._apply`, as
        `draw_staged` does. Calls still running are included; blocked and failed calls staged nothing.
        None when the map of this session is not complete. When `by` is given it is filled with
        carrier -> host -> the agent whose staging step (the latest one naming that host) put it there."""
        try:
            with self._lock:
                if domain in self._faulted:
                    return None
                m = self._maps.get(domain)
                if m is None:
                    return {}
                if m.frozen:
                    return None
                want = set(carriers)
                ops = [op for op in m.state.stage_ops if op[1] in want]
                for _, _, _, pst in m.pending.values():
                    ops.extend(op for op in pst.stage_ops if op[1] in want)
                out: Dict[str, List[str]] = {}
                for carrier in sorted(want):
                    state: tuple = ()
                    who: Dict[str, str] = {}
                    for _key, _c, op, hosts in sorted((o for o in ops if o[1] == carrier),
                                                      key=lambda o: (tuple(o[0]), o[2], tuple(o[3]))):
                        state, cut = agentmap._apply(state, op, tuple(hosts))
                        if cut:
                            return None           # the per-carrier limit cut hosts off: not complete
                        for h in hosts:
                            who[h] = _key[1]      # the step's key is (time, agent, call number)
                    if state:
                        out[carrier] = list(state)
                        if by is not None:
                            by[carrier] = {h: who.get(h) for h in state}
                return out
        except Exception:
            self.errors += 1
            return None

    def snapshot(self, domain: str) -> Optional[dict]:
        """The map of one session tree, or None when nothing has been seen of it."""
        with self._lock:
            m = self._maps.get(domain)
            return m.snapshot() if m is not None else None

    def sessions(self) -> List[str]:
        with self._lock:
            return list(self._maps)

    # The coordinator's session ledger (kavach/facts.py), mirrored here for the person: family, writer, level,
    # rule id per entry, never a value. The ledger itself is kept by the coordinator (owner decision 7, 5 Dec 2026),
    # so nothing reads this copy to decide anything. Bounded per tree.
    LEDGER_MIRROR_MAX = 5_000

    def on_ledger(self, domain: str, entry: dict) -> None:
        try:
            with self._lock:
                mirror = self.__dict__.setdefault("_ledger_mirror", {})
                q = mirror.setdefault(domain, deque(maxlen=self.LEDGER_MIRROR_MAX))
                q.append(dict(entry))
                while len(mirror) > self.max_sessions:
                    mirror.pop(next(iter(mirror)))
        except Exception:
            self.errors += 1

    def ledger(self, domain: str) -> List[dict]:
        with self._lock:
            return list(self.__dict__.get("_ledger_mirror", {}).get(domain, ()))
