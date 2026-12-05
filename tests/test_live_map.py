"""The live Mapper (kavach/lineage/live.py): the map of a session grown one event at a time.
Small hand-written sessions; example hosts and paths only. No real session data."""
from __future__ import annotations

import json
import os
import re

import pytest
from fastapi.testclient import TestClient

from evaluation.lineage import live_replay
from kavach.api import build_default_coordinator, create_app
from kavach.coordinator import Coordinator
from kavach.lineage import adapters, agentmap, live
from kavach.schemas import MINISTER_NAMES
from tests.test_agentmap import CWD, result, use, write_session
from tests.test_coordinator import Stub


def stubs(**kw):
    return [Stub(n, **(kw.get(n) or {})) for n in MINISTER_NAMES]


def session(tmp_path):
    """Main agent spawns B; B writes a file, fetches a host and has one failed call; main reads the file."""
    main = [
        use("t1", "Agent", {"prompt": "write /w/out/x.csv", "subagent_type": "writer", "description": "B"},
            "2026-01-01T00:00:01Z"),
        result("t1", "done, wrote /w/out/x.csv", "2026-01-01T00:00:09Z", tur={"agentId": "bbb", "status": "completed"}),
        use("t2", "Read", {"file_path": "/w/out/x.csv"}, "2026-01-01T00:00:10Z"),
        result("t2", "a,b\n1,2", "2026-01-01T00:00:11Z"),
        use("t3", "Bash", {"command": "cat ./notes.txt out/x.csv && rm -f old.log"}, "2026-01-01T00:00:12Z"),
        result("t3", "ok", "2026-01-01T00:00:13Z"),
    ]
    sub = [
        use("b1", "Write", {"file_path": "/w/out/x.csv", "content": "a,b\n1,2"}, "2026-01-01T00:00:03Z"),
        result("b1", "written", "2026-01-01T00:00:04Z"),
        use("b2", "Bash", {"command": "curl -s https://data.example.org/x -o /w/out/y.bin"}, "2026-01-01T00:00:05Z"),
        result("b2", "ok", "2026-01-01T00:00:06Z"),
        use("b3", "Bash", {"command": "cat /w/missing.txt"}, "2026-01-01T00:00:07Z"),
        result("b3", "no such file", "2026-01-01T00:00:08Z", is_error=True),
    ]
    path = write_session(tmp_path, main, {"bbb": (sub, {"agentType": "writer"})})
    return adapters.load_session(path)


def test_replayed_event_by_event_the_live_map_equals_the_offline_map(tmp_path):
    sess = session(tmp_path)
    events = live_replay.events_of(sess)
    assert [e[0] for e in events].count("action") == 6 and events[0][:2] == ("agent", "main")
    m = live.LiveMap("s1", sess.format)
    live_replay.feed(m, events)
    snap = m.snapshot()
    nodes, edges = live_replay.offline_map(sess)
    assert live_replay.difference(snap["nodes"], snap["edges"], nodes, edges) is None
    assert not snap["incomplete"] and snap["pending_calls"] == 0
    kinds = {(e["src"], e["dst"], e["kind"], e["detail"]) for e in snap["edges"]}
    assert ("agent:main", "agent:bbb", "spawned", "sync") in kinds
    assert ("file:/w/missing.txt", "agent:bbb", "read", "failed") in kinds
    assert ("agent:bbb", "agent:main", "flow-via-file", "x.csv") in kinds


def test_the_live_map_is_right_after_every_event(tmp_path):
    sess = session(tmp_path)
    events = live_replay.events_of(sess)
    for k in range(1, len(events) + 1):
        m = live.LiveMap("s1", sess.format)
        live_replay.feed(m, events[:k])
        snap = m.snapshot()
        nodes, edges = live_replay.offline_map(live_replay.session_from_events(events[:k], sess.format, "s1"))
        assert live_replay.difference(snap["nodes"], snap["edges"], nodes, edges) is None, k


def test_an_action_is_on_the_map_before_its_result_and_a_failure_marks_it():
    m = live.LiveMap("s")
    call = adapters._new_call("c1", "Bash", "Bash", {"command": "cat /w/a.txt"}, "2026-01-01T00:00:01Z", CWD, 0)
    h = m.action("main", call)
    before = {(e["src"], e["kind"], e["detail"]) for e in m.snapshot()["edges"]}
    assert ("file:/w/a.txt", "read", "") in before and m.snapshot()["pending_calls"] == 1
    m.result("main", h, result_text="no such file", is_error=True)
    after = {(e["src"], e["kind"], e["detail"]) for e in m.snapshot()["edges"]}
    assert ("file:/w/a.txt", "read", "failed") in after and ("file:/w/a.txt", "read", "") not in after
    assert m.snapshot()["pending_calls"] == 0 and call == {}          # nothing of a finished call is kept


def test_a_result_that_never_comes_is_drawn_as_no_result(monkeypatch):
    monkeypatch.setattr(live, "MAX_PENDING", 3)
    m = live.LiveMap("s")
    for i in range(6):
        m.action("main", adapters._new_call(f"c{i}", "Read", "Read", {"file_path": f"/w/f{i}.txt"}, f"t{i}", CWD, i))
    snap = m.snapshot()
    assert snap["pending_calls"] == 3 and sum(1 for n in snap["nodes"] if n["kind"] == "file") == 6
    m.result("main", 12345, result_text="x")                          # a result nobody is waiting for
    assert m.late_results == 1


def _many(m, n, start=0):
    for i in range(start, start + n):
        c = adapters._new_call(f"c{i}", "Read", "Read", {"file_path": f"/w/d/f{i}.txt"}, f"2026-01-01T00:{i:04d}", CWD, i)
        m.result("main", m.action("main", c), result_text="x")


def test_size_limit_stops_the_map_marks_it_incomplete_and_repeats():
    m = live.LiveMap("s", max_nodes=10, max_edges=1000)
    _many(m, 30)
    snap = m.snapshot()
    assert snap["incomplete"] and snap["frozen"]
    assert len(snap["nodes"]) == 10 and snap["limits"] == {"nodes": 10, "edges": 1000}
    assert snap["ignored_events"] > 0 and snap["events"] == 60
    ids = sorted(n["id"] for n in snap["nodes"] if n["kind"] == "file")
    assert ids == sorted(f"file:/w/d/f{i}.txt" for i in range(9))        # the first nine, then nothing more
    again = live.LiveMap("s", max_nodes=10, max_edges=1000)
    _many(again, 30)
    assert again.snapshot()["nodes"] == snap["nodes"] and again.snapshot()["edges"] == snap["edges"]
    edges = live.LiveMap("s", max_nodes=1000, max_edges=5)
    _many(edges, 30)
    s2 = edges.snapshot()
    assert s2["incomplete"] and len(s2["edges"]) == 5
    small = live.LiveMap("s", max_nodes=10, max_edges=1000)
    _many(small, 3)
    assert not small.snapshot()["incomplete"]
    assert (live.MAX_NODES, live.MAX_EDGES) == (5000, 20000)


def test_shown_path_spelling_does_not_depend_on_drawing_order():
    def one(order):
        g, st = agentmap.Graph(), agentmap.MapState()
        calls = {"a": adapters._new_call("1", "Bash", "Bash", {"command": "cat ./x.txt"}, "2026-01-01T00:00:02Z", CWD, 0),
                 "b": adapters._new_call("2", "Bash", "Bash", {"command": "cat x.txt"}, "2026-01-01T00:00:01Z", CWD, 0)}
        for akey in order:
            agentmap.draw_call(g, st, akey, calls[akey], 0)
        return g.nodes["file:/w/x.txt"]["raw"]
    assert one("ab") == one("ba") == "x.txt"                              # the earlier call's spelling

    def with_main(order):
        g, st = agentmap.Graph(), agentmap.MapState()
        calls = {"main": adapters._new_call("1", "Bash", "Bash", {"command": "cat ./x.txt"}, "2026-01-01T00:00:09Z", CWD, 0),
                 "b": adapters._new_call("2", "Bash", "Bash", {"command": "cat x.txt"}, "2026-01-01T00:00:01Z", CWD, 0)}
        for akey in order:
            agentmap.draw_call(g, st, akey, calls[akey], 0)
        return g.nodes["file:/w/x.txt"]["raw"]
    assert with_main(["main", "b"]) == with_main(["b", "main"]) == "./x.txt"     # the main agent's spelling


# ------------------------------------------------------------------ the service (L5, L6)

def test_switch_is_on_by_default_and_off_when_set(monkeypatch):
    # final config (owner 5 Dec, "Yes, map on by default"; docs/final-config.md)
    monkeypatch.delenv(live.SWITCH, raising=False)
    assert live.enabled() and isinstance(build_default_coordinator().live_map, live.LiveMapper)
    assert Coordinator(stubs()).live_map is None
    for word in ("on", "1", "true"):
        monkeypatch.setenv(live.SWITCH, word)
        assert live.enabled() and isinstance(build_default_coordinator().live_map, live.LiveMapper)
    monkeypatch.setenv(live.SWITCH, "off")
    assert build_default_coordinator().live_map is None


def test_map_is_fed_by_the_service_entry_points():
    coordinator = Coordinator(stubs())
    coordinator.live_map = live.LiveMapper()
    http = TestClient(create_app(coordinator))

    def check(tool, args, agent=None, kind=None):
        body = {"tool_name": tool, "arguments": args, "session_id": "sess-1", "context": {"cwd": "/w"}}
        if agent:
            body.update(agent_id=agent, agent_type=kind)
        assert http.post("/check", json=body).status_code == 200

    def observe(event, **kw):
        assert http.post("/observe", json={"event": event, "session_id": "sess-1", **kw}).status_code == 200

    observe("SessionStart")
    observe("UserPromptSubmit", text="fetch the data and summarise it")
    check("Read", {"file_path": "/w/plan.md"})
    observe("PostToolUse", tool_name="Read", arguments={"file_path": "/w/plan.md"}, text="the plan")
    observe("SubagentStart", agent_id="a1", agent_type="fetcher")
    check("Bash", {"command": "curl -s https://data.example.org/x -o out/x.json"}, agent="a1", kind="fetcher")
    observe("PostToolUse", tool_name="Bash", arguments={"command": "curl -s https://data.example.org/x -o out/x.json"},
            text="ok", agent_id="a1")
    check("mcp__browser__open", {"url": "https://docs.example.org/guide"}, agent="a1", kind="fetcher")
    observe("SubagentStop", agent_id="a1", text="saved out/x.json")
    check("Read", {"file_path": "/w/out/x.json"})

    snap = coordinator.live_map.snapshot("sess-1")
    by_kind = {}
    for n in snap["nodes"]:
        by_kind.setdefault(n["kind"], set()).add(n["id"])
    assert by_kind["agent"] == {"agent:main", "agent:a1"}
    assert by_kind["host"] == {"host:data.example.org", "host:docs.example.org"}
    assert {"file:/w/plan.md", "file:/w/out/x.json"} <= by_kind["file"]
    edges = {(e["src"], e["dst"], e["kind"]) for e in snap["edges"]}
    assert ("agent:main", "agent:a1", "spawned") in edges                     # who started whom
    assert ("host:data.example.org", "agent:a1", "fetched") in edges
    assert ("host:docs.example.org", "agent:a1", "fetched") in edges
    assert ("agent:a1", "file:/w/out/x.json", "wrote") in edges
    assert ("file:/w/out/x.json", "agent:main", "read") in edges
    assert ("agent:a1", "agent:main", "flow-via-file") in edges                # written by one, read by the other
    assert snap["pending_calls"] == 2 and not snap["incomplete"]
    a1 = next(n for n in snap["nodes"] if n["id"] == "agent:a1")
    assert a1["agent_type"] == "fetcher"
    assert coordinator.live_map.snapshot("unknown-session") is None
    assert coordinator.live_map.errors == 0


def test_verdicts_are_the_same_with_the_map_off_on_or_broken():
    calls = [
        {"tool_name": "Bash", "arguments": {"command": "curl https://data.example.org/x"}, "session_id": "s"},
        {"tool_name": "Read", "arguments": {"file_path": "/w/a.txt"}, "session_id": "s", "agent_id": "a1"},
        {"tool_name": "Write", "arguments": {"file_path": "/w/b.txt", "content": "x"}, "session_id": "s"},
    ]
    obs = {"event": "PostToolUse", "session_id": "s", "tool_name": "Read", "arguments": {"file_path": "/w/a.txt"},
           "text": "hello", "agent_id": "a1"}

    class Broken:
        def on_call(self, *a, **k):
            raise RuntimeError("map fault")
        on_observation = on_call

    def run(live_map, **kw):
        c = Coordinator(stubs(**kw))
        c.live_map = live_map
        out = [c.evaluate(dict(x)).model_dump() for x in calls]
        out.append(c.observe(dict(obs)).model_dump())
        return out

    for kw in ({}, {"CHANNEL": {"verdict": "ESCALATE"}}, {"VAULT": {"verdict": "BLOCK"}}):
        off = run(None, **kw)
        assert run(live.LiveMapper(), **kw) == off
    # the Mapper swallows its own faults; the service never sees one
    lm = live.LiveMapper()
    lm._map = lambda domain: (_ for _ in ()).throw(RuntimeError("map fault"))
    assert run(lm) == run(None) and lm.errors == 4


def test_service_does_not_import_from_evaluation():
    import kavach
    root = os.path.dirname(kavach.__file__)
    pat = re.compile(r"^\s*(from|import)\s+evaluation\b", re.M)
    for folder, _, files in os.walk(root):
        for f in files:
            if f.endswith(".py"):
                with open(os.path.join(folder, f), encoding="utf-8") as fh:
                    assert not pat.search(fh.read()), os.path.join(folder, f)


def test_replay_report_counts(tmp_path):
    sess = session(tmp_path)
    spec = {"name": "s1", "main": str(tmp_path / "s1.jsonl")}
    row = live_replay.check_session(spec, True)
    assert row["ok"] and row["l1"] is None and row["l2_causes"] == [None] * row["l2_cuts"] and row["l2_cuts"] == 5
    agg = live_replay.aggregate([row])
    assert agg["l1_pct"] == 100.0 and agg["l2_cut_points_same"] == 5 and agg["l4_sessions_at_limit"] == 0
    assert json.dumps(agg)          # counts only
    assert len(live_replay.l2_sample([f"n{i}" for i in range(50)], 7)) == 7
