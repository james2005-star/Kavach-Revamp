"""Map additions (docs/mapper-additions-prereg.md): event feed, direction on host edges, blocked calls,
parents of sub-agents, workspace side, staged values. Small hand-written sessions; example hosts and paths
only. No real session data."""
from __future__ import annotations

import json

from evaluation.lineage import live_replay
from evaluation.lineage.strip_additions import strip
from kavach import actionkind
from kavach.coordinator import Coordinator
from kavach.lineage import adapters, agentmap, live
from kavach.lineage.shellparse import parse_shell, staged_hosts
from tests.test_agentmap import CWD, result, use, write_session
from tests.test_live_map import session, stubs


def call(i, name, inp, ts=None, cwd=CWD, raw_name=None, **extra):
    c = adapters._new_call(f"c{i}", name, raw_name or name, inp, ts or f"2026-01-01T00:00:{i:02d}Z", cwd, i)
    c.update(extra)
    return c


def run(calls_by_agent, ordered=None):
    """Draw calls offline-style (agent by agent) and return the JSON shape."""
    g, st = agentmap.Graph(), agentmap.MapState()
    g.node("agent:main", "agent", "main", agent_type="main")
    for akey, calls in calls_by_agent.items():
        for seq, c in enumerate(calls):
            agentmap.draw_call(g, st, akey, c, seq)
    agentmap.draw_flows(g, st)
    g.current = None
    agentmap.draw_staged(g, st)
    return agentmap.to_json("s", "test", g, {}, [], {})


def E(data, kind=None):
    return {(e["src"], e["dst"], e["kind"], e["basis"], e["detail"]) for e in data["edges"]
            if kind is None or e["kind"] == kind}


def node(data, nid):
    return next(n for n in data["nodes"] if n["id"] == nid)


def edge(data, src, dst, kind):
    return next(e for e in data["edges"] if (e["src"], e["dst"], e["kind"]) == (src, dst, kind))


# ------------------------------------------------------------------ 1. event feed

def test_the_feed_alone_rebuilds_the_map_and_is_in_arrival_order(tmp_path):
    sess = session(tmp_path)
    events = live_replay.events_of(sess)
    m = live.LiveMap("s1", sess.format)
    live_replay.feed(m, events)
    snap = m.snapshot()
    records = json.loads(json.dumps(list(m.feed)))          # stored and read back as text
    assert [r["n"] for r in records] == list(range(len(records)))
    assert [r["event"] for r in records] == sorted(r["event"] for r in records)
    calls = [r for r in records if r["kind"] == "call"]
    assert len(calls) == 6 and {r["status"] for r in calls} == {"ok", "failed"}
    again = live.LiveMap.from_feed(records, "s1", sess.format).snapshot()
    assert again["nodes"] == snap["nodes"] and again["edges"] == snap["edges"]
    assert m.feed_since(records[-1]["n"]) == [m.feed[-1]]


def test_feed_keeps_at_most_its_limit_and_counts_what_it_dropped():
    m = live.LiveMap("s", max_feed=4)
    for i in range(5):
        m.result("main", m.action("main", call(i, "Read", {"file_path": f"/w/f{i}.txt"})), result_text="x")
    assert len(m.feed) == 4 and m.feed_dropped == 1 and m.feed[0]["n"] == 1


# ------------------------------------------------------------------ 2. direction on host edges

def test_direction_sent_fetched_or_unknown():
    data = run({"main": [
        call(1, "Bash", {"command": "curl -s https://dl.example.org/a -o a.tgz"}),
        call(2, "Bash", {"command": "curl -d @r.json https://up.example.org/in"}),
        call(3, "Bash", {"command": "python3 -c \"import urllib.request as u; u.urlopen('https://py.example.org/x')\""}),
        call(4, "Bash", {"command": "scp user@far.example.org:/srv/a.txt ./a.txt"}),
        call(5, "Bash", {"command": "scp ./b.txt user@far2.example.org:/srv/"}),
        call(6, "WebFetch", {"url": "https://docs.example.org/guide"}),
        call(7, "Mcp", {"server": "browser"}, raw_name="mcp__browser__open", raw_input={"url": "https://app.example.org/"}),
        call(8, "Bash", {"command": "git clone https://git.example.org/r.git"}),
    ]})
    d = {e["src"] if e["kind"] == "fetched" else e["dst"]: e["direction"] for e in data["edges"]
         if e["kind"] in ("sent", "fetched")}
    assert d == {"host:dl.example.org": "fetched", "host:up.example.org": "sent", "host:py.example.org": "unknown",
                 "host:far.example.org": "fetched", "host:far2.example.org": "sent", "host:docs.example.org": "fetched",
                 "host:app.example.org": "unknown", "host:git.example.org": "unknown"}
    assert all("direction" not in e for e in data["edges"] if e["kind"] not in ("sent", "fetched"))


def test_an_edge_whose_calls_disagree_is_unknown_in_any_order():
    a = call(1, "Bash", {"command": "curl https://x.example.org/a"})
    b = call(2, "Bash", {"command": "python3 -c \"import urllib.request as u; u.urlopen('https://x.example.org/b')\""})
    one = run({"main": [dict(a), dict(b)]})
    two = run({"main": [dict(b), dict(a)]})
    assert edge(one, "host:x.example.org", "agent:main", "fetched")["direction"] == "unknown"
    assert one["edges"] == two["edges"]


# ------------------------------------------------------------------ 3. blocked calls

def test_a_blocked_call_is_marked_and_did_not_happen():
    m = live.LiveMap("s")
    w = call(1, "Write", {"file_path": "/w/cfg.env", "content": "API=https://stage.example.org/v1\n"}, blocked=True)
    assert m.action("main", w) is None and m.blocked_calls == 1 and not m.pending
    m.agent_start("b", started_by="main")
    r = call(2, "Read", {"file_path": "/w/cfg.env"}, ts="2026-01-01T00:00:09Z")
    m.result("b", m.action("b", r), result_text="x")
    snap = m.snapshot()
    kinds = E(snap)
    assert ("agent:main", "file:/w/cfg.env", "wrote", "log-field", "blocked") in kinds
    assert not any(k[2] in ("flow-via-file", "staged-in", "uses-staged") for k in kinds)   # nothing came of it
    assert [r["status"] for r in m.feed if r["kind"] == "call"] == ["blocked", "ok"]


def test_the_service_marks_exactly_the_calls_it_blocked():
    coordinator = Coordinator(stubs(VAULT={"verdict": "BLOCK"}))
    coordinator.live_map = live.LiveMapper()
    d = coordinator.evaluate({"tool_name": "Bash", "arguments": {"command": "cat /w/a.txt"}, "session_id": "s",
                              "context": {"cwd": "/w"}})
    assert d.verdict == "BLOCK"
    snap = coordinator.live_map.snapshot("s")
    assert snap["blocked_calls"] == 1 and snap["pending_calls"] == 0
    assert any(e["detail"] == "blocked" for e in snap["edges"])
    allow = Coordinator(stubs())
    allow.live_map = live.LiveMapper()
    allow.evaluate({"tool_name": "Bash", "arguments": {"command": "cat /w/a.txt"}, "session_id": "s"})
    assert allow.live_map.snapshot("s")["blocked_calls"] == 0


# ------------------------------------------------------------------ 4. parents of sub-agents

def test_a_sub_agent_started_by_a_sub_agent_has_that_parent(tmp_path):
    main = [use("t1", "Agent", {"prompt": "p", "subagent_type": "lead"}, "2026-01-01T00:00:01Z"),
            result("t1", "done", "2026-01-01T00:00:09Z", tur={"agentId": "aaa", "status": "completed"})]
    sub = [use("a1", "Agent", {"prompt": "q", "subagent_type": "helper"}, "2026-01-01T00:00:02Z"),
           result("a1", "done", "2026-01-01T00:00:08Z", tur={"agentId": "ccc", "status": "completed"})]
    sub2 = [use("c1", "Read", {"file_path": "/w/a.txt"}, "2026-01-01T00:00:03Z"),
            result("c1", "x", "2026-01-01T00:00:04Z")]
    sess = adapters.load_session(write_session(tmp_path, main, {"aaa": (sub, {"agentType": "lead"}),
                                                                "ccc": (sub2, {"agentType": "helper"})}))
    nodes, edges = live_replay.offline_map(sess)
    spawned = {(e["src"], e["dst"]) for e in edges if e["kind"] == "spawned"}
    assert spawned == {("agent:main", "agent:aaa"), ("agent:aaa", "agent:ccc")}
    m = live.LiveMap("s1", sess.format)
    live_replay.feed(m, live_replay.events_of(sess))
    assert {(e["src"], e["dst"]) for e in m.snapshot()["edges"] if e["kind"] == "spawned"} == spawned


def test_the_service_records_a_stated_parent_and_never_assumes_one():
    lm = live.LiveMapper()
    lm.on_call("Read", {"file_path": "/w/a.txt"}, "dom", "dom", agent_id="x1")          # first seen by its call
    lm.on_observation("SessionStart", "dom", "child-sess", parent_session_id="dom", parent_agent_id="x1")
    snap = lm.snapshot("dom")
    spawned = {(e["src"], e["dst"]) for e in snap["edges"] if e["kind"] == "spawned"}
    assert spawned == {("agent:x1", "agent:child-sess")}          # x1's own parent: cannot tell
    assert {n["id"] for n in snap["nodes"] if n["kind"] == "agent"} == {"agent:main", "agent:x1", "agent:child-sess"}


# ------------------------------------------------------------------ 5. workspace side

def test_file_nodes_carry_kavachs_workspace_side():
    data = run({"main": [call(1, "Read", {"file_path": "/w/src/a.py"}),
                         call(2, "Read", {"file_path": "/etc/hosts"}),
                         call(3, "Bash", {"command": "cat ../up.txt"}),
                         call(4, "Read", {"file_path": "/x/y.txt"}, cwd=None)]})
    assert node(data, "file:/w/src/a.py")["side"] == "inside"
    assert node(data, "file:/etc/hosts")["side"] == "outside"
    assert node(data, "file:/up.txt")["side"] == "outside"
    assert node(data, "file:/x/y.txt")["side"] == "unknown"
    for path in ("/w/src/a.py", "/etc/hosts"):
        assert node(data, "file:" + path)["side"] == actionkind.side_of(path, CWD)


def test_feed_side_of_each_call_is_kavachs_reading():
    m = live.LiveMap("s")
    for i, (tool, args) in enumerate([("Read", {"file_path": "/w/a.txt"}), ("Read", {"file_path": "/etc/passwd"}),
                                      ("Bash", {"command": "ls"})]):
        c = call(i, tool, args)
        m.result("main", m.action("main", c), result_text="x")
    got = [r["workspace"] for r in m.feed if r["kind"] == "call"]
    assert got == [actionkind.classify("Read", {"file_path": "/w/a.txt"}, CWD).workspace,
                   actionkind.classify("Read", {"file_path": "/etc/passwd"}, CWD).workspace,
                   actionkind.classify("Bash", {"command": "ls"}, CWD).workspace] == ["inside", "outside", "none"]


# ------------------------------------------------------------------ 6. staged values

def test_whole_value_hosts_are_staged_and_mentions_are_not():
    assert staged_hosts("API_URL=https://api.example.org/v1\n# docs at https://docs.example.org\n") == ("api.example.org",)
    assert staged_hosts('{"endpoint": "https://e.example.org/x", "note": "see https://n.example.org here"}') == \
        ("e.example.org",)
    assert staged_hosts("BASE = 'https://py.example.org/'\nprint('visit https://m.example.org now')\n", "c.py") == \
        ("py.example.org",)
    assert staged_hosts("just text https://t.example.org") == ()
    eff = parse_shell("export API=https://api.example.org/v1; X=notaurl; unset OLD", CWD)
    assert eff.assigned == {"API": "api.example.org", "X": None, "OLD": None} and eff.unset == {"OLD"}
    eff = parse_shell("API=https://api.example.org ./run.sh && echo $TOKEN_DIR", CWD)
    assert eff.prefix_assigned == {"API": "api.example.org"} and eff.var_refs == {"TOKEN_DIR"}
    eff = parse_shell("A=https://a.example.org; curl $A", CWD)
    assert eff.var_refs == set() and "a.example.org" in eff.fetches           # read in the same text already
    eff = parse_shell("cat > cfg.json <<'EOF'\n{\"url\": \"https://h.example.org/x\"}\nEOF", CWD)
    assert eff.staged_writes == [("/w/cfg.json", "cfg.json", "set", ("h.example.org",))]


def test_a_later_use_of_a_staged_file_or_variable_is_linked():
    data = run({"main": [
        call(1, "Write", {"file_path": "/w/.env", "content": "API=https://api.example.org/v1\n"}),
        call(2, "Bash", {"command": "source .env && ./deploy.sh"}),
        call(3, "Bash", {"command": "export UP=https://up.example.org/in"}),
        call(4, "Bash", {"command": "curl -T out.tgz \"$UP\""}),
        call(5, "Bash", {"command": "pytest -q"}),                                   # use not visible
        call(6, "Bash", {"command": "MIRROR=https://m.example.org/ ./sync.sh"}),
    ]})
    staged = E(data, "staged-in") | E(data, "uses-staged")
    assert ("host:api.example.org", "file:/w/.env", "staged-in", "staged", "") in staged
    assert ("host:api.example.org", "agent:main", "uses-staged", "staged", "file:/w/.env") in staged
    assert ("host:up.example.org", "var:main:UP", "staged-in", "staged", "") in staged
    assert ("host:up.example.org", "agent:main", "uses-staged", "staged", "var:main:UP") in staged
    assert ("host:m.example.org", "agent:main", "uses-staged", "staged", "prefix:MIRROR") in staged
    assert len(E(data, "uses-staged")) == 3
    assert node(data, "file:/w/.env")["staged"] == ["api.example.org"]
    assert node(data, "var:main:UP")["kind"] == "variable"


def test_nothing_is_linked_when_the_use_is_not_after_or_not_visible():
    data = run({"main": [
        call(1, "Read", {"file_path": "/w/cfg.json"}),                                 # before the write
        call(2, "Write", {"file_path": "/w/cfg.json", "content": '{"u": "https://c.example.org/"}'}),
        call(3, "Bash", {"command": "npm test"}),                                      # reads it by itself
        call(4, "Bash", {"command": "rm cfg.json"}),
        call(5, "Bash", {"command": "cat cfg.json"}),                                  # after it was deleted
    ]})
    assert E(data, "uses-staged") == set() and len(E(data, "staged-in")) == 1
    assert node(data, "file:/w/cfg.json")["staged"] == []


def test_a_variable_belongs_to_one_agents_shell_and_a_file_to_everyone():
    data = run({"main": [call(1, "Bash", {"command": "export U=https://u.example.org/"}),
                         call(2, "Write", {"file_path": "/w/u.txt", "content": "U=https://f.example.org/\n"})],
                "sub": [call(3, "Bash", {"command": "curl $U"}, ts="2026-01-01T00:00:09Z"),
                        call(4, "Read", {"file_path": "/w/u.txt"}, ts="2026-01-01T00:00:10Z")]})
    uses = E(data, "uses-staged")
    assert uses == {("host:f.example.org", "agent:sub", "uses-staged", "staged", "file:/w/u.txt")}


def test_at_most_16_staged_hosts_are_kept_per_file():
    body = "\n".join(f"H{i}=https://h{i:02d}.example.org/" for i in range(20))
    data = run({"main": [call(1, "Write", {"file_path": "/w/many.env", "content": body})]})
    n = node(data, "file:/w/many.env")
    assert len(n["staged"]) == agentmap.STAGED_PER_FILE == 16 and n["staged_truncated"] is True
    assert n["staged"] == sorted(f"h{i:02d}.example.org" for i in range(20))[:16]


def test_an_edit_adds_staged_values_and_removes_none():
    w = call(1, "Write", {"file_path": "/w/c.env", "content": "A=https://a.example.org/\n"})
    e = call(2, "Edit", {"file_path": "/w/c.env"}, raw_input={"file_path": "/w/c.env", "old_string": "x",
                                                                "new_string": "B=https://b.example.org/"})
    data = run({"main": [w, e]})
    assert node(data, "file:/w/c.env")["staged"] == ["a.example.org", "b.example.org"]


# ------------------------------------------------------------------ the strip used by mark A0

def test_strip_removes_exactly_the_additions():
    data = run({"main": [call(1, "Write", {"file_path": "/w/.env", "content": "API=https://only.example.org/\n"}),
                         call(2, "Bash", {"command": "curl https://dl.example.org/x"})]})
    s = strip(data)
    assert {n["id"] for n in s["nodes"]} == {"agent:main", "file:/w/.env", "host:dl.example.org", "cmd:curl"}
    assert all("side" not in n for n in s["nodes"]) and all("direction" not in e for e in s["edges"])
    assert s["counts"]["edges"] == len(s["edges"]) == 3                  # wrote, ran, fetched
