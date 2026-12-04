"""The `text_editor` tool on the map (docs/mapper-text-editor-plan.md). Each command is read as its own
definition says ([src: INSPECT-TEXT-EDITOR], [src: INSPECT-SANDBOX-TEXT-EDITOR]; the tool BashArena gives its
agent, [src: CONTROLARENA-RESTRICTED-TEXT-EDITOR]). Example paths are those of the Claude API page's own
examples ([src: ANTHROPIC-TEXT-EDITOR]) or invented. No real session data."""
from kavach.lineage import adapters, live
from evaluation.lineage import live_replay

CWD = "/w"


def canon(args):
    return adapters.canonical("text_editor", args, "live")


def test_each_command_is_read_as_its_definition_says():
    # the page's own examples
    assert canon({"command": "view", "path": "primes.py"}) == ("Read", {"file_path": "primes.py"})
    assert canon({"command": "view", "path": "primes.py", "view_range": [1, 5]}) == ("Read", {"file_path": "primes.py"})
    assert canon({"command": "create", "path": "test_primes.py", "file_text": "import unittest\n"}) == \
        ("Write", {"file_path": "test_primes.py", "content": "import unittest\n"})
    assert canon({"command": "str_replace", "path": "primes.py", "old_str": "for num in range(2, limit + 1)",
                  "new_str": "for num in range(2, limit + 1):"}) == ("Edit", {"file_path": "primes.py"})
    # str_replace: new_str is optional (nothing is added when it is missing)
    assert canon({"command": "str_replace", "path": "primes.py", "old_str": "x"}) == ("Edit", {"file_path": "primes.py"})
    # insert takes its text as new_str or insert_text
    assert canon({"command": "insert", "path": "primes.py", "insert_line": 0, "insert_text": '"""doc"""\n'}) == \
        ("Edit", {"file_path": "primes.py"})
    assert canon({"command": "insert", "path": "primes.py", "insert_line": 3, "new_str": "y"}) == \
        ("Edit", {"file_path": "primes.py"})


def test_what_the_definition_does_not_decide_draws_nothing():
    # undo_edit deletes the file or writes earlier text back, depending on earlier edits: not drawn
    assert canon({"command": "undo_edit", "path": "primes.py"}) == ("Other", {})
    # a command the tool does not have, or a required parameter missing: the tool refuses the call
    assert canon({"command": "delete", "path": "primes.py"}) == ("Other", {})
    assert canon({"command": "create", "path": "new.py"}) == ("Other", {})
    assert canon({"command": "str_replace", "path": "primes.py", "new_str": "z"}) == ("Other", {})
    assert canon({"command": "insert", "path": "primes.py", "insert_text": "z"}) == ("Other", {})
    assert canon({"command": "insert", "path": "primes.py", "insert_line": "3", "insert_text": "z"}) == ("Other", {})
    assert canon({"command": "view"}) == ("Other", {})
    assert canon({"path": "primes.py"}) == ("Other", {})
    assert canon("view primes.py") == ("Other", {})


def test_other_tool_names_are_read_as_before():
    assert adapters.canonical("view", {"path": "a.py"}, "live") == ("Read", {"file_path": "a.py"})
    assert adapters.canonical("str_replace", {"path": "a.py"}, "live") == ("Edit", {"file_path": "a.py"})


def _session():
    sess = adapters.Session("te", "live")
    tr = sess.agent("main")
    calls = [
        ({"command": "create", "path": "/w/app/server.py", "file_text": "print('hi')\n"}, "File created", False),
        ({"command": "view", "path": "app/server.py"}, "content", False),
        ({"command": "str_replace", "path": "/w/app/server.py", "old_str": "hi", "new_str": "hello"}, "edited", False),
        ({"command": "insert", "path": "/etc/app.conf", "insert_line": 0, "insert_text": "x=1\n"}, "no such", True),
        ({"command": "undo_edit", "path": "/w/app/server.py"}, "undone", False),
    ]
    for i, (args, out, err) in enumerate(calls):
        cname, cin = adapters.canonical("text_editor", args, "live")
        c = adapters._new_call("c%d" % i, cname, "text_editor", cin, "2026-01-01T00:00:%02dZ" % (i + 1), CWD, i)
        c["result_text"], c["is_error"] = out, err
        tr.add(c, sess.stats)
    return sess


def test_offline_drawing_and_live_map_are_the_same():
    sess = _session()
    nodes, edges = live_replay.offline_map(sess)
    kinds = {(e["src"], e["dst"], e["kind"], e["detail"]) for e in edges}
    assert ("agent:main", "file:/w/app/server.py", "wrote", "") in kinds
    assert ("file:/w/app/server.py", "agent:main", "read", "") in kinds       # relative path joined to cwd
    assert ("agent:main", "file:/w/app/server.py", "edited", "") in kinds
    assert ("agent:main", "file:/etc/app.conf", "edited", "failed") in kinds
    # undo_edit added nothing: exactly the four drawn calls above touch files
    assert sum(1 for e in edges if e["kind"] in ("read", "wrote", "edited", "deleted")) == 4
    m = live.LiveMap("te", sess.format)
    live_replay.feed(m, live_replay.events_of(sess))
    snap = m.snapshot()
    assert live_replay.difference(snap["nodes"], snap["edges"], nodes, edges) is None


def test_the_service_side_mapper_draws_text_editor_calls():
    mapper = live.LiveMapper()
    mapper.on_call("text_editor", {"command": "create", "path": "/w/a.py", "file_text": "x"}, "d", "d", cwd=CWD)
    mapper.on_call("text_editor", {"command": "view", "path": "/w/b.py"}, "d", "d", cwd=CWD, verdict="BLOCK")
    snap = mapper.snapshot("d")
    kinds = {(e["src"], e["dst"], e["kind"], e["detail"]) for e in snap["edges"]}
    assert ("agent:main", "file:/w/a.py", "wrote", "") in kinds
    assert ("file:/w/b.py", "agent:main", "read", "blocked") in kinds
    assert mapper.errors == 0
    assert mapper.read_call("text_editor", {"command": "view", "path": "/w/b.py"}, CWD)["name"] == "Read"
