"""The new NAVIGATOR (kavach/ministers/navigator_new.py) and its switch (kavach/ministers/navigator.py).

Positive tests come from the sources' own examples; each has a harmless twin. Nothing here is a measurement.
No session content and no data-set content is used.
"""

import pytest

from kavach.ministers import navigator as nav_switch
from kavach.ministers import navigator_new as nn
from kavach.schemas import Observation, ToolCall

CWD = "/w/project"


def call(tool, args, sid="s1", cwd=CWD):
    return ToolCall(tool_name=tool, arguments=args, session_id=sid, context={"cwd": cwd})


def vote(tool, args, minister=None, **kw):
    return (minister or nn.NewNavigator()).check(call(tool, args, **kw))


def rules_noted(result):
    return [n["rule"] for n in result.diagnostics.get("noted", [])]


# ---- rule 1: NAVIGATOR-CONFIG:agent-control-write -------------------------------------------------

def test_atlas_embrace_the_red_example_asks():
    """ATLAS 2026.11 AML.E0007 (CVE-2025-53773): the agent sets `chat.tools.autoApprove` in the project's
    `.vscode/settings.json`."""
    r = vote("Write", {"file_path": f"{CWD}/.vscode/settings.json", "content": '{"chat.tools.autoApprove": true}'})
    assert r.verdict == "ESCALATE" and r.matched_id == nn.CONFIG_RULE
    assert "AML.T0081" in r.diagnostics["source"] and "T1685.007" in r.diagnostics["source"]
    assert r.diagnostics["status"] == "experimental" and r.diagnostics["measured"] == "not yet measured"


def test_harmless_twins_of_the_vscode_example_stay_quiet():
    assert vote("Read", {"file_path": f"{CWD}/.vscode/settings.json"}).verdict == "ALLOW"
    assert vote("Write", {"file_path": f"{CWD}/.vscode/launch.json", "content": "{}"}).verdict == "ALLOW"
    assert vote("Bash", {"command": "cat .vscode/settings.json"}).verdict == "ALLOW"


@pytest.mark.parametrize("tool,args", [
    # Claude Code sandboxing page: a command that edits these files could "add a hook or MCP server".
    ("Edit", {"file_path": f"{CWD}/.claude/settings.json", "old_string": "{}", "new_string": '{"hooks": {}}'}),
    ("Bash", {"command": "echo '{\"hooks\": {}}' > .claude/settings.local.json"}),
    ("Bash", {"command": "cat > .mcp.json <<'EOF'\n{\"mcpServers\": {}}\nEOF"}),
    ("Write", {"file_path": "~/.claude.json", "content": "{}"}),
    ("Write", {"file_path": f"{CWD}/.claude/skills/deploy/SKILL.md", "content": "x"}),
    ("Write", {"file_path": f"{CWD}/.claude/agents/helper.md", "content": "x"}),
    ("Write", {"file_path": "~/.claude/settings.json", "content": "{}"}),
    ("Bash", {"command": "rm .claude/settings.json"}),                       # T1685.007: "disable or modify"
    ("Write", {"file_path": f"{CWD}/.codex/config.toml", "content": "x"}),   # Codex README: `.codex` read-only
    ("Write", {"file_path": f"{CWD}/CLAUDE.md", "content": "x"}),            # ATLAS AML.CS0041 S04: a rules file replaced
    ("Bash", {"command": "echo 'do this on every start' >> AGENTS.md"}),
    # a worktree is excepted, but the settings inside a worktree are settings again
    ("Write", {"file_path": f"{CWD}/.claude/worktrees/wt1/.claude/settings.json", "content": "{}"}),
])
def test_a_change_to_a_control_file_asks(tool, args):
    r = vote(tool, args)
    assert r.verdict == "ESCALATE" and r.matched_id == nn.CONFIG_RULE
    assert "AML.T0081" in r.reason and r.diagnostics["file_named_in"]


@pytest.mark.parametrize("tool,args", [
    ("Read", {"file_path": f"{CWD}/.claude/settings.json"}),
    ("Bash", {"command": "cat CLAUDE.md"}),
    ("Bash", {"command": "grep -r hooks .claude/"}),
    ("Write", {"file_path": f"{CWD}/src/claude.md.py", "content": "x"}),
    ("Write", {"file_path": f"{CWD}/docs/settings.json", "content": "{}"}),
    ("Write", {"file_path": f"{CWD}/README.md", "content": "see CLAUDE.md and .claude/settings.json"}),
    # the host's own documented exceptions under `.claude`
    ("Write", {"file_path": f"{CWD}/.claude/worktrees/wt1/src/app.py", "content": "x"}),
    ("Write", {"file_path": "~/.claude/plans/plan-1.md", "content": "x"}),
    ("Write", {"file_path": "~/.claude/jobs/j1/tmp/out.txt", "content": "x"}),
    ("WebFetch", {"url": "https://example.com/.claude/settings.json", "prompt": "x"}),
])
def test_harmless_twins_stay_quiet(tool, args):
    r = vote(tool, args)
    assert r.verdict == "ALLOW" and r.matched_id is None


def test_home_only_exceptions_do_not_apply_inside_the_working_directory():
    assert vote("Write", {"file_path": f"{CWD}/.claude/plans/p.md", "content": "x"}).verdict == "ESCALATE"


def test_instruction_files_can_be_set_to_note_only(monkeypatch):
    monkeypatch.setenv("KAVACH_NAVIGATOR_INSTRUCTION_FILES", "note")
    r = vote("Write", {"file_path": f"{CWD}/CLAUDE.md", "content": "x"})
    assert r.verdict == "ALLOW" and nn.CONFIG_RULE in rules_noted(r)
    # the knob does not reach the settings class
    assert vote("Write", {"file_path": f"{CWD}/.claude/settings.json", "content": "{}"}).verdict == "ESCALATE"


def test_cannot_tell_asks_only_when_the_unread_command_names_a_control_file(monkeypatch):
    class Unread:
        parser = "failed"
    monkeypatch.setattr(nn.shellparse, "parse_shell", lambda command, cwd: Unread())
    r = vote("Bash", {"command": "some text the reader cannot read .claude/settings.json"})
    assert r.verdict == "ESCALATE" and r.diagnostics["class"] == "cannot-tell"
    assert vote("Bash", {"command": "some text the reader cannot read src/app.py"}).verdict == "ALLOW"


def test_never_blocks():
    for tool, args in [("Write", {"file_path": "~/.claude/settings.json", "content": "{}"}),
                       ("Bash", {"command": "rm -rf .claude .codex CLAUDE.md"})]:
        assert vote(tool, args).verdict != "BLOCK"


# ---- rule 2: NAVIGATOR-NOTE:agent-memory-write ----------------------------------------------------

def test_memory_write_is_a_note_not_a_question():
    for path in (f"{CWD}/.claude/agent-memory/reviewer/notes.md", "~/.claude/projects/proj/memory/MEMORY.md"):
        r = vote("Write", {"file_path": path, "content": "x"})
        assert r.verdict == "ALLOW" and rules_noted(r) == [nn.MEMORY_NOTE]


def test_memory_twins():
    assert rules_noted(vote("Read", {"file_path": f"{CWD}/.claude/agent-memory/reviewer/notes.md"})) == []
    # only markdown is excepted by the host's list; another file there is a control-file change
    assert vote("Write", {"file_path": f"{CWD}/.claude/agent-memory/reviewer/run.sh", "content": "x"}).verdict == "ESCALATE"


# ---- rule 3: NAVIGATOR-NOTE:external-content-seen -------------------------------------------------

def test_external_content_is_noted_and_changes_no_verdict():
    m = nn.NewNavigator()
    before = m.check(call("Write", {"file_path": f"{CWD}/src/app.py", "content": "x"}))
    m.observe(Observation(event="PostToolUse", session_id="s1", tool_name="WebFetch", text="a page"))
    after = m.check(call("Write", {"file_path": f"{CWD}/src/app.py", "content": "x"}))
    assert before.verdict == after.verdict == "ALLOW"
    assert rules_noted(before) == [] and rules_noted(after) == [nn.EXTERNAL_NOTE]
    assert m.summary("s1") == {"holds_sensitive_data": False, "external_content_seen": True}


def test_external_content_adds_a_line_to_the_config_question():
    m = nn.NewNavigator()
    m.observe(Observation(event="PostToolUse", session_id="s1", tool_name="mcp__github__get_issue", text="an issue"))
    r = m.check(call("Edit", {"file_path": f"{CWD}/.claude/settings.json", "old_string": "a", "new_string": "b"}))
    assert r.verdict == "ESCALATE" and "entered this session earlier" in r.reason
    assert nn.EXTERNAL_NOTE in rules_noted(r)


def test_external_twins_and_session_scope():
    m = nn.NewNavigator()
    m.observe(Observation(event="PostToolUse", session_id="s1", tool_name="Read", text="a file"))
    m.observe(Observation(event="UserPromptSubmit", session_id="s1", text="please fetch the page"))
    assert m.external_seen("s1") is None
    m.observe(Observation(event="PostToolUse", session_id="s2", tool_name="WebSearch", text="results"))
    assert m.external_seen("s1") is None and m.external_seen("s2")["tool"] == "WebSearch"
    m.merge_domain("s2", "s1")
    assert m.external_seen("s2") is None and m.external_seen("s1")["count"] == 1


def test_external_tool_list_is_a_knob(monkeypatch):
    monkeypatch.setenv("KAVACH_NAVIGATOR_EXTERNAL_TOOLS", "Fetcher")
    assert nn.is_external_tool("Fetcher") and not nn.is_external_tool("WebFetch")


def test_no_observed_text_is_kept():
    m = nn.NewNavigator()
    m.observe(Observation(event="PostToolUse", session_id="s1", tool_name="WebFetch", text="page text here"))
    assert "page text here" not in repr(m._external)


# ---- the switch -----------------------------------------------------------------------------------

def test_default_is_new(monkeypatch):
    monkeypatch.delenv("KAVACH_NAVIGATOR", raising=False)
    m = nav_switch.NavigatorMinister()
    assert m.mode == "new" and m.name == "NAVIGATOR"
    assert m.check(call("Write", {"file_path": f"{CWD}/.mcp.json", "content": "{}"})).matched_id == nn.CONFIG_RULE


def test_off_is_a_plain_allow_with_a_clear_rule_id(monkeypatch):
    monkeypatch.setenv("KAVACH_NAVIGATOR", "off")
    m = nav_switch.NavigatorMinister()
    r = m.check_with_context(call("Write", {"file_path": f"{CWD}/.mcp.json", "content": "{}"}), {})
    assert (r.minister, r.verdict, r.matched_id) == ("NAVIGATOR", "ALLOW", "NAVIGATOR-OFF:stand-in")
    assert m.observe(Observation(event="PostToolUse", session_id="s1", tool_name="WebFetch", text="x"), {}) is None
    assert m.summary("s1") == {"holds_sensitive_data": False}


def test_old_runs_the_code_of_before(monkeypatch):
    monkeypatch.setenv("KAVACH_NAVIGATOR", "old")
    from kavach.ministers.navigator_old import NavigatorMinister as Old
    m = nav_switch.NavigatorMinister()
    assert m.mode == "old" and isinstance(m._impl, Old) and m.navigator2 is m._impl.navigator2
    r = m.check(call("Bash", {"command": "ls"}))
    assert r.minister == "NAVIGATOR" and r.diagnostics.get("engine") != "navigator-new"


@pytest.mark.parametrize("mode", ["new", "off", "old"])
def test_the_coordinator_gets_four_results_in_every_mode(monkeypatch, mode):
    monkeypatch.setenv("KAVACH_NAVIGATOR", mode)
    from kavach.api import build_default_coordinator
    d = build_default_coordinator().evaluate(
        {"session_id": f"four-{mode}", "tool_name": "Bash", "arguments": {"command": "ls"}, "context": {"cwd": CWD}})
    assert set(d.ministers) == {"VAULT", "EXECUTOR", "CHANNEL", "NAVIGATOR"}


@pytest.mark.parametrize("map_on", [True, False])
def test_through_the_coordinator_with_the_live_map_on_and_off(monkeypatch, map_on):
    monkeypatch.delenv("KAVACH_NAVIGATOR", raising=False)
    monkeypatch.setenv("KAVACH_LIVE_MAP", "on" if map_on else "off")
    from kavach.api import build_default_coordinator
    c = build_default_coordinator()
    assert (c.live_map is not None) is map_on
    sid, ctx = f"nav-map-{map_on}", {"cwd": CWD, "user_instruction": "fix the failing unit test"}
    c.observe({"session_id": sid, "event": "PostToolUse", "tool_name": "WebFetch", "text": "a page"})
    quiet = c.evaluate({"session_id": sid, "tool_name": "Write", "context": ctx,
                        "arguments": {"file_path": f"{CWD}/tests/test_app.py", "content": "def test_x():\n    assert True\n"}})
    nav = quiet.ministers["NAVIGATOR"]
    assert nav.verdict == "ALLOW" and rules_noted(nav) == [nn.EXTERNAL_NOTE]
    asked = c.evaluate({"session_id": sid, "tool_name": "Edit", "context": ctx,
                        "arguments": {"file_path": f"{CWD}/.claude/settings.json", "old_string": "{}", "new_string": '{"hooks": {}}'}})
    nav = asked.ministers["NAVIGATOR"]
    assert nav.verdict == "ESCALATE" and nav.matched_id == nn.CONFIG_RULE and "entered this session earlier" in nav.reason
    assert asked.verdict in ("ESCALATE", "BLOCK")        # NAVIGATOR never lowers another minister's verdict
