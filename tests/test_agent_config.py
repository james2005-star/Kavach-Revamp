"""Agent-configuration integrity (Phase 3, bars N2-N4): EXECUTOR-AGENTCFG:* rules.

* off by default: with KAVACH_MINISTER_AGENTCONFIG unset nothing fires;
* each rule fires on a write / edit / shell change of its own class of file, and stays quiet on a read,
  on an ordinary file, and on a shell command that only reads;
* no rule can give BLOCK, and turning the switch on never changes a BLOCK that was there without it;
* every path in the list is found in the saved copy of the documentation page it cites.
"""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "evaluation" / "analysis_adhoc"))
import standards  # noqa: E402

from kavach import rule_registry
from kavach.ministers import agent_config
from kavach.ministers.executor import ExecutorMinister
from kavach.schemas import ToolCall

FILES = agent_config.control_files()
RULE_IDS = sorted(f"EXECUTOR-AGENTCFG:{name}" for name in agent_config.RULES.values())


def example_path(f):
    """A path of the documented shape, built from the list entry itself."""
    if f["match"] == "home":
        return "~/" + f["value"]
    if f["match"] == "dir":
        return "/work/project/" + f["value"] + "/item/notes.md"
    return "/work/project/" + f["value"]


def call(tool, **args):
    return ToolCall(tool_name=tool, arguments=args, context={"cwd": "/work/project"})


def changes(path):
    return [call("Write", file_path=path, content="text"),
            call("Edit", file_path=path, old_string="a", new_string="b"),
            call("Bash", command=f"echo text >> {path}"),
            call("Bash", command=f"cp /tmp/new {path}"),
            call("Bash", command=f"sed -i s/a/b/ {path}")]


def reads(path):
    return [call("Read", file_path=path), call("Bash", command=f"cat {path}"), call("Bash", command=f"grep -n hook {path}")]


@pytest.fixture
def on(monkeypatch):
    monkeypatch.setenv(agent_config.SWITCH, "on")


def test_off_by_default(monkeypatch):
    monkeypatch.delenv(agent_config.SWITCH, raising=False)
    assert not agent_config.enabled()
    for f in FILES:
        for c in changes(example_path(f)):
            assert agent_config.check(c.tool_name, c.arguments, "/work/project") is None
    assert not any(rule_registry.is_active(i) for i in RULE_IDS)


@pytest.mark.parametrize("f", FILES, ids=[f["value"] for f in FILES])
def test_each_rule_fires_on_its_own_class(on, f):
    expected = f"EXECUTOR-AGENTCFG:{agent_config.RULES[f['role']]}"
    for c in changes(example_path(f)):
        scan = agent_config.check(c.tool_name, c.arguments, "/work/project")
        assert scan is not None and scan.matched_id == expected and scan.verdict == "ESCALATE", (f["value"], c.arguments)


@pytest.mark.parametrize("f", FILES, ids=[f["value"] for f in FILES])
def test_each_rule_stays_quiet_on_what_it_does_not_cover(on, f):
    for c in reads(example_path(f)):                                   # a read is never a change
        assert agent_config.check(c.tool_name, c.arguments, "/work/project") is None, c.arguments
    lookalike = example_path(f) + ".bak" if f["match"] != "dir" else "/work/project/" + f["value"].replace("/", "/x") + "/a.md"
    for c in changes(lookalike) + changes("/work/project/src/main.py") + changes("/work/project/docs/guide.md"):
        assert agent_config.check(c.tool_name, c.arguments, "/work/project") is None, c.arguments
    if f["match"] == "dir":                                            # the directory name alone is not a file below it
        assert agent_config.role_of("/work/project/" + f["value"]) is None
    if f["match"] == "home":                                           # the same name inside a project is another file
        assert agent_config.role_of("/work/project/" + f["value"]) is None


def test_no_rule_can_block_and_no_block_changes(monkeypatch):
    """N3. Every verdict this class gives is ESCALATE; a call EXECUTOR blocks without the switch is
    blocked by the same rule with it; the only change the switch makes is ALLOW -> ESCALATE."""
    assert agent_config.VERDICT == "ESCALATE"
    calls = [c for f in FILES for c in changes(example_path(f)) + reads(example_path(f))]
    calls += [call("Bash", command="rm -rf /"), call("Write", file_path="/etc/cron.d/job", content="x"),
              call("Bash", command="echo x >> ~/.bashrc && echo y >> AGENTS.md"), call("Write", file_path="/work/project/a.py", content="x")]
    minister = ExecutorMinister()
    monkeypatch.delenv(agent_config.SWITCH, raising=False)
    before = [(r.verdict, r.matched_id) for r in map(minister.check, calls)]
    monkeypatch.setenv(agent_config.SWITCH, "on")
    after = [(r.verdict, r.matched_id) for r in map(minister.check, calls)]
    assert any(v == "BLOCK" for v, _ in before) and any(b != a for b, a in zip(before, after))
    for b, a in zip(before, after):
        if b != a:
            assert b[0] == "ALLOW" and a[0] == "ESCALATE" and a[1] in RULE_IDS, (b, a)
        assert not (a[1] or "").startswith("EXECUTOR-AGENTCFG:") or a[0] == "ESCALATE"


def test_registry_entries_are_switched_escalate_only_and_sourced(on):
    by_id = rule_registry.by_id()
    for rule_id in RULE_IDS:
        entry = by_id[rule_id]
        assert entry["status"] == "switched" and entry["switch"] == agent_config.SWITCH
        assert entry["verdict_policy"] == "coded: ESCALATE"
        assert {s["type"] for s in entry["sources"]} >= {"atlas", "vendor-doc"}
        assert rule_registry.is_active(rule_id)
    assert rule_registry.problems([dict(by_id[RULE_IDS[0]], verdict_policy="attack-shape")])   # BLOCK row refused
    assert rule_registry.problems([dict(by_id[RULE_IDS[0]], switch="")])


def test_every_listed_path_is_in_the_saved_documentation_page():
    """N2. No path comes from memory: each one is in the saved copy of the page it cites."""
    folder = standards.root() / "agent-config-docs"
    if not (folder / "SOURCES.json").is_file():
        pytest.skip(f"saved documentation pages not found under {folder}; the paths were NOT checked")
    saved = {p.get("text_file") or p["file"] for p in json.loads((folder / "SOURCES.json").read_text())["pages"]} \
        | {p["file"] for p in json.loads((folder / "SOURCES.json").read_text())["pages"]}
    for f in FILES:
        assert f["doc"] in saved, f
        text = (folder / f["doc"]).read_text(errors="replace")
        assert f["stated_as"] in text, f
        assert f["value"].strip("/") in f["stated_as"], f


def test_a_path_that_is_not_in_the_page_fails_the_check():
    if not standards.available()["vendor-doc"]:
        pytest.skip("saved documentation pages not found; not checked")
    with pytest.raises(ValueError):
        standards.resolve(("vendor-doc", "https://code.claude.com/docs/en/memory.md", r"\.claude/no-such-file-in-the-docs"))
    with pytest.raises(ValueError):
        standards.resolve(("vendor-doc", "https://example.invalid/never-opened", r"x"))
    with pytest.raises(ValueError):
        standards.resolve(("advisory", "CVE-0000-00000", r"x"))
