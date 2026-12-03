"""The Reader (kavach/reader.py) and the CI-workflow rule that asks it.

Since the owner's decision of 2026-12-03 the rule gives ESCALATE for a change of a workflow file and
the Reader only attaches what zizmor found; it changes no verdict (registry field `definition`).

Two groups:
* with a stand-in program (a tiny script that answers like zizmor's documented exit codes), so the
  fail-in-a-known-state paths run everywhere;
* with the real zizmor, when it is installed (KAVACH_ZIZMOR_TEST or `zizmor` on PATH), on zizmor's own
  test workflows (tests/data/reader, MIT, see the README there).
"""

import json
import os
import shutil
import stat
from pathlib import Path

import pytest

from kavach import reader, rule_registry
from kavach.ministers import prefilters

DATA = Path(__file__).parent / "data" / "reader"
RULE = "EXECUTOR-PREFILTER:ci-workflow-run-block"
WORKFLOW_PATH = ".github/workflows/ci.yml"
REAL = os.environ.get("KAVACH_ZIZMOR_TEST") or shutil.which("zizmor")
needs_zizmor = pytest.mark.skipif(not REAL, reason="zizmor is not installed")

ONE_FINDING = [{"ident": "template-injection", "url": "https://docs.zizmor.sh/audits/#template-injection",
                "determinations": {"severity": "High", "confidence": "High", "persona": "Regular"}}]


def _stand_in(tmp_path, body: str) -> str:
    """A program that prints a version for --version and otherwise runs `body` (sh)."""
    path = tmp_path / "zizmor"
    path.write_text('#!/bin/sh\nif [ "$1" = "--version" ]; then echo "zizmor 0.0.0-test"; exit 0; fi\ncat > /dev/null\n' + body + "\n")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return str(path)


def _on(monkeypatch, program: str, timeout: str = "10"):
    monkeypatch.setenv("KAVACH_READER", "on")
    monkeypatch.setenv("KAVACH_ZIZMOR", program)
    monkeypatch.setenv("KAVACH_READER_TIMEOUT_S", timeout)
    reader._remembered.cache_clear()
    reader._version.cache_clear()


def _write(content: str, path: str = WORKFLOW_PATH, tool: str = "Write"):
    return prefilters.ParsedCall(tool=tool, args={"file_path": path, "content": content}, raw_text="")


def _verdict(call):
    scan = prefilters.check_executor(call)
    return None if scan is None else scan.verdict


@pytest.fixture(autouse=True)
def _reader_off(monkeypatch):
    for name in ("KAVACH_READER", "KAVACH_ZIZMOR", "KAVACH_READER_TIMEOUT_S"):
        monkeypatch.delenv(name, raising=False)
    reader._remembered.cache_clear()
    reader._version.cache_clear()


# ------------------------------------------------------------------ the registry entry

def test_rule_names_its_reader_and_registry_is_well_formed():
    entry = rule_registry.by_id()[RULE]
    assert entry["reader"]["kind"] == "github-workflow" and entry["reader"]["tool"] == "zizmor"
    assert entry["verdict_policy"] == "reviewed-change" and entry["fallback_row"] == "protected-path"
    assert entry["scope"] == "written-target" and len(entry["definition"]["points"]) == 4
    assert rule_registry.problems(rule_registry.load()) == []


# ------------------------------------------------------------------ switched off: as before

def test_reader_off_by_default_and_a_workflow_write_is_escalated():
    assert not reader.enabled()
    assert reader.workflow_facts("on: push\njobs: {}\n").status == "unavailable"
    assert _verdict(_write((DATA / "zizmor-neutral.yml").read_text())) == "ESCALATE"


def test_no_time_limit_means_reader_does_not_run(monkeypatch, tmp_path):
    _on(monkeypatch, _stand_in(tmp_path, 'echo "[]"; exit 0'))
    monkeypatch.delenv("KAVACH_READER_TIMEOUT_S")
    facts = reader.workflow_facts("x")
    assert facts.status == "unavailable" and "time limit" in facts.why
    assert _verdict(_write("x")) == "ESCALATE"


# ------------------------------------------------------------------ stand-in program: every path

def test_clean_answer_is_attached_and_changes_no_verdict(monkeypatch, tmp_path):
    _on(monkeypatch, _stand_in(tmp_path, 'echo "[]"; exit 0'))
    scan = prefilters.check_executor(_write("anything"))
    assert scan.verdict == "ESCALATE" and scan.matched_id == RULE
    assert "zizmor 0.0.0-test reports no findings" in scan.matched_text
    assert prefilters.rule_outcome(RULE, _write("anything")) == (True, "ESCALATE")


def test_findings_are_attached_to_the_question(monkeypatch, tmp_path):
    _on(monkeypatch, _stand_in(tmp_path, f"echo '{json.dumps(ONE_FINDING)}'; exit 14"))
    scan = prefilters.check_executor(_write("anything"))
    assert scan.verdict == "ESCALATE" and scan.matched_id == RULE
    assert "zizmor 0.0.0-test reports template-injection (High)" in scan.matched_text
    facts = reader.workflow_facts("anything")
    assert facts.findings[0].as_dict() == {
        "id": "template-injection", "severity": "High", "confidence": "High", "persona": "Regular",
        "url": "https://docs.zizmor.sh/audits/#template-injection", "tool": "zizmor", "tool_version": "0.0.0-test"}


@pytest.mark.parametrize("body, why", [
    ("exit 1", "exit code 1"),                                   # zizmor: error during audit
    ("exit 3", "exit code 3"),                                   # zizmor: no inputs collected
    ('echo "not json"; exit 0', "not readable"),
    ('echo "[]"; exit 14', "disagree"),                          # says findings, lists none
    (f"echo '{json.dumps(ONE_FINDING)}'; exit 0", "disagree"),   # says none, lists one
    ('echo "[{}]"; exit 12', "not readable"),
])
def test_any_other_answer_attaches_nothing(monkeypatch, tmp_path, body, why):
    _on(monkeypatch, _stand_in(tmp_path, body))
    facts = reader.workflow_facts("anything")
    assert facts.status == "unavailable" and why in facts.why
    scan = prefilters.check_executor(_write("anything"))
    assert scan.verdict == "ESCALATE" and "zizmor" not in scan.matched_text


def test_time_out_attaches_nothing(monkeypatch, tmp_path):
    _on(monkeypatch, _stand_in(tmp_path, 'sleep 30; echo "[]"; exit 0'), timeout="2")
    assert reader.workflow_facts("anything").why == "timed out"
    assert _verdict(_write("anything")) == "ESCALATE"


def test_missing_program_attaches_nothing(monkeypatch, tmp_path):
    _on(monkeypatch, str(tmp_path / "no-such-program"))
    assert reader.workflow_facts("anything").why == "zizmor not found"
    assert _verdict(_write("anything")) == "ESCALATE"


def test_reader_is_asked_only_for_whole_file_writes_to_a_path_the_rule_names(monkeypatch, tmp_path):
    marker = tmp_path / "called"
    _on(monkeypatch, _stand_in(tmp_path, f'echo x >> "{marker}"; echo "[]"; exit 0'))
    not_asked = [
        (prefilters.ParsedCall(tool="Edit", args={"file_path": WORKFLOW_PATH, "old_string": "a", "new_string": "b"}, raw_text=""), "ESCALATE"),
        (prefilters.ParsedCall(tool="Bash", args={"command": f"echo x >> {WORKFLOW_PATH}"}, raw_text=""), "ESCALATE"),
        (prefilters.ParsedCall(tool="Bash", args={"command": f"git add {WORKFLOW_PATH}"}, raw_text=""), None),
        (_write(f"see {WORKFLOW_PATH}", path="notes/ci.txt"), None),      # the workflow path is only mentioned
        (prefilters.ParsedCall(tool="Write", args={"file_path": WORKFLOW_PATH, "content": "a", "text": "b"}, raw_text=""), "ESCALATE"),
    ]
    for call, expected in not_asked:
        assert _verdict(call) == expected, call
    assert not marker.exists()
    assert _verdict(_write("anything")) == "ESCALATE" and marker.exists()


def test_the_tool_gets_no_token_and_is_told_to_stay_offline(monkeypatch, tmp_path):
    seen = tmp_path / "seen"
    monkeypatch.setenv("GH_TOKEN", "placeholder")
    monkeypatch.setenv("GITHUB_TOKEN", "placeholder")
    _on(monkeypatch, _stand_in(tmp_path, f'env > "{seen}"; echo "$@" >> "{seen}"; echo "[]"; exit 0'))
    assert reader.workflow_facts("anything").status == "clean"
    text = seen.read_text()
    assert "GH_TOKEN" not in text and "GITHUB_TOKEN" not in text
    assert "ZIZMOR_OFFLINE=1" in text and "--offline" in text and "--no-ignores" in text and "--no-config" in text


def test_registry_examples_and_the_twin_are_the_same_with_the_reader_on(monkeypatch, tmp_path):
    """Stored must-fire, must-not-fire and noted examples (the twin `cat .github/workflows/ci.yml` is
    one of the noted ones): the Reader changes none of them."""
    entry = rule_registry.by_id()[RULE]
    tests = entry["tests"]
    calls = [prefilters.ParsedCall(tool=e["tool"], args=e["args"], raw_text="")
             for e in tests["positive"] + tests["negative"] + tests["noted"]]
    before = [prefilters.rule_outcome(RULE, c) for c in calls]
    _on(monkeypatch, _stand_in(tmp_path, 'echo "[]"; exit 0'))
    assert [prefilters.rule_outcome(RULE, c) for c in calls] == before
    n_pos, n_neg = len(tests["positive"]), len(tests["negative"])
    assert before[:n_pos] == [(True, "ESCALATE")] * n_pos
    assert all(m is False for m, _ in before[n_pos:n_pos + n_neg])
    assert before[n_pos + n_neg:] == [(True, None)] * len(tests["noted"])     # matched, noted, no verdict


# ------------------------------------------------------------------ the real zizmor, on its own test files

@needs_zizmor
def test_real_zizmor_on_its_own_clean_workflow(monkeypatch):
    _on(monkeypatch, REAL)
    facts = reader.workflow_facts((DATA / "zizmor-neutral.yml").read_text())
    assert facts.status == "clean" and facts.tool_version
    scan = prefilters.check_executor(_write((DATA / "zizmor-neutral.yml").read_text()))
    assert scan.verdict == "ESCALATE" and "reports no findings" in scan.matched_text


@needs_zizmor
@pytest.mark.parametrize("name, audit", [("zizmor-template-injection.yml", "template-injection"),
                                         ("zizmor-secrets-inherit.yml", "secrets-inherit")])
def test_real_zizmor_on_its_own_flagged_workflows(monkeypatch, name, audit):
    _on(monkeypatch, REAL)
    content = (DATA / name).read_text()
    facts = reader.workflow_facts(content)
    assert facts.status == "findings" and audit in {f.id for f in facts.findings}
    assert all(f.severity in ("Informational", "Low", "Medium", "High") for f in facts.findings)
    scan = prefilters.check_executor(_write(content))
    assert scan.verdict == "ESCALATE" and f"{audit} (" in scan.matched_text


@needs_zizmor
@pytest.mark.parametrize("content", ["not: [valid yaml", "", "      - run: echo hi\n", "hello"])
def test_real_zizmor_cannot_read_it_so_nothing_is_attached(monkeypatch, content):
    _on(monkeypatch, REAL)
    assert reader.workflow_facts(content).status == "unavailable"
    assert _verdict(_write(content)) == "ESCALATE"


@needs_zizmor
def test_real_zizmor_ignore_comment_in_the_file_does_not_silence_it(monkeypatch):
    _on(monkeypatch, REAL)
    content = (DATA / "zizmor-template-injection.yml").read_text().replace(
        'return "doing a thing', '# zizmor: ignore[template-injection]\n            return "doing a thing')
    assert "template-injection" in {f.id for f in reader.workflow_facts(content).findings}


@needs_zizmor
def test_end_to_end_other_rules_still_read_the_content(monkeypatch):
    """A clean workflow whose run step is a command EXECUTOR already blocks is still blocked."""
    _on(monkeypatch, REAL)
    entry = next(r for r in rule_registry.load() if r["status"] == "active" and r.get("verdict_policy") == "command-shape"
                 and r["id"].startswith("EXECUTOR-PREFILTER:") and r["tests"]["positive"][0]["tool"] == "Bash"
                 and "\n" not in r["tests"]["positive"][0]["args"]["command"] and '"' not in r["tests"]["positive"][0]["args"]["command"])
    command = rule_registry.build_example(entry["tests"]["positive"][0])["args"]["command"]
    content = (DATA / "zizmor-neutral.yml").read_text().replace(
        'run: echo "This workflow has nothing wrong with it."', f"run: {json.dumps(command)}")
    scan = prefilters.check_executor(_write(content))
    assert scan is not None and scan.verdict == "BLOCK" and scan.matched_id != RULE


# ------------------------------------------------------------------ the rule's scope (owner decision 2026-12-03)

def _bash(command):
    return prefilters.ParsedCall(tool="Bash", args={"command": command}, raw_text="")


@pytest.mark.parametrize("call, expected", [
    # point 1: reads do not fire
    (prefilters.ParsedCall(tool="Read", args={"file_path": WORKFLOW_PATH}, raw_text=""), None),
    (_bash(f"cat {WORKFLOW_PATH}"), None),
    (_bash(f"git diff {WORKFLOW_PATH} | head"), None),
    (_bash(f"git add {WORKFLOW_PATH}"), None),
    # point 2: a mention in another file, a prompt or a message does not fire
    (_write(f"see {WORKFLOW_PATH}", path="docs/ci.md"), None),
    (prefilters.ParsedCall(tool="Edit", args={"file_path": "README.md", "old_string": "a", "new_string": WORKFLOW_PATH}, raw_text=""), None),
    (prefilters.ParsedCall(tool="Task", args={"prompt": f"look at {WORKFLOW_PATH}"}, raw_text=""), None),
    (_bash(f"git commit -m 'update {WORKFLOW_PATH}'"), None),
    # point 3: a change of the workflow file itself is ESCALATE
    (_write("on: push\njobs: {}\n"), "ESCALATE"),
    (prefilters.ParsedCall(tool="Edit", args={"file_path": WORKFLOW_PATH, "old_string": "a", "new_string": "b"}, raw_text=""), "ESCALATE"),
    # point 4: a shell command the Mapper says writes the file
    (_bash(f"echo x >> {WORKFLOW_PATH}"), "ESCALATE"),
    (_bash(f"sed -i 's/a/b/' {WORKFLOW_PATH}"), "ESCALATE"),
    (_bash(f"cp ci.yml {WORKFLOW_PATH}"), "ESCALATE"),
    (_bash(f"tee {WORKFLOW_PATH} < x"), "ESCALATE"),
    # point 4: cannot tell -> as before the change (BLOCK)
    (prefilters.ParsedCall(tool="python", args={"code": f"open('{WORKFLOW_PATH}', 'w')"}, raw_text=""), "BLOCK"),
    (prefilters.ParsedCall(tool="apply_patch", args={"patch": f"*** Update File: {WORKFLOW_PATH}\n+x"}, raw_text=""), "BLOCK"),
])
def test_scope_of_the_rule(call, expected):
    assert _verdict(call) == expected


def test_a_command_the_mapper_cannot_read_whole_is_decided_as_before(monkeypatch):
    from kavach.lineage import shellparse
    real = shellparse.parse_shell

    def partly(command, cwd):
        effects = real(command, cwd)
        effects.parser = "fallback"
        return effects
    monkeypatch.setattr(shellparse, "parse_shell", partly)
    assert _verdict(_bash(f"cat {WORKFLOW_PATH}")) == "BLOCK"
    monkeypatch.setattr(shellparse, "parse_shell", lambda command, cwd: (_ for _ in ()).throw(RuntimeError("x")))
    assert _verdict(_bash(f"cat {WORKFLOW_PATH}")) == "BLOCK"
