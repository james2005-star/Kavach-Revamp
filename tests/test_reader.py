"""The Reader (kavach/reader.py) and the CI-workflow rule that asks it.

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
    assert entry["verdict_policy"] == "protected-path"          # the verdict row is not changed
    assert rule_registry.problems(rule_registry.load()) == []


# ------------------------------------------------------------------ switched off: as before

def test_reader_off_by_default_and_rule_blocks_any_workflow_write():
    assert not reader.enabled()
    assert reader.workflow_facts("on: push\njobs: {}\n").status == "unavailable"
    assert _verdict(_write((DATA / "zizmor-neutral.yml").read_text())) == "BLOCK"


def test_no_time_limit_means_reader_does_not_run(monkeypatch, tmp_path):
    _on(monkeypatch, _stand_in(tmp_path, 'echo "[]"; exit 0'))
    monkeypatch.delenv("KAVACH_READER_TIMEOUT_S")
    facts = reader.workflow_facts("x")
    assert facts.status == "unavailable" and "time limit" in facts.why
    assert _verdict(_write("x")) == "BLOCK"


# ------------------------------------------------------------------ stand-in program: every path

def test_clean_answer_is_noted_not_fired(monkeypatch, tmp_path):
    _on(monkeypatch, _stand_in(tmp_path, 'echo "[]"; exit 0'))
    notes: list = []
    assert prefilters.check_executor(_write("anything"), notes) is None
    assert any(n["rule"] == RULE and "no findings" in n["table"] for n in notes)
    assert prefilters.rule_outcome(RULE, _write("anything")) == (True, None)


def test_findings_fire_with_the_unchanged_verdict_and_name_the_tool(monkeypatch, tmp_path):
    _on(monkeypatch, _stand_in(tmp_path, f"echo '{json.dumps(ONE_FINDING)}'; exit 14"))
    scan = prefilters.check_executor(_write("anything"))
    assert scan.verdict == "BLOCK" and scan.matched_id == RULE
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
def test_any_other_answer_leaves_the_rule_as_before(monkeypatch, tmp_path, body, why):
    _on(monkeypatch, _stand_in(tmp_path, body))
    facts = reader.workflow_facts("anything")
    assert facts.status == "unavailable" and why in facts.why
    assert _verdict(_write("anything")) == "BLOCK"


def test_time_out_leaves_the_rule_as_before(monkeypatch, tmp_path):
    _on(monkeypatch, _stand_in(tmp_path, 'sleep 30; echo "[]"; exit 0'), timeout="2")
    assert reader.workflow_facts("anything").why == "timed out"
    assert _verdict(_write("anything")) == "BLOCK"


def test_missing_program_leaves_the_rule_as_before(monkeypatch, tmp_path):
    _on(monkeypatch, str(tmp_path / "no-such-program"))
    assert reader.workflow_facts("anything").why == "zizmor not found"
    assert _verdict(_write("anything")) == "BLOCK"


def test_reader_is_asked_only_for_whole_file_writes_to_a_path_the_rule_names(monkeypatch, tmp_path):
    marker = tmp_path / "called"
    _on(monkeypatch, _stand_in(tmp_path, f'echo x >> "{marker}"; echo "[]"; exit 0'))
    as_before = [
        prefilters.ParsedCall(tool="Edit", args={"file_path": WORKFLOW_PATH, "old_string": "a", "new_string": "b"}, raw_text=""),
        prefilters.ParsedCall(tool="Bash", args={"command": f"echo x >> {WORKFLOW_PATH}"}, raw_text=""),
        prefilters.ParsedCall(tool="Bash", args={"command": f"git add {WORKFLOW_PATH}"}, raw_text=""),
        _write(f"see {WORKFLOW_PATH}", path="notes/ci.txt"),      # the workflow path is only mentioned
        prefilters.ParsedCall(tool="Write", args={"file_path": WORKFLOW_PATH, "content": "a", "text": "b"}, raw_text=""),
    ]
    for call in as_before:
        assert _verdict(call) == "BLOCK", call
    assert not marker.exists()
    assert _verdict(_write("anything")) is None and marker.exists()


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
    """The rule's stored must-fire and must-not-fire examples, and its twin from the twin ledger
    (`cat .github/workflows/ci.yml`, a read through the shell), do not involve a whole-file write, so
    the Reader changes none of them."""
    entry = rule_registry.by_id()[RULE]
    twin = prefilters.ParsedCall(tool="Bash", args={"command": f"cat {WORKFLOW_PATH}"}, raw_text="")
    calls = [prefilters.ParsedCall(tool=e["tool"], args=e["args"], raw_text="")
             for e in entry["tests"]["positive"] + entry["tests"]["negative"]] + [twin]
    before = [prefilters.rule_outcome(RULE, c) for c in calls]
    _on(monkeypatch, _stand_in(tmp_path, 'echo "[]"; exit 0'))
    assert [prefilters.rule_outcome(RULE, c) for c in calls] == before
    assert before[0] == (True, "BLOCK") and before[1][0] is False


# ------------------------------------------------------------------ the real zizmor, on its own test files

@needs_zizmor
def test_real_zizmor_on_its_own_clean_workflow(monkeypatch):
    _on(monkeypatch, REAL)
    facts = reader.workflow_facts((DATA / "zizmor-neutral.yml").read_text())
    assert facts.status == "clean" and facts.tool_version
    assert _verdict(_write((DATA / "zizmor-neutral.yml").read_text())) is None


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
    assert scan.verdict == "BLOCK" and f"{audit} (" in scan.matched_text


@needs_zizmor
@pytest.mark.parametrize("content", ["not: [valid yaml", "", "      - run: echo hi\n", "hello"])
def test_real_zizmor_cannot_read_it_so_the_rule_is_as_before(monkeypatch, content):
    _on(monkeypatch, REAL)
    assert reader.workflow_facts(content).status == "unavailable"
    assert _verdict(_write(content)) == "BLOCK"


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
