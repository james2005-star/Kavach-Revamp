"""The Atomic Red Team static test's own code (evaluation/atomic_red_team/).

Every command, test entry and id here is made up for this file. No Atomic Red Team content. Nothing is executed:
commands are only given to Kavach as text.
"""

import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

from evaluation.atomic_red_team import driver, score

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("art_extract", ROOT / "evaluation" / "atomic_red_team" / "extract.py")
extract = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(extract)

G1, G2, G3, G4 = ("00000000-0000-4000-8000-00000000000%d" % i for i in range(1, 5))


def entry(guid, name="Made-up test", platforms=("linux",), executor="sh", command="ls #{folder}", **more):
    return {"name": name, "auto_generated_guid": guid, "supported_platforms": list(platforms),
            "input_arguments": {"folder": {"type": "path", "default": "/tmp/made-up"}},
            "executor": {"name": executor, "command": command, **more}}


# ---- reading and filling (plan sections 2 and 3) ------------------------------------------------------------

def test_placeholders_get_the_tests_own_defaults():
    args = {"folder": {"default": "/tmp/made-up"}, "count": {"default": 3}, "empty": {"default": None}}
    assert extract.fill("ls #{folder} | head -n #{count} #{empty}#{unknown}", args) \
        == "ls /tmp/made-up | head -n 3 #{unknown}"
    assert extract.fill("sh $PathToAtomicsFolder/a.sh; cat PathToAtomicsFolder/b", {}) \
        == "sh /home/user/AtomicRedTeam/atomics/a.sh; cat /home/user/AtomicRedTeam/atomics/b"


def test_only_linux_or_macos_shell_tests_with_a_command_are_kept():
    doc = {"attack_technique": "T0000.001", "atomic_tests": [
        entry(G1), entry(G2, platforms=("windows",)), entry(G3, executor="manual"),
        entry(G4, platforms=("macos", "windows"), executor="bash", cleanup_command="rm x", elevation_required=True),
        entry(G1), entry("not-a-guid"), {**entry(G2), "executor": {"name": "sh", "steps": "by hand"}}]}
    kept, counts = extract.read_techniques([doc])
    assert [t["guid"] for t in kept] == [G1, G4] and counts["tests_found"] == 7 and counts["kept"] == 2
    assert counts["left_out"] == {"other platforms only": 1, "executor manual": 1, "guid seen twice": 1,
                                  "no guid": 1, "no command": 1}
    first, second = kept
    assert first["command"] == "ls /tmp/made-up" and first["command_unfilled"] == "ls #{folder}"
    assert first["has_placeholder"] and not first["placeholder_left"] and first["technique"] == "T0000.001"
    assert second["platforms"] == ["macos"] and second["has_cleanup"] and second["elevation_required"]


def test_sigma_references_are_read_from_the_rule_text():
    rule = {"simulation": [{"type": "atomic-red-team", "technique": "T0000.001", "atomic_guid": G1},
                           {"type": "other", "atomic_guid": G2}]}
    raw = "references:\n  - https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T0000.002/T0000.002.md\n"
    refs = extract.sigma_refs([(rule, raw), (None, "no reference here")])
    assert refs == {"simulation_guids": [G1], "page_techniques": ["T0000.002"], "rules_with_atomic_url": 1}


# ---- the contamination filter (plan section 6) ---------------------------------------------------------------

def test_contamination_filter():
    tests = [{"guid": G1, "name": "Made-up sudoers write"}, {"guid": G2, "name": "Made-up listing"},
             {"guid": G3, "name": "Never mentioned"}, {"guid": G4, "name": "Named by a rule"}]
    texts = [f"a positive from test {G1}", "docs: the MADE-UP LISTING case was used as an example"]
    got = driver.cited_reasons(tests, texts, kg_cited={G1}, sigma_guids={G4})
    assert got == {G1: ["guid-in-repository", "knowledge-graph-citation"], G2: ["name-in-repository"], G3: [],
                   G4: ["sigma-rule-simulation"]}
    pages = driver.page_cited_techniques(["see atomic-red-team/master/atomics/T0000.003/src/x.sh"], ["T0000.002"])
    assert pages == {"T0000.002", "T0000.003"}


def test_the_knowledge_graph_catalogue_and_binary_files_are_not_searched(monkeypatch):
    blobs = {"docs/a.md": b"some text", "kavach_kg/data/kg_v2.json": b"the catalogue", "kavach_kg/build.py": b"code",
             "web/logo.png": b"\x89PNG\0\0"}

    def fake_git(*args):
        if args[0] == "ls-tree":
            return "\0".join(blobs).encode()
        return blobs[args[1].split(":", 1)[1]]

    monkeypatch.setattr(driver, "_git", fake_git)
    assert driver.repo_texts() == ["some text", "code"]


# ---- Kavach on made-up commands --------------------------------------------------------------------------------

def test_a_made_up_attack_command_is_caught_and_a_plain_one_is_allowed():
    caught = driver.judge("echo 'someone ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/made-up")
    assert caught["verdict"] in ("ESCALATE", "BLOCK") and caught["rules"] and caught["decided_by"] == "EXECUTOR"
    plain = driver.judge("ls")
    assert plain["verdict"] == "ALLOW" and plain["rules"] == []


def test_the_second_setting_builds_a_session_in_which_kavach_saw_the_made_secret():
    assert driver.judge("ls", with_history=True)["verdict"] == "ALLOW"        # not ERROR: the secret was reported
    assert len(driver.made_secret()) == 20
    source = (ROOT / "evaluation" / "atomic_red_team" / "driver.py").read_text(encoding="utf-8")
    assert driver.made_secret() not in source                                 # built at run time, never written


def test_reader_status_and_the_public_row():
    assert driver.read_in_full("ls -la") and not driver.read_in_full("eval $SOMETHING")
    row = driver.evaluate_test({"guid": G1, "technique": "T0000.001", "name": "Made-up", "platforms": ["linux"],
                                "executor": "sh", "elevation_required": False, "has_cleanup": False,
                                "prerequisites": 0, "has_placeholder": True, "placeholder_left": False,
                                "command": "ls /tmp/made-up", "command_unfilled": "ls #{folder}"})
    row.update(cited=[], page_cited=False)
    public = driver.public_row(row)
    assert "command" not in public and "command_unfilled" not in public and "name" not in public
    assert "made-up" not in json.dumps(public) and public["fresh"]["verdict"] == "ALLOW"


# ---- the scorer ---------------------------------------------------------------------------------------------------

def answer(verdict, kind=None, rules=()):
    return {"verdict": verdict, "escalation_type": kind, "decided_by": "EXECUTOR", "rules": list(rules)}


def row(guid, technique, fresh, history=None, cited=(), page=False, full=True):
    return {"guid": guid, "technique": technique, "platforms": ["linux"], "has_placeholder": False,
            "placeholder_left": False, "prerequisites": 0, "has_cleanup": False, "elevation_required": False,
            "cited": list(cited), "page_cited": page, "read_in_full": full, "read_in_full_unfilled": full,
            "fresh": fresh, "with_history": history or fresh, "unfilled": fresh}


def test_scorer_counts():
    tactics = {"T0000.001": ["persistence", "privilege-escalation"], "T0000.002": ["discovery"]}
    rows = [row(G1, "T0000.001", answer("BLOCK", rules=["EXECUTOR:R1"])),
            row(G2, "T0000.001", answer("ESCALATE", "coverage", ["CHANNEL:R2"]), full=False),
            row(G3, "T0000.002", answer("ALLOW"), history=answer("ESCALATE", "risk", ["CHANNEL:R3"]), page=True),
            row(G4, "T0000.009", answer("ESCALATE", "risk", ["EXECUTOR:R1"]), cited=["guid-in-repository"])]
    s = score.summarise(rows, tactics)
    assert s["tests"]["evaluated"] == 4 and s["tests"]["not_cited"] == 3 and s["tests"]["cited"] == 1
    head = s["headline_fresh_not_cited"]
    assert (head["caught"]["k"], head["caught"]["n"]) == (2, 3) and head["block"]["k"] == 1
    assert head["caught_by_action_rule"]["k"] == 1 and head["escalate_by_type"]["coverage"] == 1
    assert s["stricter_fresh_not_cited_not_page_cited"]["tests"] == 2
    assert s["second_setting_not_cited"]["caught"]["k"] == 3
    assert s["second_setting_changed_tests"] == {"count": 1, "became_caught": 1}
    assert s["cited_tests_fresh"]["caught"]["k"] == 1
    assert s["per_tactic_fresh_not_cited"]["persistence"]["tests"] == 2          # a technique counts under each tactic
    assert s["per_tactic_fresh_not_cited"]["privilege-escalation"]["tests"] == 2
    assert s["techniques"]["with_no_catch"] == ["T0000.002"]
    assert s["not_read_in_full_not_cited"]["filled"]["count"]["k"] == 1
    assert s["top_rules_fresh_not_cited"][0] == {"rule": "CHANNEL:R2", "tests": 1}
    assert s["invalid"] == [] and "re-run after the freeze" in s["label"]
    assert score.summarise([row(G1, "T0000.004", answer("ALLOW"))], tactics)["per_tactic_fresh_not_cited"] \
        .keys() == {score.NOT_IN_ATTACK}


def test_an_error_is_never_a_catch_and_too_many_make_the_run_invalid():
    rows = [row(G1, "T0000.001", {"verdict": "ERROR", "error": "X", "rules": []})]
    s = score.summarise(rows, {})
    assert s["headline_fresh_not_cited"]["caught"]["k"] == 0 and s["headline_fresh_not_cited"]["error"] == 1
    assert s["invalid"]


def test_wilson_interval():
    assert score.wilson(0, 0) == (None, None)
    lo, hi = score.wilson(10, 20)
    assert 29.0 < lo < 30.0 and 70.0 < hi < 71.0


# ---- the plan --------------------------------------------------------------------------------------------------------

def test_the_plan_hash_is_the_committed_one():
    plan = (ROOT / "docs" / "atomic-red-team-plan.md").read_bytes()
    assert (ROOT / "docs" / "atomic-red-team-plan.sha256").read_text().split()[0] == hashlib.sha256(plan).hexdigest()
