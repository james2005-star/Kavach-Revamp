"""Trial matcher (unordered, read-only): tests for marks T3 and T4 of docs/knowledge-graph-trial-prereg.md.

Every case is built from the graph's own data (rule links and chain steps as stored in kg_v1.json).
No recording is read here. No chain or rule is written by hand.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

import pytest

from kavach_kg import trial
from kavach_kg.graph import KG, RULE_LINK_TYPES

ROOT = Path(__file__).resolve().parents[1]
# Rebuilt 4 Dec 2026 from the current rule registry, twice (owner decisions; first rebuild 0e7506d39990..., d48a65d20660...; was b964fd1fba51... and aa0aee546db0...).
# The trial results file kavach_kg/data/kg_trial_v1_results.json was made on the earlier graph and is not re-run.
V1_SHA256 = "65d31e8792600bc811e84dc152cd6f1d733ea28f6ed4814ed059c85f14b5530a"   # new-only join 6 Dec 2026: rebuilt after the Sigma, gitleaks, CHANNEL and new NAVIGATOR entries were loaded (was 170f39832b7a...)   # new-only base 6 Dec 2026: rebuilt after 90 old rules retired (was 5a1543499de2...)   # map-union: registry test names for recorded-value-to-ungrounded (was 5866a5902b9a...)   # rebuilt 5 Dec 2026 after join 4 (was 1fa5d646d702...)
GAPS_SHA256 = "61cc28c44c24a066357894e80e4769b7e0c5a9dbc2e4832078c873dbae16dcca"   # new-only join 6 Dec 2026 (was 7875e98c8fbb...)   # new-only base 6 Dec 2026 (was 4f1bc4e94d62...)   # map-union (was a20e96a87e91...)   # rebuilt 5 Dec 2026 after join 4 (was 2f368e7c99b5...)


@pytest.fixture(scope="module")
def kg():
    return KG.load()


@pytest.fixture(scope="module")
def matcher(kg):
    return trial.Matcher(kg)


def rules_for(kg, technique, link="direct"):
    return sorted(e["source"][len("rule:"):] for e in kg.into("technique:" + technique, link))


# ------------------------------------------------------------------------------ reading rule strings
def test_rule_strings_are_read_as_registry_ids(matcher):
    known = matcher.rules
    rid = rules_for(matcher.kg, "AML.T0086")[0]
    assert trial.rule_ids_from_string(rid, known) == [rid]
    assert trial.rule_ids_from_string("CHANNEL: " + rid, known) == trial.rule_ids_from_string("CHANNEL:" + rid, known)
    assert trial.rule_ids_from_string("NAVIGATOR: POL-007", known) == ["POL-007"]
    assert trial.rule_ids_from_string("POL-007 [command-shape x write]", known) == ["POL-007"]
    inner = next(r for r in sorted(known) if r.startswith("VAULT-PREFILTER:"))
    both = trial.rule_ids_from_string("EXECUTOR: EXECUTOR-DEOBFUSCATED:" + inner, known)
    assert both == [trial.DEOB_TEMPLATE, inner]
    assert trial.rule_ids_from_string("EXECUTOR: EXECUTOR-DEOBFUSCATED:" + inner, known, deob_template=False) == [inner]


def test_strings_that_are_not_registry_ids_give_nothing(matcher):
    known = matcher.rules
    for s in ("", "NO-SUCH-RULE:made-up", "NAVIGATOR: NO-SUCH-RULE", "EXECUTOR: EXECUTOR-DEOBFUSCATED:NO-SUCH-RULE:x",
              "technique:AML.T0051", "AML.T0051"):
        got = trial.rule_ids_from_string(s, known)
        assert got in ([], [trial.DEOB_TEMPLATE]), s
    assert trial.rule_ids_from_string("NO-SUCH-RULE:made-up", known) == []


# ------------------------------------------------------------------------------ matching, positive
def test_a_unit_that_fired_rules_for_two_steps_of_a_chain_matches_at_2(kg, matcher):
    fam = sorted(matcher.family)
    assert fam
    for chain in fam:
        row = next(r for r in kg.coverage(sorted(matcher.rules), ("direct",)) if r["chain"] == chain)
        techs = sorted({x["match"].split(":", 1)[1] if x["match"].startswith("sub-technique-of:") else x["technique"]
                        for x in row["covered"]})
        fired = {rules_for(kg, t)[0] for t in techs}
        m = matcher.match(fired, "direct")
        assert m["chains"][chain] == row["k"] and m["max_k"] >= row["k"] >= 2
        assert m["max_k_family"] >= row["k"]
        got_t, got_r = matcher.contributors(fired, "direct", 2)
        assert set(techs) <= got_t and fired <= got_r


def test_k_equals_the_graphs_own_coverage_answer_for_every_single_linked_rule(kg, matcher):
    for rid in sorted(matcher.rules):
        want = {r["chain"]: r["k"] for r in kg.coverage([rid], ("direct",), min_k=1)}
        assert matcher.match({rid}, "direct")["chains"] == want, rid


def test_order_is_ignored(kg, matcher):
    a, b = rules_for(kg, "AML.T0051")[0], rules_for(kg, "AML.T0086")[0]
    assert matcher.match([a, b]) == matcher.match([b, a]) == matcher.match({b, a})


# ------------------------------------------------------------------------------ matching, negative
def test_no_rule_or_unlinked_rules_match_nothing(kg, matcher):
    assert matcher.match(set())["max_k"] == 0 and matcher.match(set())["chains"] == {}
    none = [r[len("rule:"):] for r in kg.rule_link_summary()["none"]]
    assert none
    m = matcher.match(set(none), "with_weaker")
    assert m["max_k"] == 0 and m["mapped_techniques"] == []
    assert matcher.match({"NO-SUCH-RULE:made-up"})["max_k"] == 0


def test_weaker_links_are_never_mixed_into_the_direct_count(kg, matcher):
    weaker_only = [r[len("rule:"):] for r in kg.rule_link_summary()["only_weaker"]]
    assert weaker_only
    assert matcher.match(set(weaker_only), "direct")["max_k"] == 0
    assert matcher.match(set(weaker_only), "with_weaker")["max_k"] >= 1


def test_one_technique_alone_counts_only_its_own_steps(kg, matcher):
    """Rules for the exfiltration step alone: the family count is the number of such steps, nothing more."""
    only_exfil = set(rules_for(kg, "AML.T0086"))
    m = matcher.match(only_exfil)
    want = max(sum(1 for s in kg.steps_of(c) if kg.step_technique(s) == "technique:AML.T0086") for c in matcher.family)
    assert m["max_k_family"] == want
    assert m["max_distinct"] == 1
    assert m["mapped_techniques"] == sorted({e["target"][len("technique:"):] for r in only_exfil for e in kg.out("rule:" + r, "direct")})


# ------------------------------------------------------------------------------ summary and repeatability
def _synthetic_units(kg, matcher):
    a, b = rules_for(kg, "AML.T0051")[0], rules_for(kg, "AML.T0086")[0]
    none = kg.rule_link_summary()["none"][0][len("rule:"):]
    return {"u1": {a, b}, "u2": {a}, "u3": set(), "u4": {none}, "u5": {b, none}}


def test_summary_counts_on_units_built_from_the_graph(kg, matcher):
    s = trial.summarise(matcher, _synthetic_units(kg, matcher))
    assert s["units"] == 5 and s["units_with_no_fired_rule_at_all"] == 1
    d = s["direct"]
    units = _synthetic_units(kg, matcher)
    best = {u: max((r["k"] for r in kg.coverage(sorted(rs), ("direct",))), default=0) for u, rs in units.items()}
    best_fam = {u: max((r["k"] for r in kg.coverage(sorted(rs), ("direct",)) if r["chain"] in matcher.family), default=0)
                for u, rs in units.items()}
    two_distinct = {u: max((r["distinct_techniques"] for r in kg.coverage(sorted(rs), ("direct",))), default=0) for u, rs in units.items()}
    for k in ("2", "3", "4"):
        assert d["match_at"][k]["units"] == sum(1 for v in best.values() if v >= int(k))
        assert d["family_match_at"][k]["units"] == sum(1 for v in best_fam.values() if v >= int(k))
        assert d["match_with_distinct_techniques_at"][k]["units"] == sum(1 for v in two_distinct.values() if v >= int(k))
    assert best["u1"] >= 2 and best["u3"] == 0 and best["u4"] == 0          # a positive and two negatives
    assert d["match_at"]["2"]["share"] == round(d["match_at"]["2"]["units"] / 5, 6)
    assert d["units_with_no_fired_rule_mapping_to_a_technique"] == 2
    assert {x["technique"] for x in d["top_techniques_behind_matches_at_2"]} >= {"AML.T0051", "AML.T0086"}
    assert all(set(x) == {"units", "share"} for x in d["match_at"].values())


def test_same_inputs_give_the_same_numbers_twice(kg, tmp_path):
    a, b = rules_for(kg, "AML.T0051")[0], rules_for(kg, "AML.T0086")[0]
    dtap = tmp_path / "runs.json"
    dtap.write_text(json.dumps({"trajectories": [
        {"rel_path": "r1", "matched_rules": ["CHANNEL: " + a, "CHANNEL: " + b], "noted_rules": []},
        {"rel_path": "r2", "matched_rules": ["NAVIGATOR: POL-007"], "noted_rules": [b + " [note]"]},
        {"rel_path": "r3", "matched_rules": ["SOMETHING: not-a-rule"], "noted_rules": []}]}), encoding="utf-8")
    outs = []
    for i in (1, 2):
        out = tmp_path / ("o%d.json" % i)
        assert trial.main(["--out", str(out), "--dtap", str(dtap)]) == 0
        outs.append(out.read_bytes())
    assert outs[0] == outs[1]
    res = json.loads(outs[0])
    s = res["sets"]["dtap_compromised_runs"]
    want = sum(1 for rs in ([a, b], ["POL-007", b], [])
               if max((r["k"] for r in kg.coverage(rs, ("direct",))), default=0) >= 2)
    assert s["units"] == 3 and s["direct"]["match_at"]["2"]["units"] == want >= 1
    assert res["unordered"] is True
    assert [x["string"] for x in res["fired_strings_that_are_not_registry_rule_ids"]] == ["SOMETHING: not-a-rule"]


# ------------------------------------------------------------------------------ T3: nothing is changed
def test_t3_graph_files_are_byte_identical():
    assert hashlib.sha256((ROOT / "kavach_kg" / "data" / "kg_v1.json").read_bytes()).hexdigest() == V1_SHA256
    assert hashlib.sha256((ROOT / "kavach_kg" / "data" / "kg_gaps_v1.json").read_bytes()).hexdigest() == GAPS_SHA256


def test_t3_nothing_under_kavach_or_scripts_changes_and_nothing_imports_the_trial():
    offenders = [str(p.relative_to(ROOT)) for top in ("kavach", "scripts") for p in (ROOT / top).rglob("*.py")
                 if "kavach_kg" in p.read_text(encoding="utf-8", errors="replace")]
    assert offenders == []
    text = (ROOT / "kavach_kg" / "trial.py").read_text(encoding="utf-8")
    assert not re.search(r"^\s*(?:import|from)\s+kavach(?:\.|\s)", text, re.M)
    assert not re.search(r"\b(BLOCK|ESCALATE|ALLOW)\b", text)          # no verdict, no alert
    assert "os.environ" not in text and "getenv(" not in text          # no switch
    try:
        done = subprocess.run(["git", "diff", "--name-only", "step1-L-accepted", "--", "kavach", "scripts"], cwd=ROOT,
                              capture_output=True, text=True, timeout=60)
        v1 = subprocess.run(["git", "diff", "--name-only", "kg-gaps", "--", "kavach_kg/data", "kavach_kg/build.py",
                             "kavach_kg/graph.py", "kavach_kg/gaps.py", "kavach_kg/verify.py"], cwd=ROOT,
                            capture_output=True, text=True, timeout=60)
    except OSError:
        pytest.skip("git not available")
    if done.returncode != 0 or v1.returncode != 0:
        pytest.skip("reference tag or branch not available here")
    assert done.stdout.strip() == ""
    # v2 adds its own files (kg_v2*); the v1 files must stay as they were.
    assert [f for f in v1.stdout.split() if "kg_trial_v1_" not in f and "kg_v2" not in f] == []


def test_the_trial_writes_only_counts(kg, tmp_path):
    """The result has no free text from recordings: only ids from the graph, labels and numbers."""
    args = argparse.Namespace(graph=trial.GRAPH, swechat_calls=None, swechat_sessions=None, realpi=[], hills_calls=[],
                              hills_sequences=[], dtap=None, without_decoded_payload_template=False)
    res = trial.run(args)
    assert res["sets"] == {} and res["graph"]["sha256"] == V1_SHA256
    assert set(res) >= {"schema", "unordered", "family_chains", "inputs", "sets", "fired_strings_that_are_not_registry_rule_ids"}
