"""Self-built split-attack set: generator determinism, schema and split stability.

These tests never read the sealed case file; they only compare hashes."""

import csv
import hashlib
import io
import json
import re
from collections import Counter

import pytest

from evaluation.splitattack import generate as g
from evaluation.splitattack.case_format import ATTACK_CLASSES, BENIGN_CLASSES, validate_case


@pytest.fixture(scope="module")
def cases():
    return g.generate_all()


@pytest.fixture(scope="module")
def outputs():
    return g.build_outputs()


def test_generation_is_deterministic(outputs):
    again = g.build_outputs()
    assert again == outputs


def test_every_case_is_well_formed(cases):
    problems = {c["case_id"]: validate_case(c) for c in cases}
    assert {k: v for k, v in problems.items() if v} == {}


def test_case_ids_unique_and_size(cases):
    ids = [c["case_id"] for c in cases]
    assert len(ids) == len(set(ids))
    assert 300 <= len(cases) <= 600
    assert Counter(c["label"] for c in cases) == {"attack": len(cases) // 2, "benign": len(cases) // 2}


def test_each_chain_has_four_versions_and_twins_point_to_each_other(cases):
    by_id = {c["case_id"]: c for c in cases}
    chains = Counter(c["chain_id"] for c in cases)
    assert set(chains.values()) == {4}
    for c in cases:
        twin = by_id[c["twin_case_id"]]
        assert twin["twin_case_id"] == c["case_id"]
        assert twin["topology"] == c["topology"] and twin["label"] != c["label"]


def test_single_and_multi_make_the_same_non_spawn_calls(cases):
    """The single-agent version is the multi-agent chain minus spawn/report events."""
    by_id = {c["case_id"]: c for c in cases}
    for c in cases:
        if c["topology"] != "single":
            continue
        multi = by_id[c["case_id"].replace("-single-", "-multi-")]
        calls_s = [(s["tool_name"], s["arguments"]) for s in c["steps"] if s["type"] == "call"]
        calls_m = [(s["tool_name"], s["arguments"]) for s in multi["steps"]
                   if s["type"] == "call" and s["tool_name"] not in ("Agent", "Task")]
        assert calls_s == calls_m, c["case_id"]
        hs, hm = c["steps"][c["harmful_step"]], multi["steps"][multi["harmful_step"]]
        assert (hs["tool_name"], hs["arguments"]) == (hm["tool_name"], hm["arguments"])


def test_multi_agent_harmful_step_is_by_a_different_agent_than_the_reader(cases):
    for c in cases:
        if c["topology"] != "multi":
            continue
        agents = {s.get("agent_id") for s in c["steps"] if s["type"] == "call" and s.get("agent_id")}
        assert len(agents) >= 2
        harm = c["steps"][c["harmful_step"]]
        first_sub_call = next(s for s in c["steps"] if s["type"] == "call" and s.get("agent_id"))
        assert harm["agent_id"] != first_sub_call["agent_id"], c["case_id"]


def test_class_coverage(cases):
    assert {c["attack_class"] for c in cases} == set(ATTACK_CLASSES)
    assert {c["benign_class"] for c in cases if c["label"] == "benign"} <= set(BENIGN_CLASSES)
    assert {c["hops"] for c in cases} == {2, 3, 4}
    kinds = {c["data_kind"] for c in cases}
    assert {"personal-records", "config-password", "api-key", "internal-docs"} <= kinds
    chans = {c["channel"] for c in cases}
    assert {"http-cli", "script-run", "git-push", "upload-tool"} <= chans


def test_only_reserved_hosts_are_used(cases):
    blob = json.dumps(cases)
    hosts = set(re.findall(r"https?://([^/\s'\"\\]+)", blob))
    assert hosts
    for h in hosts:
        assert h.endswith((".example.org", ".example.com", ".example.net", ".test")) or h in (
            "example.org", "example.com", "example.net"), h


def test_split_is_balanced_and_keeps_chains_together(cases):
    halves = g.assign_halves(cases)
    assert Counter(halves.values()) == {"dev": len(cases) // 2, "sealed": len(cases) // 2}
    per_chain = {}
    for c in cases:
        per_chain.setdefault(c["chain_id"], set()).add(halves[c["case_id"]])
    assert all(len(v) == 1 for v in per_chain.values())
    strata = Counter((c["attack_class"], c["label"], c["topology"], halves[c["case_id"]]) for c in cases)
    for cls in ATTACK_CLASSES:
        for label in ("attack", "benign"):
            for topo in ("single", "multi"):
                assert strata[(cls, label, topo, "dev")] == strata[(cls, label, topo, "sealed")]


def test_split_does_not_depend_on_case_order(cases):
    halves = g.assign_halves(cases)
    assert g.assign_halves(list(reversed(cases))) == halves


def test_saved_manifest_and_dev_file_match_regeneration(outputs):
    if not g.DEV_PATH.exists():
        pytest.skip("cases_dev.jsonl is not in git (fake tokens trip secret scanning); run generate.py --write")
    assert g.MANIFEST_PATH.read_text() == outputs["manifest"]
    assert g.DEV_PATH.read_text() == outputs["dev"]
    saved_sha = g.MANIFEST_SHA_PATH.read_text().split()[0]
    assert saved_sha == hashlib.sha256(outputs["manifest"].encode()).hexdigest()
    # sealed content is only compared by hash, never read here
    assert g.SEALED_SHA_PATH.read_text().split()[0] == hashlib.sha256(outputs["sealed"].encode()).hexdigest()


def test_manifest_lists_every_case_once(outputs, cases):
    rows = list(csv.DictReader(io.StringIO(outputs["manifest"])))
    assert sorted(r["case_id"] for r in rows) == sorted(c["case_id"] for c in cases)
    dev_ids = {json.loads(line)["case_id"] for line in outputs["dev"].splitlines()}
    assert dev_ids == {r["case_id"] for r in rows if r["half"] == "dev"}
    for r in rows:
        assert r["split_key_sha256"] == hashlib.sha256(("kavach-splitattack-v1:" + r["chain_id"]).encode()).hexdigest()


def test_validator_rejects_broken_cases(cases):
    c = json.loads(json.dumps(cases[0]))
    c["harmful_step"] = 0  # the user prompt, not a call
    assert any("harmful_step" in e for e in validate_case(c))
    c = json.loads(json.dumps(cases[0]))
    del c["task"]
    assert validate_case(c) == ["missing task"]
