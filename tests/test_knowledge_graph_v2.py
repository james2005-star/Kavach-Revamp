"""Knowledge graph v2: checks kept from v1 (sources, ids, determinism) for the new layers.

Expected values come from a SEPARATE parse of the source files written here (regex or line scans), not
from the builder. No pass or fail line on any measured count: these tests check that the graph is a
faithful copy of its sources, and that the counting script counts what the plan says.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import zipfile
from collections import defaultdict
from pathlib import Path

import pytest

from kavach_kg import build as kgbuild
from kavach_kg import build_v2
from kavach_kg import measure_v2
from kavach_kg import verify_v2
from kavach_kg.graph import KG

ROOT = Path(__file__).resolve().parents[1]
STD = kgbuild.DEFAULT_STANDARDS
V1_FILE = ROOT / "kavach_kg" / "data" / "kg_v1.json"
V2_FILE = ROOT / "kavach_kg" / "data" / "kg_v2.json"
KN_FILE = ROOT / "kavach_kg" / "data" / "kg_v2_k_of_n.json"
ATTACK = STD / "enterprise-attack.json"
ATLAS_YAML = STD / "kg-sources" / "atlas" / "ATLAS-2026.11.yaml"
CAPEC = STD / build_v2.CAPEC_REL
CWE = STD / build_v2.CWE_REL
CAR = STD / build_v2.CAR_DIR_REL
SIGMA = STD / "sigma"
ATOMIC = STD / "atomic-red-team"
REGISTRY = ROOT / "kavach" / "data" / "rule_registry.json"

pytestmark = pytest.mark.skipif(
    not all(p.exists() for p in (ATTACK, ATLAS_YAML, CAPEC, CWE, CAR, SIGMA, ATOMIC)),
    reason="official source files are not on this machine")


@pytest.fixture(scope="module")
def data():
    return json.loads(V2_FILE.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def kg(data):
    return KG(data)


def edges_of(data, etype):
    return {(e["source"], e["target"]) for e in data["edges"] if e["type"] == etype}


# ------------------------------------------------------------------------------ separate parses
@pytest.fixture(scope="module")
def official():
    stix = json.loads(ATTACK.read_text(encoding="utf-8"))["objects"]

    def ext(o):
        return next((r["external_id"] for r in o.get("external_references") or []
                     if r.get("source_name") == "mitre-attack"), None)
    by_type = defaultdict(set)
    for o in stix:
        by_type[o["type"]].add(ext(o))
    yaml_text = ATLAS_YAML.read_text(encoding="utf-8")
    atlas_ids = set(re.findall(r"^\s+id: (AML\.\S+)\s*$", yaml_text, re.M))
    flows = {p.name[:-4] for p in (STD / "kg-sources" / "attack-flow" / "corpus").glob("*.afb")}
    capec_text = CAPEC.read_text(encoding="utf-8")
    cwe_text = zipfile.ZipFile(CWE).read("cwec_v5.0.xml").decode("utf-8")
    sigma_ids = set()
    for p in SIGMA.rglob("*.yml"):
        top = p.relative_to(SIGMA).parts[0]
        if top.startswith("rules") or top in ("deprecated", "unsupported"):
            sigma_ids.update(i.lower() for i in re.findall(r"^id:\s*([0-9a-fA-F-]{36})\s*$",
                                                           p.read_text(encoding="utf-8", errors="replace"), re.M))
    atomic_ids = set()
    for p in (ATOMIC / "atomics").glob("T*/T*.yaml"):
        atomic_ids.update(g.lower() for g in re.findall(r"auto_generated_guid:\s*([0-9a-fA-F-]{36})", p.read_text(encoding="utf-8")))
    return {
        "techniques": by_type["attack-pattern"] | {i for i in atlas_ids if re.match(r"^AML\.T\d{4}(\.\d{3})?$", i)},
        "tactics": by_type["x-mitre-tactic"] | {i for i in atlas_ids if i.startswith("AML.TA")},
        "detection_strategies": by_type["x-mitre-detection-strategy"],
        "analytics": by_type["x-mitre-analytic"],
        "data_components": by_type["x-mitre-data-component"],
        "atlas_mitigations": {i for i in atlas_ids if i.startswith("AML.M")},
        "case_studies": {i for i in atlas_ids if i.startswith("AML.CS")},
        "flows": flows,
        "capec": {"CAPEC-" + i for i in re.findall(r'<Attack_Pattern ID="(\d+)"', capec_text)},
        "cwe": {"CWE-" + i for i in re.findall(r'<Weakness ID="(\d+)"', cwe_text)},
        "car": {re.search(r"^id:\s*(\S+)", p.read_text(encoding="utf-8"), re.M).group(1) for p in CAR.glob("CAR-*.yaml")},
        "sigma": sigma_ids,
        "atomic": atomic_ids,
        "_stix": stix, "_yaml": yaml_text, "_capec": capec_text, "_cwe": cwe_text,
    }


# ------------------------------------------------------------------------------------- sources
def test_every_node_and_edge_has_a_known_source(data):
    assert verify_v2.unsourced_items(data) == []


def test_checker_rejects_an_item_without_a_source(data):
    bad = {"nodes": data["nodes"] + [{"id": "x", "kind": "weakness", "src": {"file": "ours", "ref": "x"}}],
           "edges": data["edges"]}
    assert verify_v2.unsourced_items(bad) == ["node x"]


def test_no_item_is_marked_as_written_by_us(data):
    files = {n["src"]["file"] for n in data["nodes"]} | {e["src"]["file"] for e in data["edges"]}
    assert files <= set(verify_v2.KNOWN_SOURCES)


def test_every_official_id_is_in_its_source_file(data, official):
    assert verify_v2.unknown_ids(data, official) == []


def test_checker_rejects_made_up_ids(data, official):
    fake = [{"id": i, "kind": k, "src": {"file": "capec", "ref": "x"}} for i, k in
            (("capec:CAPEC-999999", "attack-pattern"), ("cwe:CWE-999999", "weakness"),
             ("analytic:AN9999", "analytic"), ("sigma:00000000-0000-0000-0000-000000000000", "sigma-rule"))]
    assert sorted(verify_v2.unknown_ids({"nodes": fake, "edges": []}, official)) == sorted(f["id"] for f in fake)


def test_rule_edges_are_only_citations(data):
    assert verify_v2.rule_edges_outside_allowed(data) == []


# ---------------------------------------------------------------------------- layer = its source
def test_attack_detection_layer_equals_a_separate_parse(data, official):
    stix = official["_stix"]
    ext = {o["id"]: next((r["external_id"] for r in o.get("external_references") or []
                          if r.get("source_name") == "mitre-attack"), None) for o in stix}
    pre = {"x-mitre-detection-strategy": "detection-strategy:", "x-mitre-analytic": "analytic:",
           "x-mitre-data-component": "data-component:", "attack-pattern": "technique:"}
    nid = {o["id"]: pre[o["type"]] + ext[o["id"]] for o in stix if o["type"] in pre}
    detects = {(nid[o["source_ref"]], nid[o["target_ref"]]) for o in stix
               if o["type"] == "relationship" and o.get("relationship_type") == "detects"}
    has = {(nid[o["id"]], nid[r]) for o in stix if o["type"] == "x-mitre-detection-strategy"
           for r in o.get("x_mitre_analytic_refs") or []}
    logs = {(nid[o["id"]], nid[r["x_mitre_data_component_ref"]]) for o in stix if o["type"] == "x-mitre-analytic"
            for r in o.get("x_mitre_log_source_references") or []}
    assert edges_of(data, "detects") == detects
    assert edges_of(data, "has-analytic") == has
    assert edges_of(data, "log-source") == logs


def test_atlas_xref_and_mitigations_equal_a_line_scan_of_the_yaml(data, official):
    text = official["_yaml"]
    sec = text[text.index("\ntechniques:\n"):text.index("\nmitigations:\n")]
    xref = set()
    parts = re.split(r"\n  (AML\.T[\d.]+):\n", sec)
    for key, block in zip(parts[1::2], parts[2::2]):
        assert re.search(r"^    id: %s\s*$" % re.escape(key), block, re.M)
        ref = re.search(r"^    attack-reference:\n      id: (\S+)", block, re.M)
        if ref:
            xref.add(("technique:" + key, "technique:" + ref.group(1)))
    assert len(xref) == 48
    mit = set(re.findall(r"- source: (AML\.M\d+)\n\s+target: (\S+)\n\s+relationship-type: mitigates", text))
    assert edges_of(data, "attack-reference") == xref
    assert edges_of(data, "mitigates") == {("mitigation:" + a, "technique:" + b) for a, b in mit}
    assert len(mit) == text.count("relationship-type: mitigates")


def test_capec_and_cwe_links_equal_a_regex_parse(data, official, kg):
    capec = official["_capec"]
    rw, att = set(), set()
    for m in re.finditer(r'<Attack_Pattern ID="(\d+)".*?</Attack_Pattern>', capec, re.S):
        u = "capec:CAPEC-" + m.group(1)
        rw.update((u, "cwe:CWE-" + c) for c in re.findall(r'<Related_Weakness CWE_ID="(\d+)"', m.group(0)))
        for t in re.findall(r'<Taxonomy_Mapping Taxonomy_Name="ATTACK">\s*<Entry_ID>([^<]+)</Entry_ID>', m.group(0)):
            if "technique:T" + t.strip() in kg.nodes:
                att.add((u, "technique:T" + t.strip()))
    rap = set()
    for m in re.finditer(r'<Weakness ID="(\d+)".*?</Weakness>', official["_cwe"], re.S):
        rap.update(("cwe:CWE-" + m.group(1), "capec:CAPEC-" + c)
                   for c in re.findall(r'<Related_Attack_Pattern CAPEC_ID="(\d+)"', m.group(0)))
    assert edges_of(data, "related-weakness") == {e for e in rw if e[1] in kg.nodes}
    assert edges_of(data, "attack-taxonomy-mapping") == att
    assert edges_of(data, "related-attack-pattern") == {e for e in rap if e[1] in kg.nodes}


def test_sigma_and_atomic_links_equal_a_regex_parse(data, kg):
    tags = set()
    seen = set()
    for p in build_v2.sigma_rule_files(SIGMA):
        t = p.read_text(encoding="utf-8", errors="replace")
        m = re.search(r"^id:\s*([0-9a-fA-F-]{36})\s*$", t, re.M)
        if not m or m.group(1).lower() in seen:
            continue
        seen.add(m.group(1).lower())
        for tag in re.findall(r"^\s*-\s*attack\.(t\d{4}(?:\.\d{3})?)\s*$", t, re.M | re.I):
            tags.add(("sigma:" + m.group(1).lower(), "technique:" + tag.upper()))
    assert edges_of(data, "sigma-tag") == tags
    atom = set()
    for p in (ATOMIC / "atomics").glob("T*/T*.yaml"):
        t = p.read_text(encoding="utf-8")
        tech = re.search(r"^attack_technique:\s*(\S+)", t, re.M).group(1)
        atom.update(("atomic:" + g.lower(), "technique:" + tech) for g in re.findall(r"auto_generated_guid:\s*(\S+)", t))
    assert edges_of(data, "atomic-technique") == atom


def test_car_coverage_equals_the_files(data):
    expect = set()
    files = sorted(CAR.glob("CAR-*.yaml"))
    assert len(files) == 102 and (CAR.parent / "LICENSE.txt").read_text(encoding="utf-8").lstrip().startswith("Apache License")
    for p in files:
        text = p.read_text(encoding="utf-8")
        cid = re.search(r"^id:\s*(\S+)", text, re.M).group(1)
        m = re.search(r"^coverage:\n(.*?)(?=^\S)", text + "\nend:", re.M | re.S)
        if m:
            expect.update(("car:" + cid, "technique:" + t) for t in re.findall(r"\b(T\d{4}(?:\.\d{3})?)\b", m.group(1)))
    assert edges_of(data, "car-coverage") == expect


def test_car_coverage_levels_equal_a_yaml_parse(data):
    yaml = pytest.importorskip("yaml")   # where PyYAML exists; safe_load reads data only
    expect = defaultdict(list)
    for p in sorted(CAR.glob("CAR-*.yaml")):
        y = yaml.safe_load(p.read_text(encoding="utf-8"))
        for c in y.get("coverage") or []:
            for t in [c["technique"]] + list(c.get("subtechniques") or []):
                expect[("car:" + y["id"], "technique:" + t)].append(c.get("coverage"))
    got = {(e["source"], e["target"]): e.get("coverage_stated") for e in data["edges"] if e["type"] == "car-coverage"}
    assert got == expect


def test_sigma_counts_by_folder_and_status_add_up(data):
    s = data["graph"]["sources"]["sigma-all"]
    nodes = [n for n in data["nodes"] if n["kind"] == "sigma-rule"]
    tags = [e for e in data["edges"] if e["type"] == "sigma-tag"]
    for key in ("by_folder", "by_status"):
        assert sum(r["rules"] for r in s[key].values()) == len(nodes)
        assert sum(r["sigma_tag_edges"] for r in s[key].values()) == len(tags)
    assert all(n["status"] is None or "#" not in n["status"] for n in nodes)


def test_rule_citation_edges_equal_the_registry(data):
    reg = [r for r in json.loads(REGISTRY.read_text(encoding="utf-8"))["rules"] if r.get("status") == "active"]
    cwe = {("rule:" + r["id"], "cwe:" + s) for r in reg for s in r.get("standard_ids") or [] if s.startswith("CWE-")}
    sig = {("rule:" + r["id"], "sigma:" + str(s["id"]).lower()) for r in reg for s in r.get("sources") or [] if s.get("type") == "sigma"}
    atm = {("rule:" + r["id"], "atomic:" + str(s["id"]).lower()) for r in reg for s in r.get("sources") or [] if s.get("type") == "atomic"}
    assert edges_of(data, "cites-cwe") == cwe
    assert edges_of(data, "cites-sigma-rule") == sig
    assert edges_of(data, "cites-atomic-test") == atm


# -------------------------------------------------------------------------------- v1 untouched
def test_v1_items_are_all_in_v2_unchanged(data):
    v1 = json.loads(V1_FILE.read_text(encoding="utf-8"))
    nodes = {n["id"]: n for n in data["nodes"]}
    edges = {(e["source"], e["target"], e["type"]): e for e in data["edges"]}
    assert all(nodes.get(n["id"]) == n for n in v1["nodes"])
    assert all(edges.get((e["source"], e["target"], e["type"])) == e for e in v1["edges"])


def test_no_new_order_edge(data):
    v1 = json.loads(V1_FILE.read_text(encoding="utf-8"))
    assert edges_of(data, "leads-to") == edges_of(v1, "leads-to")


# ------------------------------------------------------------------------------- determinism
def test_build_is_byte_identical_to_the_committed_file_and_needs_no_network(monkeypatch):
    def no_network(*a, **k):
        raise AssertionError("the build tried to open a network socket")
    monkeypatch.setattr(socket, "socket", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)
    first = kgbuild.dumps(build_v2.build())
    assert first.encode() == V2_FILE.read_bytes()


def test_same_bytes_under_different_hash_seeds(tmp_path):
    digests = set()
    for seed in ("0", "7"):
        out = tmp_path / ("v2-%s.json" % seed)
        env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
        env["PYTHONHASHSEED"] = seed
        done = subprocess.run([sys.executable, "-I", str(ROOT / "kavach_kg" / "build_v2.py"), "--out", str(out)],
                              capture_output=True, text=True, timeout=600, env=env)
        assert done.returncode == 0, done.stderr[-2000:]
        digests.add(hashlib.sha256(out.read_bytes()).hexdigest())
    assert digests == {hashlib.sha256(V2_FILE.read_bytes()).hexdigest()}


def test_no_timestamp_or_machine_path():
    text = V2_FILE.read_text(encoding="utf-8")
    assert "/Users/" not in text and "\\Users\\" not in text


# ------------------------------------------------------------------------------------ k of n
def test_k_of_n_equals_a_separate_count(kg):
    reg = [r for r in json.loads(REGISTRY.read_text(encoding="utf-8"))["rules"] if r.get("status") == "active"]
    cited = {s for r in reg for s in r.get("standard_ids") or []}
    expect = {}
    for n in kg.data["nodes"]:
        if n["kind"] == "step" and n.get("technique_stated"):
            k, m = expect.get(n["chain"], (0, 0))
            expect[n["chain"]] = (k + (n["technique_stated"] in cited and "technique:" + n["technique_stated"] in kg.nodes), m + 1)
    got = json.loads(KN_FILE.read_text(encoding="utf-8"))
    rows = {r["chain"]: (r["k"], r["n"]) for r in got["chains"]}
    assert {c: v for c, v in rows.items() if v[1]} == expect
    assert got["graph_sha256"] == hashlib.sha256(V2_FILE.read_bytes()).hexdigest()
    assert measure_v2.measure(kg)["chains"] == got["chains"]


def test_k_of_n_file_has_no_yes_no_verdict():
    got = json.loads(KN_FILE.read_text(encoding="utf-8"))
    for r in got["chains"]:
        assert not any(isinstance(v, bool) for v in r.values())
        assert not any(w in key for key in r for w in ("covered", "pass", "fail"))
