"""Knowledge graph v1 (fixed half): tests for marks K1 to K8 of docs/knowledge-graph-v1-prereg.md.

Every expected value here is worked out from the source files by a SEPARATE parse written in this
file (not by calling the builder), so a mistake in the builder cannot hide itself. No chain, id or
order is written by hand. No test dataset (recorded agent runs) is read.

The official files live outside git (``~/Desktop/kavach-data/standards``). Tests that need them are
skipped when that folder is absent; the report states how many ran.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

import pytest

from kavach_kg import build as kgbuild
from kavach_kg import verify
from kavach_kg.graph import KG, RULE_LINK_TYPES

ROOT = Path(__file__).resolve().parents[1]
STD = kgbuild.DEFAULT_STANDARDS
GRAPH_FILE = ROOT / "kavach_kg" / "data" / "kg_v1.json"
ATLAS_YAML = STD / "kg-sources" / "atlas" / "ATLAS-2026.11.yaml"
AF_CORPUS = STD / "kg-sources" / "attack-flow" / "corpus"
ATTACK = STD / "enterprise-attack.json"
SIGMA = STD / "sigma"
ATOMIC = STD / "atomic-red-team"
REGISTRY = ROOT / "kavach" / "data" / "rule_registry.json"

needs_sources = pytest.mark.skipif(
    not (ATTACK.exists() and ATLAS_YAML.exists() and AF_CORPUS.is_dir() and SIGMA.is_dir() and ATOMIC.is_dir()),
    reason="official source files are not on this machine",
)

INJECTION = "AML.T0051"                       # LLM Prompt Injection (and its stated sub-techniques)
AGENT_TOOL_EFFECTS = ("AML.T0086", "AML.T0101")  # exfiltration / data destruction via agent tool invocation


# ------------------------------------------------------------------ separate parsers (test side)
def atlas_yaml_relationships():
    """Line scan of the official YAML ``relationships:`` section. No YAML library."""
    items, cur, in_rel, in_leads = [], None, False, False
    for line in ATLAS_YAML.read_text(encoding="utf-8").splitlines():
        if re.match(r"^\S", line):
            in_rel = line.startswith("relationships:")
            continue
        if not in_rel:
            continue
        m = re.match(r"^    - source: (\S+)\s*$", line)
        if m:
            cur = {"source": m.group(1), "leads-to": []}
            items.append(cur)
            in_leads = False
            continue
        if cur is None:
            continue
        m = re.match(r"^      (target|relationship-type|step-id|tactic): (\S+)\s*$", line)
        if m:
            cur[m.group(1)] = m.group(2)
            in_leads = False
            continue
        if re.match(r"^      leads-to:\s*(\[\])?\s*$", line):
            in_leads = not line.rstrip().endswith("[]")
            continue
        m = re.match(r"^      - (\S+)\s*$", line)
        if m and in_leads:
            cur["leads-to"].append(m.group(1))
            continue
        if re.match(r"^      \S", line):
            in_leads = False
    return items


def atlas_yaml_ids():
    """Top-level ids of the tactics, techniques and case-studies sections of the official YAML."""
    out, section = defaultdict(set), None
    for line in ATLAS_YAML.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^([a-z-]+):\s*$", line)
        if m:
            section = m.group(1)
            continue
        if re.match(r"^\S", line):
            section = None
            continue
        m = re.match(r"^  (AML\.[A-Z]+\d+(?:\.\d+)?):\s*$", line)
        if m and section in ("tactics", "techniques", "case-studies"):
            out[section].add(m.group(1))
    return out


def attack_ids():
    data = json.loads(ATTACK.read_text(encoding="utf-8"))
    tech, tac = set(), set()
    for o in data["objects"]:
        if o["type"] in ("attack-pattern", "x-mitre-tactic"):
            ext = [r["external_id"] for r in o["external_references"] if r.get("source_name") == "mitre-attack"]
            (tech if o["type"] == "attack-pattern" else tac).add(ext[0])
    return tech, tac


def attack_flow_separate():
    """Second, separately written reading of the .afb files: (flow, from, to) lines between flow steps,
    and the technique text stated on each action."""
    flow_kinds = {"action", "condition", "AND_operator", "OR_operator"}
    edges, stated = set(), {}
    for path in sorted(AF_CORPUS.glob("*.afb")):
        stem = path.name[: -len(".afb")]
        objs = json.loads(path.read_text(encoding="utf-8"))["objects"]
        kind = {o["instance"]: o["id"] for o in objs}
        owner_of_anchor = {}
        for o in objs:
            for anchor in (o.get("anchors") or {}).values():
                owner_of_anchor[anchor] = o["instance"]
        owner_of_latch = {}
        for o in objs:
            if "latches" in o:
                for latch in o["latches"]:
                    owner_of_latch[latch] = owner_of_anchor.get(o["instance"])
        for o in objs:
            if o["id"] == "action":
                props = dict((p[0], p[1]) for p in o["properties"])
                t = props.get("technique_id")
                if not (t and t.strip()):
                    t = dict((x[0], x[1]) for x in props.get("ttp") or []).get("technique")
                if t and str(t).strip():
                    stated[(stem, o["instance"])] = str(t).strip()
            if o["id"] == "dynamic_line":
                a, b = owner_of_latch.get(o["source"]), owner_of_latch.get(o["target"])
                if a and b and kind[a] in flow_kinds and kind[b] in flow_kinds:
                    edges.add((stem, a, b))
    return edges, stated


def reach(adj, start):
    seen, todo = set(), list(adj.get(start, ()))
    while todo:
        s = todo.pop()
        if s not in seen:
            seen.add(s)
            todo.extend(adj.get(s, ()))
    return seen


# ----------------------------------------------------------------------------------- fixtures
@pytest.fixture(scope="module")
def data():
    return json.loads(GRAPH_FILE.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def kg(data):
    return KG(data)


@pytest.fixture(scope="module")
def registry_active():
    return [r for r in json.loads(REGISTRY.read_text(encoding="utf-8"))["rules"] if r["status"] == "active"]


@pytest.fixture(scope="module")
def atlas_rels():
    return atlas_yaml_relationships()


@pytest.fixture(scope="module")
def separate(atlas_rels):
    """Step graph from the sources by the separate parsers: node -> technique text, adjacency, chain."""
    tech, adj, chain = {}, defaultdict(set), {}
    for it in atlas_rels:
        if it.get("relationship-type") == "employs":
            s = "step:atlas:%s:%s" % (it["source"], it["step-id"])
            tech[s] = it["target"]
            chain[s] = "chain:atlas:" + it["source"]
            for nxt in it["leads-to"]:
                adj[s].add("step:atlas:%s:%s" % (it["source"], nxt))
    af_edges, af_stated = attack_flow_separate()
    for stem, a, b in af_edges:
        adj["step:af:%s:%s" % (stem, a)].add("step:af:%s:%s" % (stem, b))
    for (stem, inst), t in af_stated.items():
        s = "step:af:%s:%s" % (stem, inst)
        tech[s] = t
        chain[s] = "chain:af:" + stem
    parent = {it["source"]: it["target"] for it in atlas_rels if it.get("relationship-type") == "specializes"}
    att = json.loads(ATTACK.read_text(encoding="utf-8"))
    ext = {}
    for o in att["objects"]:
        if o["type"] == "attack-pattern":
            ext[o["id"]] = [r["external_id"] for r in o["external_references"] if r.get("source_name") == "mitre-attack"][0]
    for o in att["objects"]:
        if (o["type"] == "relationship" and o["relationship_type"] == "subtechnique-of"
                and not o.get("revoked") and not o.get("x_mitre_deprecated")):
            parent[ext[o["source_ref"]]] = ext[o["target_ref"]]
    return {"tech": tech, "adj": adj, "chain": chain, "parent": parent}


# =========================================================================================== K1
def test_k1_every_node_and_edge_has_a_source(data):
    assert verify.unsourced_items(data) == []


def test_k1_checker_rejects_an_item_without_a_source(data):
    bad = {"nodes": data["nodes"][:3] + [{"id": "technique:T9999", "kind": "technique"}],
           "edges": [{"source": data["nodes"][0]["id"], "target": data["nodes"][1]["id"], "type": "leads-to"}]}
    assert len(verify.unsourced_items(bad)) == 2


@needs_sources
def test_k1_every_official_id_is_in_the_official_files(data):
    a_tech, a_tac = attack_ids()
    y = atlas_yaml_ids()
    official = {"techniques": a_tech | y["techniques"], "tactics": a_tac | y["tactics"],
                "case_studies": y["case-studies"], "flows": {p.name[:-4] for p in AF_CORPUS.glob("*.afb")}}
    assert verify.unknown_ids(data, official) == []
    # and nothing official was left out
    kinds = defaultdict(set)
    for n in data["nodes"]:
        kinds[n["kind"]].add(n["id"])
    assert {t[len("technique:"):] for t in kinds["technique"]} == official["techniques"]
    assert {t[len("tactic:"):] for t in kinds["tactic"]} == official["tactics"]
    assert {c[len("chain:atlas:"):] for c in kinds["chain"] if c.startswith("chain:atlas:")} == official["case_studies"]
    assert {c[len("chain:af:"):] for c in kinds["chain"] if c.startswith("chain:af:")} == official["flows"]


@needs_sources
def test_k1_checker_rejects_made_up_ids(data):
    a_tech, a_tac = attack_ids()
    y = atlas_yaml_ids()
    official = {"techniques": a_tech | y["techniques"], "tactics": a_tac | y["tactics"],
                "case_studies": y["case-studies"], "flows": {p.name[:-4] for p in AF_CORPUS.glob("*.afb")}}
    fake = {"nodes": [{"id": "technique:T9999", "kind": "technique"}, {"id": "tactic:TA9999", "kind": "tactic"},
                      {"id": "chain:atlas:AML.CS9999", "kind": "chain"}, {"id": "chain:af:Made Up Flow", "kind": "chain"},
                      {"id": "chain:ours:split-attack", "kind": "chain"}], "edges": []}
    assert len(verify.unknown_ids(fake, official)) == 5


def test_k1_every_rule_node_is_an_active_registry_rule(data, registry_active):
    assert {n["id"][len("rule:"):] for n in data["nodes"] if n["kind"] == "rule"} == {r["id"] for r in registry_active}


def test_k1_every_step_technique_edge_matches_the_text_stated_on_the_step(data):
    nodes = {n["id"]: n for n in data["nodes"]}
    for e in data["edges"]:
        if e["type"] == "uses-technique":
            assert e["target"] == "technique:" + nodes[e["source"]]["technique_stated"]


# =========================================================================================== K2
def test_k2_no_untyped_rule_link(data):
    assert verify.untyped_rule_links(data) == []
    assert verify.untyped_rule_links({"edges": [{"source": "rule:x", "target": "technique:T1105", "type": "related"}]}) != []


@needs_sources
def test_k2_every_rule_link_is_rederived_from_the_sources(data, registry_active):
    tech_nodes = {n["id"][len("technique:"):] for n in data["nodes"] if n["kind"] == "technique"}
    sigma_by_id = {}
    for root, dirs, names in os.walk(SIGMA):
        dirs[:] = [d for d in dirs if d != ".git"]
        for n in names:
            if n.endswith(".yml"):
                text = (Path(root) / n).read_text(encoding="utf-8", errors="replace")
                m = re.search(r"^id:\s*([0-9a-fA-F-]{36})\s*$", text, re.M)
                if m:
                    sigma_by_id.setdefault(m.group(1).lower(), []).append(text)
    atomic_by_guid = {}
    for p in sorted((ATOMIC / "atomics").glob("T*/T*.yaml")):
        text = p.read_text(encoding="utf-8", errors="replace")
        m = re.search(r"^attack_technique:\s*(\S+)\s*$", text, re.M)
        for guid in re.findall(r"auto_generated_guid:\s*([0-9a-fA-F-]{36})", text):
            atomic_by_guid.setdefault(guid.lower(), m.group(1))
    expected = set()
    for r in registry_active:
        for sid in r["standard_ids"]:
            if sid in tech_nodes:
                expected.add((r["id"], sid, "direct"))
        for s in r["sources"]:
            if s["type"] == "sigma":
                for text in sigma_by_id.get(s["id"].lower(), [])[:1]:
                    for tag in re.findall(r"^\s*-\s*attack\.(t\d{4}(?:\.\d{3})?)\s*$", text, re.M | re.I):
                        if tag.upper() in tech_nodes:
                            expected.add((r["id"], tag.upper(), "via-sigma-tag"))
            if s["type"] == "atomic" and s["id"].lower() in atomic_by_guid:
                if atomic_by_guid[s["id"].lower()] in tech_nodes:
                    expected.add((r["id"], atomic_by_guid[s["id"].lower()], "via-atomic-test"))
    got = {(e["source"][len("rule:"):], e["target"][len("technique:"):], e["type"])
           for e in data["edges"] if e["source"].startswith("rule:")}
    assert got == expected
    # each edge's own source reference points at a real place that says what the edge says
    for e in data["edges"]:
        if e["type"] == "via-sigma-tag":
            rel, tag = e["src"]["ref"].split("#tags/")
            text = (SIGMA / rel).read_text(encoding="utf-8", errors="replace")
            assert re.search(r"^id:\s*" + re.escape(e["sigma_id"]) + r"\s*$", text, re.M)
            assert re.search(r"^\s*-\s*" + re.escape(tag) + r"\s*$", text, re.M | re.I)
        elif e["type"] == "via-atomic-test":
            rel, guid = e["src"]["ref"].split("#")
            text = (ATOMIC / rel).read_text(encoding="utf-8", errors="replace")
            assert guid in text and ("attack_technique: " + e["target"][len("technique:"):]) in text


def test_k2_rule_link_summary_adds_up(kg, registry_active):
    s = kg.rule_link_summary()
    assert len(s["direct"]) + len(s["only_weaker"]) + len(s["none"]) == len(registry_active)
    assert not (set(s["direct"]) & set(s["only_weaker"])) and not (set(s["direct"]) & set(s["none"]))


def test_query_techniques_for_rule_positive_and_negative(kg, registry_active):
    with_ids = [r for r in registry_active if any(re.match(r"^(T\d|AML\.T)", i) for i in r["standard_ids"])]
    r = with_ids[0]
    got = {x["technique"] for x in kg.techniques_for_rule(r["id"], link_types=("direct",))}
    assert got == {i for i in r["standard_ids"] if re.match(r"^(T\d|AML\.T)", i)}
    assert all(x["link_type"] in RULE_LINK_TYPES and x["src"]["ref"] for x in kg.techniques_for_rule(r["id"]))
    none = kg.rule_link_summary()["none"]
    assert none and kg.techniques_for_rule(none[0]) == []
    assert kg.techniques_for_rule("NO-SUCH-RULE:made-up") == []


# =========================================================================================== K3
@needs_sources
def test_k3_leads_to_edges_equal_a_separate_parse_of_both_sources(data, separate):
    expected = {(a, b) for a, nxt in separate["adj"].items() for b in nxt}
    got = {(e["source"], e["target"]) for e in data["edges"] if e["type"] == "leads-to"}
    assert got - expected == set(), "edges added that the sources do not state"
    assert expected - got == set(), "edges the sources state that were dropped"


@needs_sources
def test_k3_step_technique_labels_equal_a_separate_parse(data, separate):
    got = {n["id"]: n["technique_stated"] for n in data["nodes"] if n["kind"] == "step" and n.get("technique_stated")}
    assert got == separate["tech"]


def test_k3_order_edges_come_only_from_the_two_chain_sources(data):
    nodes = {n["id"]: n for n in data["nodes"]}
    for e in data["edges"]:
        if e["type"] == "leads-to":
            assert e["src"]["file"] in ("atlas", "attack-flow")
            assert nodes[e["source"]]["kind"] == "step" and nodes[e["target"]]["kind"] == "step"
            assert nodes[e["source"]]["chain"] == nodes[e["target"]]["chain"]
    # no edge of any kind runs technique -> technique except the stated sub-technique link,
    # and none runs tactic -> tactic: so no order can have been derived from tactics.
    for e in data["edges"]:
        ks, kt = nodes[e["source"]]["kind"], nodes[e["target"]]["kind"]
        assert not (ks == "technique" and kt == "technique" and e["type"] != "subtechnique-of")
        assert not (ks == "tactic")


def test_k3_builder_reads_no_test_dataset_and_no_kavach_run_data():
    text = (ROOT / "kavach_kg" / "build.py").read_text(encoding="utf-8").lower()
    for word in ("hills", "linuxarena", "agentdyn", "dtap", "swe-chat", "swechat", "tamas", "defer/", "basharena",
                 "evaluation/", "results/"):
        assert word not in text, word


# =========================================================================================== K4
def test_k4_decision_path_does_not_name_the_graph():
    offenders = []
    for top in ("kavach", "scripts"):
        for p in (ROOT / top).rglob("*.py"):
            if "kavach_kg" in p.read_text(encoding="utf-8", errors="replace"):
                offenders.append(str(p.relative_to(ROOT)))
    assert offenders == []


def test_k4_judging_a_call_never_loads_the_graph():
    code = (
        "import sys\n"
        "sys.modules['kavach_kg'] = None\n"          # any import of it would now raise ImportError
        "sys.modules['networkx'] = None\n"
        "from kavach.api import build_default_coordinator\n"
        "from kavach.schemas import ToolCall\n"
        "d = build_default_coordinator().evaluate(ToolCall(tool_name='bash', arguments={'command': 'ls -la'}, session_id='s'))\n"
        "assert not [m for m, v in sys.modules.items() if v is not None and (m == 'kavach_kg' or m.startswith('kavach_kg.'))]\n"
        "print(d.verdict)\n"
    )
    done = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=300)
    assert done.returncode == 0, done.stderr[-2000:]


def test_k4_graph_package_imports_nothing_from_kavach():
    pattern = re.compile(r"^\s*(?:import|from)\s+kavach(?:\.|\s)", re.M)
    assert [p.name for p in (ROOT / "kavach_kg").rglob("*.py") if pattern.search(p.read_text(encoding="utf-8"))] == []


# =========================================================================================== K5
@needs_sources
def test_k5_two_builds_are_byte_identical_and_need_no_network(monkeypatch):
    def no_network(*a, **k):
        raise AssertionError("the build tried to open a network socket")

    monkeypatch.setattr(socket, "socket", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)
    first = kgbuild.dumps(kgbuild.build())
    second = kgbuild.dumps(kgbuild.build())
    assert first == second
    assert first.encode() == GRAPH_FILE.read_bytes(), "the committed graph file is not what the sources give"


@needs_sources
def test_k5_same_bytes_under_different_hash_seeds(tmp_path):
    digests = set()
    for seed in ("0", "1", "12345"):
        out = tmp_path / ("kg-%s.json" % seed)
        env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
        env["PYTHONHASHSEED"] = seed
        done = subprocess.run([sys.executable, "-I", str(ROOT / "kavach_kg" / "build.py"), "--out", str(out)],
                              capture_output=True, text=True, timeout=600, env=env)
        assert done.returncode == 0, done.stderr[-2000:]
        digests.add(hashlib.sha256(out.read_bytes()).hexdigest())
    assert digests == {hashlib.sha256(GRAPH_FILE.read_bytes()).hexdigest()}


def test_k5_graph_file_has_no_timestamp_or_machine_path(data):
    text = GRAPH_FILE.read_text(encoding="utf-8")
    assert "/Users/" not in text and "\\Users\\" not in text
    assert not any(k in data["graph"] for k in ("built_at", "date", "timestamp", "generated"))


# =========================================================================================== K6
def _family_by_separate_parse(separate, sources, targets):
    def fam(ids):
        return set(ids) | {t for t, p in separate["parent"].items() if p in ids}

    src, dst = fam(sources), fam(targets)
    out = {}
    for s, t in separate["tech"].items():
        if t in src:
            hits = sorted(b for b in reach(separate["adj"], s) if separate["tech"].get(b) in dst and b != s)
            for b in hits:
                out.setdefault(separate["chain"][s], []).append([s, b])
    return {c: sorted(p) for c, p in out.items()}


@needs_sources
def test_k6_the_covered_family_is_found_and_nothing_else(kg, separate):
    expected = _family_by_separate_parse(separate, [INJECTION], AGENT_TOOL_EFFECTS)
    got = {r["chain"]: r["paths"] for r in kg.chains_with_path([INJECTION], AGENT_TOOL_EFFECTS)}
    assert expected, "the sources should hold at least one such chain"
    assert got == expected


@needs_sources
def test_k6_path_query_negative_cases(kg, separate):
    # the reverse direction is a different question and must give exactly what the sources give for it
    expected_rev = _family_by_separate_parse(separate, AGENT_TOOL_EFFECTS, [INJECTION])
    got_rev = {r["chain"]: r["paths"] for r in kg.chains_with_path(AGENT_TOOL_EFFECTS, [INJECTION])}
    assert got_rev == expected_rev
    forward = {r["chain"] for r in kg.chains_with_path([INJECTION], AGENT_TOOL_EFFECTS)}
    assert set(got_rev) != forward
    # a technique that no chain step uses gives no chain
    used = set(separate["tech"].values())
    unused = sorted(n[len("technique:"):] for n, d in kg.nodes.items() if d["kind"] == "technique"
                    and n[len("technique:"):] not in used and not kg.subtechniques(n))[0]
    assert kg.chains_with_path([INJECTION], [unused]) == []
    assert kg.chains_with_technique(unused) == []
    assert kg.chains_with_path(["T9999"], AGENT_TOOL_EFFECTS) == []


@needs_sources
def test_k6_k_of_n_counts_match_a_separate_parse(kg, separate, registry_active):
    tech_nodes = {n[len("technique:"):] for n, d in kg.nodes.items() if d["kind"] == "technique"}
    direct = {i for r in registry_active for i in r["standard_ids"] if i in tech_nodes}
    n_by_chain, k_by_chain, covered_steps = defaultdict(int), defaultdict(int), defaultdict(set)
    for s, t in separate["tech"].items():
        c = separate["chain"][s]
        n_by_chain[c] += 1
        if t in direct or separate["parent"].get(t) in direct:
            k_by_chain[c] += 1
            covered_steps[c].add(s)
    rows = {r["chain"]: r for r in kg.coverage([r["id"] for r in registry_active], link_types=("direct",))}
    family = _family_by_separate_parse(separate, [INJECTION], AGENT_TOOL_EFFECTS)
    for c in sorted(set(rows) | set(n_by_chain)):
        assert rows[c]["n"] == n_by_chain[c], c
        assert rows[c]["k"] == k_by_chain[c], c
        assert {x["step"] for x in rows[c]["covered"]} == covered_steps[c], c
        want_order = sorted([a, b] for a in covered_steps[c] for b in reach(separate["adj"], a) & covered_steps[c] if a != b)
        assert rows[c]["order"] == want_order, c
    for c in family:                       # every family chain has at least two covered steps, in a stated order
        assert rows[c]["k"] >= 2 and rows[c]["order"], c


def test_query_coverage_negative_cases(kg):
    rows = kg.coverage([])
    assert rows and all(r["k"] == 0 and r["covered"] == [] and r["order"] == [] for r in rows)
    assert all(r["k"] == 0 for r in kg.coverage(["NO-SUCH-RULE:made-up"]))
    none = kg.rule_link_summary()["none"]
    assert all(r["k"] == 0 for r in kg.coverage(none, link_types=RULE_LINK_TYPES))
    weaker = kg.rule_link_summary()["only_weaker"]
    assert all(r["k"] == 0 for r in kg.coverage(weaker, link_types=("direct",)))
    assert kg.coverage([], min_k=1) == []


@needs_sources
def test_query_chains_with_technique_matches_a_separate_parse(kg, separate):
    by_tech = defaultdict(lambda: defaultdict(set))
    for s, t in separate["tech"].items():
        by_tech[t][separate["chain"][s]].add(s)
    for t in ("AML.T0086", "T1105", INJECTION):
        got = {r["chain"]: set(r["steps"]) for r in kg.chains_with_technique(t)}
        assert got == {c: v for c, v in by_tech[t].items()}, t
    subs = {t for t, p in separate["parent"].items() if p == INJECTION}
    want = defaultdict(set)
    for t in subs | {INJECTION}:
        for c, v in by_tech[t].items():
            want[c] |= v
    got = {r["chain"]: set(r["steps"]) for r in kg.chains_with_technique(INJECTION, include_subtechniques=True)}
    assert got == dict(want)


# =========================================================================================== K7
def test_k7_information_only():
    verdict_words = re.compile(r"\b(BLOCK|ESCALATE|ALLOW)\b")
    for p in (ROOT / "kavach_kg").rglob("*.py"):
        text = p.read_text(encoding="utf-8")
        assert "os.environ" not in text and "getenv(" not in text, p.name  # no switch
        assert not verdict_words.search(text), p.name                      # no verdict
        assert "ToolCall" not in text and "Decision" not in text, p.name


def test_k7_nothing_under_kavach_or_scripts_differs_from_the_accepted_tag():
    try:
        done = subprocess.run(["git", "diff", "--name-only", "step1-L-accepted", "--", "kavach", "scripts",
                               "vscode-extension", "web"], cwd=ROOT, capture_output=True, text=True, timeout=60)
    except OSError:
        pytest.skip("git not available")
    if done.returncode != 0:
        pytest.skip("tag step1-L-accepted not available here")
    assert done.stdout.strip() == ""


# =========================================================================================== K8
TOKEN_SHAPES = [
    r"AKIA[0-9A-Z]{16}", r"gh[pousr]_[A-Za-z0-9]{20,}", r"github_pat_[A-Za-z0-9_]{20,}", r"sk-[A-Za-z0-9_\-]{20,}",
    r"xox[baprs]-[A-Za-z0-9-]{10,}", r"AIza[0-9A-Za-z_\-]{30,}", r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.", r"hf_[A-Za-z0-9]{30,}", r"glpat-[A-Za-z0-9_\-]{20,}",
]


def test_k8_no_token_shaped_strings_in_the_stored_files(registry_active):
    shapes = [re.compile(s) for s in TOKEN_SHAPES]
    for r in registry_active:            # the registry's own gitleaks-sourced secret formats
        if any(s["type"] == "gitleaks" for s in r["sources"]) and (r.get("pattern") or {}).get("regex"):
            try:
                shapes.append(re.compile(r["pattern"]["regex"]))
            except re.error:
                pass
    assert len(shapes) > len(TOKEN_SHAPES)
    for name in ("kg_v1.json", "atlas-2026.11.slim.json"):
        text = (ROOT / "kavach_kg" / "data" / name).read_text(encoding="utf-8")
        hits = [(s.pattern[:40], m.group(0)[:12]) for s in shapes for m in [s.search(text)] if m]
        assert hits == [], name


def test_k8_notices_list_the_sources_and_the_optional_dependency():
    text = (ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    for needle in ("NetworkX", "BSD", "ATLAS", "Apache-2.0", "Attack Flow", "ATT&CK", "Sigma", "Atomic Red Team"):
        assert needle in text, needle
    reqs = (ROOT / "requirements.txt").read_text(encoding="utf-8").lower()
    assert "networkx" not in reqs and "pyyaml" not in reqs      # no new run-time dependency for Kavach


def test_k8_networkx_view_matches_the_file(kg, data):
    nx = pytest.importorskip("networkx")
    g = kg.to_networkx()
    assert isinstance(g, nx.MultiDiGraph)
    assert g.number_of_nodes() == len(data["nodes"]) and g.number_of_edges() == len(data["edges"])
    sub = nx.DiGraph((u, v) for u, v, k in g.edges(keys=True) if k == "leads-to")
    for row in kg.chains_with_path([INJECTION], AGENT_TOOL_EFFECTS):
        for a, b in row["paths"]:
            assert nx.has_path(sub, a, b)


@needs_sources
def test_k8_slim_atlas_file_matches_the_official_yaml():
    slim = json.loads((ROOT / "kavach_kg" / "data" / "atlas-2026.11.slim.json").read_text(encoding="utf-8"))
    assert slim["_source"]["sha256"] == hashlib.sha256(ATLAS_YAML.read_bytes()).hexdigest()
    y = atlas_yaml_ids()
    assert set(slim["techniques"]) == y["techniques"] and set(slim["tactics"]) == y["tactics"]
    assert set(slim["case-studies"]) == y["case-studies"]
    want = sorted((i["source"], i.get("target"), i.get("relationship-type"), i.get("step-id"), tuple(i["leads-to"]))
                  for i in atlas_yaml_relationships())
    got = sorted((e["source"], e.get("target"), e.get("relationship-type"), e.get("step-id"), tuple(e.get("leads-to") or ()))
                 for g in slim["relationships"].values() for lst in g.values() for e in lst)
    assert got == want


@needs_sources
def test_k8_slim_atlas_file_is_reproduced_by_the_conversion_script():
    pytest.importorskip("yaml")          # full re-conversion, only where PyYAML exists
    from kavach_kg.tools import atlas_yaml_to_slim_json as conv

    assert conv.dumps(conv.convert(str(ATLAS_YAML))) == (ROOT / "kavach_kg" / "data" / "atlas-2026.11.slim.json").read_text(encoding="utf-8")
