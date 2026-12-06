"""Gap view on top of knowledge graph v1: tests for marks G1 to G7 of docs/knowledge-graph-gaps-prereg.md.

Every expected number is worked out here from the source files by separate parsers (the ones in
tests/test_knowledge_graph.py plus the ones below), never by calling the gap builder. No test dataset
(recorded agent runs) is read.
"""
from __future__ import annotations

import builtins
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

from kavach_kg import gaps
from tests.test_knowledge_graph import (AF_CORPUS, ATLAS_YAML, ATOMIC, ATTACK, REGISTRY, SIGMA, TOKEN_SHAPES,
                                        atlas_yaml_ids, atlas_yaml_relationships, attack_flow_separate,
                                        attack_ids, needs_sources, reach)

ROOT = Path(__file__).resolve().parents[1]
GAP_JSON = ROOT / "kavach_kg" / "data" / "kg_gaps_v1.json"
GAP_MD = ROOT / "docs" / "knowledge-graph-gaps.md"
V1_GRAPH = ROOT / "kavach_kg" / "data" / "kg_v1.json"
V1_SHA256 = "65d31e8792600bc811e84dc152cd6f1d733ea28f6ed4814ed059c85f14b5530a"   # new-only join 6 Dec 2026: rebuilt after the Sigma, gitleaks, CHANNEL and new NAVIGATOR entries were loaded (was 170f39832b7a...)   # new-only base 6 Dec 2026: rebuilt after 90 old rules retired (was 5a1543499de2...)   # map-union: registry test names for recorded-value-to-ungrounded (was 5866a5902b9a...)   # rebuilt 5 Dec 2026 after join 4 (was 1fa5d646d702...)   # rebuilt 4 Dec 2026 from the current registry, again after joining (owner decisions); accepted on kg-v1 (a199ef7): b964fd1fba51...
FLOW_KINDS = {"action", "condition", "AND_operator", "OR_operator"}


# ----------------------------------------------------------- separate parsers (test side only)
def atlas_yaml_names_and_refs():
    """id -> name, and technique id -> ATT&CK cross-reference id, by line scan of the official YAML."""
    names, refs, cur, section, in_ref, in_name = {}, {}, None, None, False, False

    def unquote(v):
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
            v = v[1:-1].replace("''", "'") if v[0] == "'" else v[1:-1]
        return v

    for line in ATLAS_YAML.read_text(encoding="utf-8").splitlines():
        if in_name:                       # a long name folded onto the next line(s)
            m = re.match(r"^      (\S.*)$", line)
            if m:
                names[cur] = names[cur] + " " + m.group(1).strip()
                continue
            names[cur] = unquote(names[cur])
            in_name = False
        m = re.match(r"^([a-z-]+):\s*$", line)
        if m:
            section, cur = m.group(1), None
            continue
        m = re.match(r"^  (AML\.[A-Z]+\d+(?:\.\d+)?):\s*$", line)
        if m and section in ("tactics", "techniques", "mitigations", "case-studies"):
            cur, in_ref = m.group(1), False
            continue
        if cur is None or section == "relationships":
            continue
        m = re.match(r"^    name: (.*)$", line)
        if m:
            names[cur] = m.group(1).strip()
            in_name = True
            continue
        if re.match(r"^    attack-reference:\s*$", line):
            in_ref = True
            continue
        m = re.match(r"^      id: (\S+)\s*$", line)
        if m and in_ref and section == "techniques":
            refs[cur] = m.group(1)
            in_ref = False
            continue
        if re.match(r"^    \S", line):
            in_ref = False
    return names, refs


def attack_separate():
    """ATT&CK names, tactics, parents and analytic counts, by a second reading of the STIX file."""
    objs = json.loads(ATTACK.read_text(encoding="utf-8"))["objects"]

    def ext(o):
        return [r["external_id"] for r in o["external_references"] if r.get("source_name") == "mitre-attack"][0]

    by = {o["id"]: o for o in objs}
    short = {o["x_mitre_shortname"]: (ext(o), o["name"]) for o in objs if o["type"] == "x-mitre-tactic"}
    names, tactics, flags, parent, analytics = {}, defaultdict(set), {}, {}, defaultdict(int)
    for o in objs:
        if o["type"] == "attack-pattern":
            names[ext(o)] = o["name"]
            flags[ext(o)] = (bool(o.get("revoked")), bool(o.get("x_mitre_deprecated")))
            for ph in o.get("kill_chain_phases", []):
                if ph["kill_chain_name"] == "mitre-attack":
                    tactics[ext(o)].add(short[ph["phase_name"]])
    for o in objs:
        if o["type"] != "relationship" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        if o["relationship_type"] == "subtechnique-of":
            parent[ext(by[o["source_ref"]])] = ext(by[o["target_ref"]])
        elif o["relationship_type"] == "detects" and by[o["source_ref"]]["type"] == "x-mitre-detection-strategy":
            analytics[ext(by[o["target_ref"]])] += len(by[o["source_ref"]].get("x_mitre_analytic_refs", []))
    return names, tactics, flags, parent, dict(analytics)


def rule_links_separate():
    """technique id -> link type -> set of active rule ids, re-derived from registry, Sigma and Atomic files."""
    rules = [r for r in json.loads(REGISTRY.read_text(encoding="utf-8"))["rules"] if r["status"] == "active"]
    a_tech, _ = attack_ids()
    official = a_tech | atlas_yaml_ids()["techniques"]
    sigma = {}
    for root, dirs, names in os.walk(SIGMA):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for n in sorted(names):
            if n.endswith(".yml"):
                text = (Path(root) / n).read_text(encoding="utf-8", errors="replace")
                m = re.search(r"^id:\s*([0-9a-fA-F-]{36})\s*$", text, re.M)
                if m:
                    sigma.setdefault(m.group(1).lower(), text)
    atomic = {}
    for p in sorted((ATOMIC / "atomics").glob("T*/T*.yaml")):
        text = p.read_text(encoding="utf-8", errors="replace")
        m = re.search(r"^attack_technique:\s*(\S+)\s*$", text, re.M)
        for guid in re.findall(r"auto_generated_guid:\s*([0-9a-fA-F-]{36})", text):
            atomic.setdefault(guid.lower(), m.group(1))
    out = defaultdict(lambda: defaultdict(set))
    for r in rules:
        for sid in r["standard_ids"]:
            if sid in official:
                out[sid]["direct"].add(r["id"])
        for s in r["sources"]:
            if s["type"] == "sigma" and s["id"].lower() in sigma:
                for tag in re.findall(r"^\s*-\s*attack\.(t\d{4}(?:\.\d{3})?)\s*$", sigma[s["id"].lower()], re.M | re.I):
                    if tag.upper() in official:
                        out[tag.upper()]["via-sigma-tag"].add(r["id"])
            if s["type"] == "atomic" and atomic.get(s["id"].lower()) in official:
                out[atomic[s["id"].lower()]]["via-atomic-test"].add(r["id"])
    return out, official


def flow_step_ids():
    """(flow stem, instance) -> kind, for every flow node of the Attack Flow corpus."""
    out = {}
    for path in sorted(AF_CORPUS.glob("*.afb")):
        for o in json.loads(path.read_text(encoding="utf-8"))["objects"]:
            if o["id"] in FLOW_KINDS:
                out[(path.name[:-4], o["instance"])] = o["id"]
    return out


@pytest.fixture(scope="module")
def view():
    return json.loads(GAP_JSON.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def truth():
    """Everything the gap view should say, worked out from the sources by the separate parsers."""
    rels = atlas_yaml_relationships()
    a_names, a_refs = atlas_yaml_names_and_refs()
    k_names, k_tactics, k_flags, k_parent, k_analytics = attack_separate()
    links, official = rule_links_separate()
    parent = dict(k_parent)
    tactics = defaultdict(set, {t: set(v) for t, v in k_tactics.items()})
    mitig = defaultdict(set)
    step_tech, step_chain, adj, step_tactic = {}, {}, defaultdict(set), {}
    all_steps = defaultdict(set)
    for it in rels:
        typ = it.get("relationship-type")
        if typ == "specializes":
            parent[it["source"]] = it["target"]
        elif typ == "achieves":
            tactics[it["source"]].add((it["target"], a_names[it["target"]]))
        elif typ == "mitigates":
            mitig[it["target"]].add((it["source"], a_names[it["source"]]))
        elif typ == "employs":
            s = "step:atlas:%s:%s" % (it["source"], it["step-id"])
            c = "chain:atlas:" + it["source"]
            step_tech[s], step_chain[s], step_tactic[s] = it["target"], c, it.get("tactic")
            all_steps[c].add(s)
            for nxt in it["leads-to"]:
                adj[s].add("step:atlas:%s:%s" % (it["source"], nxt))
    af_edges, af_stated = attack_flow_separate()
    for (stem, inst), _kind in flow_step_ids().items():
        all_steps["chain:af:" + stem].add("step:af:%s:%s" % (stem, inst))
    for stem, a, b in af_edges:
        adj["step:af:%s:%s" % (stem, a)].add("step:af:%s:%s" % (stem, b))
    for (stem, inst), t in af_stated.items():
        s = "step:af:%s:%s" % (stem, inst)
        step_tech[s], step_chain[s] = t, "chain:af:" + stem

    def has(t, lt):
        return bool(links.get(t, {}).get(lt))

    def kind(t):
        if t not in official:
            return "none"
        p = parent.get(t)
        if has(t, "direct"):
            return "direct"
        if p and has(p, "direct"):
            return "direct-via-parent"
        if has(t, "via-sigma-tag") or has(t, "via-atomic-test"):
            return "weaker"
        if p and (has(p, "via-sigma-tag") or has(p, "via-atomic-test")):
            return "weaker-via-parent"
        return "none"

    names = dict(k_names)
    names.update({t: a_names[t] for t in atlas_yaml_ids()["techniques"]})
    return {"step_tech": step_tech, "step_chain": step_chain, "adj": adj, "all_steps": all_steps,
            "step_tactic": step_tactic, "parent": parent, "tactics": tactics, "mitig": mitig, "refs": a_refs,
            "analytics": k_analytics, "links": links, "official": official, "kind": kind, "names": names,
            "flags": k_flags, "chain_names": a_names}


# =========================================================================================== G1
@needs_sources
def test_g1_per_technique_counts_and_links_equal_a_separate_parse(view, truth):
    steps, chains = defaultdict(int), defaultdict(set)
    for s, t in truth["step_tech"].items():
        if t in truth["official"]:
            steps[t] += 1
            chains[t].add(truth["step_chain"][s])
    rows = {r["technique"]: r for r in view["techniques"]}
    assert set(rows) == set(steps)
    diffs = []
    for t, r in rows.items():
        want_kind = truth["kind"](t)
        p = truth["parent"].get(t)
        checks = [
            ("steps", r["steps"], steps[t]),
            ("chains", r["chains"], len(chains[t])),
            ("cover_kind", r["cover_kind"], want_kind),
            ("covered", r["covered"], want_kind in ("direct", "direct-via-parent")),
            ("parents", r["parents"], [p] if p else []),
        ]
        for lt in gaps.LINK_TYPES:
            checks.append(("rule_links." + lt, r["rule_links"][lt], sorted(truth["links"].get(t, {}).get(lt, ()))))
            checks.append(("rule_links_on_parent." + lt, r["rule_links_on_parent"][lt],
                           sorted(truth["links"].get(p, {}).get(lt, ())) if p else []))
        diffs += [(t, name, got, want) for name, got, want in checks if got != want]
    assert diffs == []


@needs_sources
def test_g1_k_of_n_and_every_step_mark_equal_a_separate_parse(view, truth):
    diffs = []
    assert {c["chain"] for c in view["chains"]} == set(truth["all_steps"])
    for c in view["chains"]:
        cid = c["chain"]
        got_steps = {s["step"] for s in c["steps"]}
        if got_steps != truth["all_steps"][cid] or len(c["steps"]) != len(got_steps):
            diffs.append((cid, "step set"))
        n = k = kw = 0
        for s in c["steps"]:
            stated = truth["step_tech"].get(s["step"])
            if s["technique_stated"] != stated:
                diffs.append((s["step"], "technique_stated", s["technique_stated"], stated))
            if s["leads_to"] != sorted(truth["adj"].get(s["step"], ())):
                diffs.append((s["step"], "leads_to"))
            if stated is None:
                if s["covered"] is not None or s["cover_kind"] is not None:
                    diffs.append((s["step"], "unlabelled step carries a mark"))
                continue
            n += 1
            kd = truth["kind"](stated)
            k += kd in ("direct", "direct-via-parent")
            kw += kd != "none"
            if s["cover_kind"] != kd or s["covered"] != (kd in ("direct", "direct-via-parent")):
                diffs.append((s["step"], "cover", s["cover_kind"], kd))
            want_t = stated if stated in truth["official"] else None
            if s["technique"] != want_t:
                diffs.append((s["step"], "technique", s["technique"], want_t))
        if (c["n"], c["k"], c["k_with_weaker_links"]) != (n, k, kw):
            diffs.append((cid, "k/n", (c["k"], c["k_with_weaker_links"], c["n"]), (k, kw, n)))
    assert diffs == []


@needs_sources
def test_g1_steps_are_listed_in_the_stated_order(view, truth):
    for c in view["chains"]:
        pos = {s["step"]: i for i, s in enumerate(c["steps"])}
        back = [(a, b) for a in pos for b in truth["adj"].get(a, ()) if a != b and pos[b] < pos[a]]
        cyclic = any(a in reach(truth["adj"], a) for a in pos)
        assert c["order_has_cycle"] == cyclic, c["chain"]
        if not cyclic:
            assert back == [], c["chain"]


@needs_sources
def test_g1_what_would_help_arithmetic_equals_a_separate_parse(view, truth):
    covered = lambda t: truth["kind"](t) in ("direct", "direct-via-parent")  # noqa: E731
    k_now = defaultdict(int)
    per = defaultdict(lambda: defaultdict(int))             # technique -> chain -> its steps
    for s, t in truth["step_tech"].items():
        if t in truth["official"]:
            per[t][truth["step_chain"][s]] += 1
            k_now[truth["step_chain"][s]] += covered(t)
    children = defaultdict(set)
    for child, p in truth["parent"].items():
        children[p].add(child)
    family = set(view["headline"]["family_chains"])
    diffs = []
    for r in view["techniques"]:
        t = r["technique"]
        if covered(t):
            if "if_a_rule_existed" in r or "sources_state" in r:
                diffs.append((t, "covered technique carries gap fields"))
            continue
        gain = defaultdict(int)
        for cand in [t] + sorted(c for c in children[t] if not covered(c)):
            for ch, cnt in per.get(cand, {}).items():
                gain[ch] += cnt
        want = {"steps_gaining": sum(gain.values()), "chains_gaining_a_covered_step": len(gain),
                "chains_newly_at_2": sum(1 for ch, g in gain.items() if k_now[ch] < 2 <= k_now[ch] + g),
                "chains_newly_at_3": sum(1 for ch, g in gain.items() if k_now[ch] < 3 <= k_now[ch] + g),
                "chains_newly_at_4": sum(1 for ch, g in gain.items() if k_now[ch] < 4 <= k_now[ch] + g),
                "family_chains_gaining": sum(1 for ch in gain if ch in family)}
        if r["if_a_rule_existed"] != want:
            diffs.append((t, r["if_a_rule_existed"], want))
    assert diffs == []


@needs_sources
def test_g1_headline_numbers_equal_a_separate_parse(view, truth):
    h = view["headline"]
    used = {t for t in truth["step_tech"].values() if t in truth["official"]}
    cov = {t for t in used if truth["kind"](t) in ("direct", "direct-via-parent")}
    assert h["techniques_used"] == len(used) and h["techniques_covered"] == len(cov)
    assert h["techniques_not_covered"] == len(used) - len(cov)
    assert h["by_framework"]["atlas"] == {"used": sum(t.startswith("AML.") for t in used), "covered": sum(t.startswith("AML.") for t in cov)}
    assert h["by_framework"]["attack"] == {"used": sum(not t.startswith("AML.") for t in used), "covered": sum(not t.startswith("AML.") for t in cov)}
    for kd, cnt in h["by_cover_kind"].items():
        assert cnt == sum(1 for t in used if truth["kind"](t) == kd), kd
    k = defaultdict(int)
    for s, t in truth["step_tech"].items():
        k[truth["step_chain"][s]] += truth["kind"](t) in ("direct", "direct-via-parent")
    assert h["steps_with_a_technique"] == len(truth["step_tech"]) and h["steps_covered"] == sum(k.values())
    assert h["chains"] == len(truth["all_steps"])
    for n in (2, 3, 4):
        assert h["chains_with_at_least_%d_covered_steps" % n] == sum(1 for v in k.values() if v >= n)
    chains_of = defaultdict(set)
    steps_of = defaultdict(int)
    for s, t in truth["step_tech"].items():
        chains_of[t].add(truth["step_chain"][s])
        steps_of[t] += 1
    want_top = sorted((t for t in used - cov), key=lambda t: (-len(chains_of[t]), -steps_of[t], t))[:10]
    assert [r["technique"] for r in h["top_10_uncovered_by_chains"]] == want_top
    assert [(r["chains"], r["steps"]) for r in h["top_10_uncovered_by_chains"]] == [(len(chains_of[t]), steps_of[t]) for t in want_top]
    # the family, by a separate walk of the stated edges
    fam_src = {"AML.T0051"} | {t for t, p in truth["parent"].items() if p == "AML.T0051"}
    fam_dst = {"AML.T0086", "AML.T0101"} | {t for t, p in truth["parent"].items() if p in ("AML.T0086", "AML.T0101")}
    want_fam = {truth["step_chain"][s] for s, t in truth["step_tech"].items() if t in fam_src
                and any(truth["step_tech"].get(b) in fam_dst and b != s for b in reach(truth["adj"], s))}
    assert set(h["family_chains"]) == want_fam
    assert {c["chain"] for c in view["chains"] if c["in_prompt_injection_family"]} == want_fam
    unresolved = defaultdict(set)
    for s, t in truth["step_tech"].items():
        if t not in truth["official"]:
            unresolved[t].add(s)
    assert {u["stated"]: set(u["steps"]) for u in view["unresolved_step_labels"]} == dict(unresolved)


# =========================================================================================== G2
@needs_sources
def test_g2_names_tactics_mitigations_and_cross_references_are_copied_as_stated(view, truth):
    diffs = []
    for r in view["techniques"]:
        t = r["technique"]
        if r["name"] != truth["names"][t]:
            diffs.append((t, "name", r["name"], truth["names"][t]))
        if {(x["id"], x["name"]) for x in r["tactics"]} != truth["tactics"].get(t, set()):
            diffs.append((t, "tactics"))
        if r["framework"] == "attack" and (r["revoked"], r["deprecated"]) != truth["flags"][t]:
            diffs.append((t, "flags"))
        if r["covered"]:
            continue
        st = r["sources_state"]
        want_m = truth["mitig"].get(t, set()) if t.startswith("AML.") else set()
        if {(m["id"], m["name"]) for m in st["atlas_mitigations"]} != want_m or len(st["atlas_mitigations"]) != len(want_m):
            diffs.append((t, "mitigations"))
        ref = st["atlas_attack_reference"]
        want_ref = truth["refs"].get(t) if t.startswith("AML.") else None
        if (ref["id"] if ref else None) != want_ref:
            diffs.append((t, "attack-reference", ref, want_ref))
        if ref and ref["attack_analytics"] != truth["analytics"].get(ref["id"], 0):
            diffs.append((t, "analytics", ref["attack_analytics"], truth["analytics"].get(ref["id"], 0)))
    for c in view["chains"]:
        if c["chain"].startswith("chain:atlas:") and c["name"] != truth["chain_names"][c["chain"][len("chain:atlas:"):]]:
            diffs.append((c["chain"], "name"))
        for s in c["steps"]:
            if s["step"].startswith("step:atlas:") and s["tactic_stated"] != truth["step_tactic"][s["step"]]:
                diffs.append((s["step"], "tactic_stated"))
    assert diffs == []


def test_g2_every_row_carries_its_source(view):
    known = {"attack", "atlas", "attack-flow", "registry", "sigma", "atomic"}

    def ok(src):
        return isinstance(src, dict) and src.get("file") in known and bool(src.get("ref"))

    bad = [r["technique"] for r in view["techniques"] if not ok(r["src"]) or not all(ok(t["src"]) for t in r["tactics"])]
    for r in view["techniques"]:
        if not r["covered"]:
            st = r["sources_state"]
            bad += [m["id"] for m in st["atlas_mitigations"] if not ok(m["src"])]
            ref = st["atlas_attack_reference"]
            if ref and (not ok(ref["src"]) or (ref["attack_analytics"] > 0 and not ok(ref["attack_analytics_src"]))):
                bad.append(r["technique"] + " ref")
    for c in view["chains"]:
        if not ok(c["src"]):
            bad.append(c["chain"])
        bad += [s["step"] for s in c["steps"] if not ok(s["src"])]
    assert bad == []
    assert set(view["sources"]) == {"graph", "atlas", "attack"} and all(len(v["sha256"]) == 64 for v in view["sources"].values())


def test_g2_no_column_of_our_own_judgement(view):
    """The set of columns is fixed. Anything else (observable, severity, priority, score, verdict ...) fails."""
    tech_keys = {"technique", "name", "framework", "src", "revoked", "deprecated", "tactics", "parents", "steps", "chains",
                 "rule_links", "rule_links_on_parent", "cover_kind", "covered"}
    gap_keys = {"if_a_rule_existed", "sources_state"}
    for r in view["techniques"]:
        assert set(r) == (tech_keys if r["covered"] else tech_keys | gap_keys), r["technique"]
        if not r["covered"]:
            assert set(r["if_a_rule_existed"]) == {"steps_gaining", "chains_gaining_a_covered_step", "chains_newly_at_2",
                                                   "chains_newly_at_3", "chains_newly_at_4", "family_chains_gaining"}
            assert all(isinstance(v, int) for v in r["if_a_rule_existed"].values())
            assert set(r["sources_state"]) == {"atlas_mitigations", "atlas_attack_reference"}
    chain_keys = {"chain", "name", "origin", "src", "in_prompt_injection_family", "k", "k_with_weaker_links", "n",
                  "order_has_cycle", "steps"}
    step_keys = {"step", "step_kind", "technique_stated", "technique", "technique_name", "tactic_stated", "covered",
                 "cover_kind", "leads_to", "src"}
    for c in view["chains"]:
        assert set(c) == chain_keys
        assert all(set(s) == step_keys for s in c["steps"])
    assert set(view) == {"schema", "about", "definitions", "sources", "headline", "unresolved_step_labels", "techniques", "chains"}
    text = GAP_JSON.read_text(encoding="utf-8").lower() + GAP_MD.read_text(encoding="utf-8").lower()
    for word in ('"observable"', '"visible"', '"severity"', '"priority"', '"score"', '"verdict"', '"feasible"', '"recommend'):
        assert word not in text, word


def test_g2_table_matches_the_json(view):
    md = GAP_MD.read_text(encoding="utf-8")
    assert md == gaps.render_markdown(view)
    for r in view["headline"]["top_10_uncovered_by_chains"]:
        assert "| %s | " % r["technique"] in md
    for c in view["chains"]:
        if c["in_prompt_injection_family"]:
            assert "Covered: **%d of %d** steps" % (c["k"], c["n"]) in md


def test_queries_positive_and_negative(view):
    gv = gaps.GapView(view)
    assert gv.technique("AML.T0086")["covered"] is True and "if_a_rule_existed" not in gv.technique("AML.T0086")
    top = gv.what_would_help_most(top=5)
    assert len(top) == 5 and all(not r["covered"] for r in top)
    gains = [r["if_a_rule_existed"]["chains_gaining_a_covered_step"] for r in gv.what_would_help_most()]
    assert gains == sorted(gains, reverse=True) and len(gains) == view["headline"]["techniques_not_covered"]
    assert all(r["framework"] == "atlas" for r in gv.what_would_help_most(framework="atlas"))
    assert gv.technique("T9999") is None and gv.chain("AML.CS9999") is None and gv.chain("chain:ours:made-up") is None
    assert gv.chain("AML.CS0037")["k"] == gv.chain("chain:atlas:AML.CS0037")["k"]
    assert len(gv.family_chains()) == len(view["headline"]["family_chains"])
    assert gv.what_would_help_most(framework="no-such-framework") == []


# =========================================================================================== G3
@pytest.mark.xfail(strict=True, reason="kg_v1.json was rebuilt from the current rule registry on 4 Dec 2026 (owner decision), so it is no longer the file of branch kg-v1; the hash above is the rebuilt file's")
def test_g3_version_1_graph_file_is_byte_identical():
    assert hashlib.sha256(V1_GRAPH.read_bytes()).hexdigest() == V1_SHA256
    try:
        done = subprocess.run(["git", "diff", "--name-only", "kg-v1", "--", "kavach_kg/data/kg_v1.json", "kavach_kg/build.py",
                               "kavach_kg/graph.py", "kavach_kg/verify.py", "kavach_kg/data/atlas-2026.11.slim.json",
                               "tests/test_knowledge_graph.py"], cwd=ROOT, capture_output=True, text=True, timeout=60)
    except OSError:
        pytest.skip("git not available")
    if done.returncode != 0:
        pytest.skip("branch kg-v1 not available here")
    assert done.stdout.strip() == ""


# =========================================================================================== G4
def test_g4_decision_path_does_not_name_the_gap_view_and_is_unchanged():
    offenders = [str(p.relative_to(ROOT)) for top in ("kavach", "scripts") for p in (ROOT / top).rglob("*.py")
                 if "kavach_kg" in p.read_text(encoding="utf-8", errors="replace")]
    assert offenders == []
    pattern = re.compile(r"^\s*(?:import|from)\s+kavach(?:\.|\s)", re.M)
    assert not pattern.search((ROOT / "kavach_kg" / "gaps.py").read_text(encoding="utf-8"))
    try:
        done = subprocess.run(["git", "diff", "--name-only", "step1-L-accepted", "--", "kavach", "scripts"], cwd=ROOT,
                              capture_output=True, text=True, timeout=60)
    except OSError:
        pytest.skip("git not available")
    if done.returncode != 0:
        pytest.skip("tag step1-L-accepted not available here")
    assert done.stdout.strip() == ""


def test_g4_information_only():
    text = (ROOT / "kavach_kg" / "gaps.py").read_text(encoding="utf-8")
    assert not re.search(r"\b(BLOCK|ESCALATE|ALLOW)\b", text)
    assert "os.environ" not in text and "getenv(" not in text


# =========================================================================================== G5
@needs_sources
def test_g5_two_builds_are_byte_identical_offline(monkeypatch):
    def no_network(*a, **k):
        raise AssertionError("the gap build tried to open a network socket")

    monkeypatch.setattr(socket, "socket", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)
    v1, v2 = gaps.build_gaps(), gaps.build_gaps()
    assert gaps.dumps(v1) == gaps.dumps(v2) and gaps.render_markdown(v1) == gaps.render_markdown(v2)
    assert gaps.dumps(v1).encode() == GAP_JSON.read_bytes()
    assert gaps.render_markdown(v1).encode() == GAP_MD.read_bytes()


@needs_sources
def test_g5_same_bytes_under_different_hash_seeds(tmp_path):
    seen = set()
    for seed in ("0", "1", "12345"):
        j, m = tmp_path / ("g-%s.json" % seed), tmp_path / ("g-%s.md" % seed)
        env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
        env["PYTHONHASHSEED"] = seed
        done = subprocess.run([sys.executable, "-I", str(ROOT / "kavach_kg" / "gaps.py"), "--out", str(j), "--markdown", str(m)],
                              capture_output=True, text=True, timeout=600, env=env)
        assert done.returncode == 0, done.stderr[-2000:]
        seen.add((hashlib.sha256(j.read_bytes()).hexdigest(), hashlib.sha256(m.read_bytes()).hexdigest()))
    assert seen == {(hashlib.sha256(GAP_JSON.read_bytes()).hexdigest(), hashlib.sha256(GAP_MD.read_bytes()).hexdigest())}


def test_g5_outputs_have_no_timestamp_or_machine_path():
    for p in (GAP_JSON, GAP_MD):
        text = p.read_text(encoding="utf-8")
        assert "/Users/" not in text and "built_at" not in text and "generated_at" not in text


# =========================================================================================== G6
@needs_sources
def test_g6_the_build_opens_only_the_three_source_files(monkeypatch):
    opened = []
    real_open = builtins.open

    def spy(file, *a, **k):
        opened.append(str(file))
        return real_open(file, *a, **k)

    monkeypatch.setattr(builtins, "open", spy)
    gaps.build_gaps()
    allowed = {str(V1_GRAPH), str(ROOT / "kavach_kg" / "data" / "atlas-2026.11.slim.json"), str(ATTACK)}
    assert set(opened) == allowed


def test_g6_code_names_no_test_dataset():
    text = (ROOT / "kavach_kg" / "gaps.py").read_text(encoding="utf-8").lower()
    for word in ("hills", "linuxarena", "agentdyn", "dtap", "swe-chat", "swechat", "tamas", "basharena",
                 "agentdojo", "real-pi", "evaluation/"):
        assert word not in text.replace("no test dataset is read", ""), word


# =========================================================================================== G7
def test_g7_no_token_shaped_strings_in_the_outputs():
    shapes = [re.compile(s) for s in TOKEN_SHAPES]
    for r in json.loads(REGISTRY.read_text(encoding="utf-8"))["rules"]:
        if r["status"] == "active" and any(s["type"] == "gitleaks" for s in r["sources"]) and (r.get("pattern") or {}).get("regex"):
            try:
                shapes.append(re.compile(r["pattern"]["regex"]))
            except re.error:
                pass
    assert len(shapes) > len(TOKEN_SHAPES)
    for p in (GAP_JSON, GAP_MD):
        text = p.read_text(encoding="utf-8")
        assert [(s.pattern[:40], m.group(0)[:12]) for s in shapes for m in [s.search(text)] if m] == [], p.name


def test_g7_no_new_dependency():
    text = (ROOT / "kavach_kg" / "gaps.py").read_text(encoding="utf-8")
    import ast

    imported = set()
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "argparse", "hashlib", "json", "sys", "collections", "pathlib", "kavach_kg"}
    try:
        done = subprocess.run(["git", "diff", "--name-only", "kg-v1", "--", "requirements.txt", "requirements-kg.txt",
                               "requirements-ai.txt", "requirements-research.txt"], cwd=ROOT, capture_output=True, text=True, timeout=60)
    except OSError:
        pytest.skip("git not available")
    if done.returncode != 0:
        pytest.skip("branch kg-v1 not available here")
    assert done.stdout.strip() == ""
