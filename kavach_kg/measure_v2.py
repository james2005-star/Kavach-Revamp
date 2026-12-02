"""Counts on the v2 graph, as set out in docs/knowledge-graph-v2-measurement-plan.md. Information only.

Per chain: n = steps that state a technique; k = of those, steps whose technique id an active Kavach
rule cites exactly (edge ``direct``, from ``standard_ids``). Reported as k and n; there is no yes/no
"covered" verdict and no pass or fail line. Other readings are separate columns and never mixed into k.

Usage:
    python -I kavach_kg/measure_v2.py [--graph FILE] [--out FILE] [--markdown FILE]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from kavach_kg.graph import KG  # noqa: E402

GRAPH = REPO / "kavach_kg" / "data" / "kg_v2.json"
OUT = REPO / "kavach_kg" / "data" / "kg_v2_k_of_n.json"
MD = REPO / "docs" / "knowledge-graph-v2-k-of-n.md"
T = len("technique:")


def _dist(xs: list[int]) -> dict:
    return {"min": min(xs), "median": statistics.median(xs), "max": max(xs)}


def measure(kg: KG) -> dict:
    rules = sorted(n for n, d in kg.nodes.items() if d["kind"] == "rule")
    cited = {lt: {e["target"] for r in rules for e in kg.out(r, lt)} for lt in ("direct", "via-sigma-tag", "via-atomic-test")}
    direct = cited["direct"]
    any_link = direct | cited["via-sigma-tag"] | cited["via-atomic-test"]
    xref = {e["source"]: e["target"] for e in kg.edges if e["type"] == "attack-reference"}

    rows, chain_tech = [], defaultdict(set)
    tech_steps, tech_chains = Counter(), defaultdict(set)
    for c in kg.chains():
        n = k = k_any = k_xref = k_parent = 0
        for s in kg.steps_of(c):
            if not kg.nodes[s].get("technique_stated"):
                continue
            n += 1
            t = kg.step_technique(s)
            if t is None:
                continue
            tech_steps[t] += 1
            tech_chains[t].add(c)
            k += t in direct
            k_any += t in any_link
            k_xref += (t in direct) or (xref.get(t) in direct)
            k_parent += (t in direct) or any(p in direct for p in kg.parents(t))
        rows.append({"chain": c, "source": "atlas" if c.startswith("chain:atlas:") else "attack-flow",
                     "name": kg.nodes[c]["name"], "n": n, "k": k,
                     "k_with_sigma_or_atomic_link": k_any, "k_with_atlas_attack_reference": k_xref,
                     "k_v1_parent_reading": k_parent})

    def dists(sel):
        sub = [r for r in rows if sel(r)]
        return {"chains": len(sub), "k": _dist([r["k"] for r in sub]), "n": _dist([r["n"] for r in sub]),
                "chains_by_k": {str(k): v for k, v in sorted(Counter(r["k"] for r in sub).items())}}

    chain_techs = sorted(tech_steps)
    no_rule = [t for t in chain_techs if t not in direct]
    return {
        "definition": {
            "n": "steps of the chain that state a technique",
            "k": "of those, steps whose stated technique id is cited exactly in standard_ids of at least one "
                 "active Kavach rule (edge type direct)",
            "k_with_sigma_or_atomic_link": "k, also counting a technique reached through a Sigma tag or Atomic "
                                           "test the rule cites (separate reading)",
            "k_with_atlas_attack_reference": "k, also counting an ATLAS step whose technique's attack-reference "
                                             "is cited exactly (separate reading)",
            "k_v1_parent_reading": "k, also counting a step on a stated sub-technique of a cited technique; v1's "
                                   "reading, no source states it; for comparison only",
        },
        "totals": {
            "chains": len(rows),
            "steps_stating_a_technique": sum(r["n"] for r in rows),
            "steps_k": sum(r["k"] for r in rows),
            "steps_k_with_sigma_or_atomic_link": sum(r["k_with_sigma_or_atomic_link"] for r in rows),
            "steps_k_with_atlas_attack_reference": sum(r["k_with_atlas_attack_reference"] for r in rows),
            "steps_k_v1_parent_reading": sum(r["k_v1_parent_reading"] for r in rows),
            "distinct_techniques_in_chain_steps": len(chain_techs),
            "of_which_atlas": sum(1 for t in chain_techs if t.startswith("technique:AML.")),
            "distinct_chain_techniques_cited_exactly_by_a_rule": len(chain_techs) - len(no_rule),
            "distinct_chain_techniques_with_no_rule": len(no_rule),
        },
        "distribution": {"all": dists(lambda r: True), "atlas": dists(lambda r: r["source"] == "atlas"),
                         "attack-flow": dists(lambda r: r["source"] == "attack-flow")},
        "chains": rows,
        "chain_techniques_with_no_rule": [
            {"technique": t[T:], "name": kg.nodes[t]["name"], "steps": tech_steps[t], "chains": len(tech_chains[t]),
             "detection_strategies": len(kg.into(t, "detects")), "atlas_mitigations": len(kg.into(t, "mitigates")),
             "attack_reference": xref[t][T:] if t in xref else None}
            for t in sorted(no_rule, key=lambda t: (-len(tech_chains[t]), -tech_steps[t], t))],
        "graph_counts": kg.meta["counts"],
    }


def markdown(m: dict, graph_sha: str) -> str:
    t, d = m["totals"], m["distribution"]
    L = ["# Knowledge graph v2: k of n per chain", "",
         "Generated by `kavach_kg/measure_v2.py` from `kavach_kg/data/kg_v2.json` (sha256 `%s`). "
         "Do not edit by hand. Plan: `docs/knowledge-graph-v2-measurement-plan.md`." % graph_sha, "",
         "n = steps of the chain that state a technique. k = of those, steps whose technique id an active "
         "Kavach rule cites exactly (`standard_ids`). These are counts, not a verdict.", "",
         "The last three columns are other readings, never mixed into k: `+sig/atm` also counts a technique "
         "reached through a Sigma tag or Atomic test the rule cites; `+xref` also counts an ATLAS step whose "
         "`attack-reference` is cited; `v1 parent` also counts a sub-technique of a cited technique (v1's "
         "reading; no source states it).", "",
         "## Distribution", "", "| Chains | count | k min / median / max | n min / median / max |", "|---|---|---|---|"]
    for key in ("all", "atlas", "attack-flow"):
        x = d[key]
        L.append("| %s | %d | %s / %s / %s | %s / %s / %s |" % (key, x["chains"], x["k"]["min"], x["k"]["median"],
                 x["k"]["max"], x["n"]["min"], x["n"]["median"], x["n"]["max"]))
    L += ["", "Chains by k (all): " + ", ".join("k=%s: %d" % (k, v) for k, v in d["all"]["chains_by_k"].items()), "",
          "Totals: %d steps state a technique; %d counted in k; %d with Sigma/Atomic links; %d with the ATLAS "
          "cross-reference; %d under v1's parent reading." % (t["steps_stating_a_technique"], t["steps_k"],
           t["steps_k_with_sigma_or_atomic_link"], t["steps_k_with_atlas_attack_reference"], t["steps_k_v1_parent_reading"]),
          "", "Techniques used in chain steps: %d (ATLAS %d). Cited exactly by a rule: %d. With no rule: %d." % (
              t["distinct_techniques_in_chain_steps"], t["of_which_atlas"],
              t["distinct_chain_techniques_cited_exactly_by_a_rule"], t["distinct_chain_techniques_with_no_rule"]),
          "", "## Per chain", "", "| Chain | Source | k | n | +sig/atm | +xref | v1 parent |", "|---|---|---|---|---|---|---|"]
    for r in sorted(m["chains"], key=lambda r: (-r["k"], -r["n"], r["chain"])):
        L.append("| %s | %s | %d | %d | %d | %d | %d |" % (r["name"].replace("|", "/"), r["source"], r["k"], r["n"],
                 r["k_with_sigma_or_atomic_link"], r["k_with_atlas_attack_reference"], r["k_v1_parent_reading"]))
    L += ["", "## Techniques in chain steps that no rule cites", "",
          "Sorted by chains, then steps. `DET` = ATT&CK detection strategies; `Mit.` = ATLAS mitigations; "
          "`xref` = the ATLAS `attack-reference`.", "",
          "| Technique | Name | Chains | Steps | DET | Mit. | xref |", "|---|---|---|---|---|---|---|"]
    for x in m["chain_techniques_with_no_rule"]:
        L.append("| %s | %s | %d | %d | %d | %d | %s |" % (x["technique"], x["name"].replace("|", "/"), x["chains"],
                 x["steps"], x["detection_strategies"], x["atlas_mitigations"], x["attack_reference"] or ""))
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--graph", type=Path, default=GRAPH)
    ap.add_argument("--out", type=Path, default=OUT)
    ap.add_argument("--markdown", type=Path, default=MD)
    a = ap.parse_args(argv)
    sha = hashlib.sha256(a.graph.read_bytes()).hexdigest()
    m = measure(KG.load(a.graph))
    m["graph_sha256"] = sha
    a.out.write_text(json.dumps(m, indent=1, sort_keys=True, ensure_ascii=True) + "\n", encoding="utf-8")
    a.markdown.write_text(markdown(m, sha), encoding="utf-8")
    print(json.dumps({"totals": m["totals"], "distribution": m["distribution"]}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
