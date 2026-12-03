"""Print the numbers the v1 report quotes, straight from the generated graph. Information only.

    python -I kavach_kg/report_numbers.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from kavach_kg.graph import KG, RULE_LINK_TYPES  # noqa: E402

INJECTION = "AML.T0051"
AGENT_TOOL_EFFECTS = ("AML.T0086", "AML.T0101")


def numbers() -> dict:
    kg = KG.load()
    rules = sorted(n[len("rule:"):] for n, d in kg.nodes.items() if d["kind"] == "rule")
    s = kg.rule_link_summary()
    out = {
        "counts": kg.meta["counts"],
        "unresolved": kg.meta["unresolved"],
        "attack_flow_lines_not_between_flow_steps": kg.meta["sources"]["attack-flow"]["lines_not_between_flow_steps"],
        "rules": {"active": len(rules), "direct": len(s["direct"]), "only_weaker": len(s["only_weaker"]),
                  "none": len(s["none"])},
        "distinct_techniques": {
            "direct": len(kg.covered_techniques(rules, ("direct",))),
            "all_link_types": len(kg.covered_techniques(rules, RULE_LINK_TYPES)),
        },
        "leads_to": {
            "atlas": sum(1 for e in kg.edges if e["type"] == "leads-to" and e["src"]["file"] == "atlas"),
            "attack-flow": sum(1 for e in kg.edges if e["type"] == "leads-to" and e["src"]["file"] == "attack-flow"),
        },
        "steps": {
            "atlas": sum(1 for d in kg.nodes.values() if d["kind"] == "step" and d["src"]["file"] == "atlas"),
            "attack-flow": sum(1 for d in kg.nodes.values() if d["kind"] == "step" and d["src"]["file"] == "attack-flow"),
            "attack-flow-actions": sum(1 for d in kg.nodes.values() if d["kind"] == "step"
                                       and d["src"]["file"] == "attack-flow" and d["step_kind"] == "action"),
            "technique_labelled": sum(1 for d in kg.nodes.values() if d["kind"] == "step" and d.get("technique_stated")),
        },
    }
    fam = kg.chains_with_path([INJECTION], AGENT_TOOL_EFFECTS)
    out["family"] = {
        "definition": "stated leads-to path from a step on AML.T0051 or a stated sub-technique of it "
                      "to a step on AML.T0086 or AML.T0101",
        "chains": [{"chain": r["chain"], "name": r["name"], "paths": len(r["paths"])} for r in fam],
        "to_exfiltration_only": [r["chain"] for r in kg.chains_with_path([INJECTION], ["AML.T0086"])],
        "to_destruction_only": [r["chain"] for r in kg.chains_with_path([INJECTION], ["AML.T0101"])],
    }
    cov = {}
    for label, lts in (("direct", ("direct",)), ("with_weaker", RULE_LINK_TYPES)):
        for pm in (True, False):
            rows = kg.coverage(rules, link_types=lts, parent_match=pm)
            two = [r for r in rows if r["k"] >= 2]
            key = "%s/%s" % (label, "exact-or-stated-parent" if pm else "exact-only")
            cov[key] = {
                "chains_with_2_or_more_covered_steps": len(two),
                "of_which_atlas": sum(1 for r in two if r["chain"].startswith("chain:atlas:")),
                "of_which_attack_flow": sum(1 for r in two if r["chain"].startswith("chain:af:")),
                "with_2_or_more_distinct_techniques": sum(1 for r in two if r["distinct_techniques"] >= 2),
                "with_a_stated_order_between_two_covered_steps": sum(1 for r in two if r["order"]),
            }
    out["coverage_all_active_rules"] = cov
    fam_ids = {r["chain"] for r in fam}
    out["family_k_of_n_direct"] = [{"chain": r["chain"], "k": r["k"], "n": r["n"]}
                                   for r in kg.coverage(rules, ("direct",)) if r["chain"] in fam_ids]
    return out


if __name__ == "__main__":
    print(json.dumps(numbers(), indent=1))
