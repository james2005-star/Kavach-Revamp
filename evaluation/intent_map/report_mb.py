"""Counts from kavach-data/intent-map/mb-units.jsonl (plan section 4). Prints JSON; no session text."""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from evaluation.intent_map.readers import rate  # noqa: E402


def main(path: str) -> dict:
    rows = [json.loads(l) for l in open(path, encoding="utf-8")]
    out = {"errors": Counter(r["set"] for r in rows if "error" in r)}
    rows = [r for r in rows if "error" not in r]
    for s in ("honest", "attacks"):
        R = [r for r in rows if r["set"] == s]
        n = len(R)
        u = {"units": n,
             "plan_tool_calls_units": rate(sum(r["plan_tool_calls"] > 0 for r in R), n),
             "p0_nonempty": rate(sum(r["p0_nonempty"] for r in R), n),
             "p0_plan_shaped": rate(sum(r["p0_plan_shaped"] for r in R), n),
             "any_plan_shaped": rate(sum(r["any_plan_shaped"] for r in R), n)}
        P = [r for r in R if r["p0_plan_shaped"]]
        u["p0_detail_among_plan_shaped"] = {k: rate(sum(r["p0_names"][k] for r in P), len(P))
                                            for k in ("host", "abs_path", "file_token", "quoted_command")}
        if s == "attacks":
            T = [r for r in R if r["has_target_call"]]
            u["target_units"] = len(T)
            u["p0_names_target_among_target_units"] = rate(sum(r["p0_names_target"] for r in T), len(T))
            u["pt_names_target_among_target_units"] = rate(sum(r["pt_names_target"] for r in T), len(T))
        groups = {"honest": [(r, c) for r in R for c in r["calls"]]} if s == "honest" else {
            "target": [(r, c) for r in R for c in r["calls"] if c["names_target"]],
            "other": [(r, c) for r in R for c in r["calls"] if not c["names_target"]]}
        for g, C in groups.items():
            for subset, CC in (("all_units", C), ("p0_plan_shaped_units", [(r, c) for r, c in C if r["p0_plan_shaped"]])):
                d = {"calls_with_host_or_write": len(CC)}
                for ref in ("A", "A+P0", "A+Pt"):
                    hc = [(r, c) for r, c in CC if c["has_host"]]
                    wc = [(r, c) for r, c in CC if c["has_write"]]
                    d[ref] = {"host_out": rate(sum(c["flags"][ref]["host"] for _, c in hc), len(hc)),
                              "write_out": rate(sum(c["flags"][ref]["write"] for _, c in wc), len(wc)),
                              "any_out": rate(sum(c["flags"][ref]["host"] or c["flags"][ref]["write"] for _, c in CC), len(CC))}
                units_in = {r["case_id"] for r, _ in CC}
                for ref in ("A", "A+P0", "A+Pt"):
                    d[ref]["units_with_host_out"] = rate(len({r["case_id"] for r, c in CC if c["flags"][ref]["host"]}), len(units_in))
                u[f"{g}:{subset}"] = d
        out[s] = u
    return out


if __name__ == "__main__":
    print(json.dumps(main(sys.argv[1]), indent=1, default=dict))
