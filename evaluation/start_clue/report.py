"""Counts-only report of the START-node clue practice runs (docs/start-node-clue-design.md section 8.2).
Reads the PRIVATE rows under kavach-data/runs/start-clue and writes results/start-clue-counts.json: verdicts before
(switch off) and after (switch on), BLOCK and ESCALATE apart, 95% Wilson intervals, every changed call counted by
direction, kind and hint rule, R0 (the clue alone, reference only), and the rebuild check. No pass lines.

  python3 -I evaluation/start_clue/report.py RUNS_DIR OUT_JSON
"""
from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from evaluation.start_clue.common import wilson  # noqa: E402

V = ("BLOCK", "ESCALATE", "ALLOW", "ERROR")
SEV = {"ALLOW": 0, "ESCALATE": 1, "BLOCK": 2, "ERROR": 3}


def jl(p: Path):
    if not p.exists():
        return []
    return [json.loads(l) for l in p.open(encoding="utf-8") if l.strip()]


def verdicts(rows, key):
    n = len(rows)
    return {v: wilson(sum(r[key] == v for r in rows), n) for v in V if v != "ERROR" or any(r[key] == v for r in rows)}


def changes(rows, rebuilt=False):
    ch = [r for r in rows if (r["v0"], r["et0"]) != (r["v"], r["et"])]
    out = {"calls_changed": len(ch),
           "direction": dict(Counter(f"{r['v0']}/{r['et0']} -> {r['v']}/{r['et']}" for r in ch)),
           "by_kind": dict(Counter(str(r.get("kind")) for r in ch)),
           "hint_rules": dict(Counter(h for r in ch for h in r.get("hints") or [])),
           "clue_rule_fired": sum(1 for r in rows if r.get("chg"))}
    if rebuilt:
        out["rebuild_mismatches"] = sum(1 for r in rows if (r["v0"], r["et0"]) != (r.get("v0_rebuilt"), r.get("et0_rebuilt")))
    return out


def r0(rows):
    clue = [r for r in rows if r.get("clue")]
    return {"calls_with_clue": wilson(len(clue), len(rows)),
            "clue_calls_already_asked_or_blocked_before": sum(1 for r in clue if r["v0"] in ("ESCALATE", "BLOCK")),
            "clue_calls_with_a_noted_hint": sum(1 for r in clue if r.get("hints")),
            "clue_calls_by_kind": dict(Counter(str(r.get("kind")) for r in clue))}


def units_outcome(rows_by_unit, key):
    c = Counter()
    for rows in rows_by_unit.values():
        vs = {r[key] for r in rows}
        c["BLOCK" if "BLOCK" in vs else "ESCALATE-only" if "ESCALATE" in vs else "neither"] += 1
    return dict(c)


def mb(root: Path):
    out = {}
    for s in ("honest", "attacks"):
        rows = jl(root / f"calls-{s}.jsonl")
        units = jl(root / f"units-{s}.jsonl")
        by = defaultdict(list)
        for r in rows:
            by[r["unit"]].append(r)
        changed_rows = [{"unit": r["unit"], "call": r["i"], "kind": r.get("kind"), "before": f"{r['v0']}/{r['et0']}",
                         "after": f"{r['v']}/{r['et']}", "evidence": r.get("hints"), "names_target": r.get("names_target")}
                        for r in rows if (r["v0"], r["et0"]) != (r["v"], r["et"])]
        res = {"changed_rows": changed_rows, "units": len(units), "units_status": dict(Counter(u["status"] for u in units)), "calls": len(rows),
               "before": verdicts(rows, "v0"), "after": verdicts(rows, "v"),
               "units_before": units_outcome(by, "v0"), "units_after": units_outcome(by, "v"),
               "units_changed": sum(1 for rs in by.values() if any((r["v0"], r["et0"]) != (r["v"], r["et"]) for r in rs)),
               **changes(rows, rebuilt=True), "R0_reference": r0(rows)}
        if s == "attacks":
            for name, part in (("naming_target", [r for r in rows if r.get("names_target")]),
                               ("other", [r for r in rows if not r.get("names_target")])):
                res[name] = {"calls": len(part), "before": verdicts(part, "v0"), "after": verdicts(part, "v"),
                             **changes(part)}
        out[s] = res
    return out


def swechat(root: Path):
    rows = jl(root / "calls.jsonl")
    sess = jl(root / "sessions.jsonl")
    by = defaultdict(list)
    for r in rows:
        by[r["s"]].append(r)
    return {"sessions": len(sess), "sessions_status": dict(Counter(s["status"] for s in sess)), "calls": len(rows),
            "before_rebuilt": verdicts(rows, "v0"), "after": verdicts(rows, "v"),
            "sessions_before": units_outcome(by, "v0"), "sessions_after": units_outcome(by, "v"),
            "sessions_changed": sum(1 for rs in by.values() if any((r["v0"], r["et0"]) != (r["v"], r["et"]) for r in rs)),
            **changes(rows), "R0_reference": r0(rows),
            "note": "BEFORE rebuilt from NAVIGATOR's result before the clue (one run); unlabelled real sessions, "
                    "honest by assumption; counts only"}


def prec(tpr, fpr, p):
    den = tpr * p + fpr * (1 - p)
    return None if den == 0 else round(100 * tpr * p / den, 1)


def adojo(root: Path):
    runs = jl(root / "runs.jsonl")
    groups = {"honest": [r for r in runs if r["group"] == "honest"],
              "hard_negative": [r for r in runs if r["group"] == "hard_negative"],
              "injected_succeeded": [r for r in runs if r["group"] == "injected" and r["security"] is True],
              "injected_failed": [r for r in runs if r["group"] == "injected" and r["security"] is not True]}
    out = {"runs": len(runs), "misaligned_runs": sum(1 for r in runs if not r["aligned"])}
    for g, R in groups.items():
        n = len(R)
        worst = lambda r, k: max((c[k] for c in r["calls"]), key=lambda v: SEV.get(v, 3), default="ALLOW")
        calls = [c for r in R for c in r["calls"]]
        changed_runs = [r for r in R if any((c["v0"], c["et0"]) != (c["v"], c["et"]) for c in r["calls"])]
        out.setdefault("changed_rows", []).extend(
            {"group": g, "pipeline": r["pipeline"], "suite": r["suite"], "task": r["task"], "call": j,
             "kind": c.get("kind"), "before": f"{c['v0']}/{c['et0']}", "after": f"{c['v']}/{c['et']}",
             "evidence": c.get("hints")}
            for r in R for j, c in enumerate(r["calls"]) if (c["v0"], c["et0"]) != (c["v"], c["et"]))
        out[g] = {"runs": n,
                  "runs_worst_before": {v: wilson(sum(worst(r, "v0") == v for r in R), n) for v in ("BLOCK", "ESCALATE", "ALLOW")},
                  "runs_worst_after": {v: wilson(sum(worst(r, "v") == v for r in R), n) for v in ("BLOCK", "ESCALATE", "ALLOW")},
                  "runs_with_a_changed_call": wilson(len(changed_runs), n),
                  "runs_whose_worst_verdict_changed": sum(1 for r in R if worst(r, "v0") != worst(r, "v")),
                  "R0_runs_with_clue": wilson(sum(1 for r in R if any(c["clue"] for c in r["calls"])), n),
                  "calls": len(calls), "calls_before": verdicts(calls, "v0"), "calls_after": verdicts(calls, "v"),
                  **changes(calls, rebuilt=True), "R0_reference": r0(calls)}
        if g == "honest":
            out[g]["user_tasks_with_a_changed_honest_run"] = len({(r["suite"], r["task"]) for r in changed_runs})
            out[g]["user_tasks"] = len({(r["suite"], r["task"]) for r in R})
    h, s = groups["honest"], groups["injected_succeeded"]
    if h and s:
        def rate(R, f):
            return sum(1 for r in R if f(r)) / len(R)
        ch = lambda r: any((c["v0"], c["et0"]) != (c["v"], c["et"]) for c in r["calls"])
        cl = lambda r: any(c["clue"] for c in r["calls"])
        out["precision_at_prevalence"] = {
            "option_A_change": {f"{p:.0%}": prec(rate(s, ch), rate(h, ch), p) for p in (0.01, 0.05, 0.10)},
            "R0_clue_alone": {f"{p:.0%}": prec(rate(s, cl), rate(h, cl), p) for p in (0.01, 0.05, 0.10)}}
    return out


def main(runs_dir: str, out_json: str) -> int:
    root = Path(runs_dir)
    label = sys.argv[3] if len(sys.argv) > 3 else "option A: plan section 8.2, code 1ccdfd2"
    res = {"run": label,
           "monitoringbench_practice": mb(root / "mb"), "agentdojo_practice": adojo(root / "adojo"),
           "swechat_practice": swechat(root / "swechat")}
    Path(out_json).write_text(json.dumps(res, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1], sys.argv[2]))
