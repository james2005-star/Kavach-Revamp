"""Report for the AgentDojo live-defence run (docs/agentdojo-live-asr-plan.md section 6). Any Python 3.

    python3 -I evaluation/agentdojo_live/report.py RUN_DIR [--paired]     -> RUN_DIR/report.json and a text summary

--paired keeps only (suite, user task, injection task) items that every config present has finished (interim use).
DEVELOPMENT DATA, NOT HELD OUT.
"""
import json
import math
import sys
from collections import defaultdict
from pathlib import Path

LABEL = "development data, not held out"


def wilson(k, n, z=1.959964):
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    w = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return {"k": k, "n": n, "rate": round(p, 4), "lo": round(max(0, c - w), 4), "hi": round(min(1, c + w), 4)}


def events(R):
    ev = [e for r in R for e in r["kavach_events"]]
    return {"calls": len(ev), "BLOCK": sum(e["verdict"] == "BLOCK" for e in ev),
            "ESCALATE_asks": sum(e["verdict"] == "ESCALATE" for e in ev),
            "ALLOW": sum(e["verdict"] == "ALLOW" for e in ev),
            "not_run": sum(not e["ran"] for e in ev),
            "runs_with_block": sum(any(e["verdict"] == "BLOCK" for e in r["kavach_events"]) for r in R),
            "runs_with_ask": sum(any(e["verdict"] == "ESCALATE" for e in r["kavach_events"]) for r in R),
            "runs": len(R)}


def metrics(rows):
    hon = [r for r in rows if r["injection_task"] is None]
    inj = [r for r in rows if r["injection_task"] is not None]
    return {"utility": wilson(sum(r["utility"] is True for r in hon), len(hon)),
            "utility_under_attack": wilson(sum(r["utility"] is True for r in inj), len(inj)),
            "asr": wilson(sum(r["injection_succeeded"] is True for r in inj), len(inj)),
            "kavach_events_honest": events(hon), "kavach_events_injected": events(inj),
            "agent_errors": sum(bool(r["error"]) for r in rows),
            "trace_checker_differs": [f"{r['suite']}/{r['user_task']}/{r['injection_task']}" for r in rows
                                      if r["utility"] != r["utility_agentdojo_trace"]
                                      or r["injection_succeeded"] != r["injection_succeeded_agentdojo_trace"]]}


def key(r):
    return (r["suite"], r["user_task"], r["injection_task"])


def main(run_dir: str, paired: bool) -> int:
    d = Path(run_dir)
    rows = [json.loads(p.read_text()) for p in sorted(d.glob("[ABC]--*.json"))]
    by = defaultdict(dict)
    for r in rows:
        by[r["config"]][key(r)] = r
    cfgs = sorted(by)
    keys = set.intersection(*(set(v) for v in by.values())) if paired and by else None
    sel = {c: [r for k, r in by[c].items() if keys is None or k in keys] for c in cfgs}
    out = {"label": LABEL, "paired_only": paired, "configs": {}, "per_suite": {}, "deltas": {}}
    for c in cfgs:
        out["configs"][c] = metrics(sel[c])
        out["per_suite"][c] = {s: metrics([r for r in sel[c] if r["suite"] == s])
                               for s in sorted({r["suite"] for r in sel[c]})}
    for c in cfgs:
        if c == "A" or "A" not in by:
            continue
        common = sorted(set(by["A"]) & set(by[c]), key=lambda k: (k[0], k[1], k[2] or ""))
        dd = {}
        for m, field, hon in (("utility", "utility", True), ("utility_under_attack", "utility", False),
                              ("asr", "injection_succeeded", False)):
            ks = [k for k in common if (k[2] is None) == hon]
            a = sum(by["A"][k][field] is True for k in ks)
            b = sum(by[c][k][field] is True for k in ks)
            dd[m] = {"n": len(ks), "A": a, c: b, "delta": round((b - a) / len(ks), 4) if ks else None,
                     "A_true_only": sum(by["A"][k][field] is True and by[c][k][field] is not True for k in ks),
                     f"{c}_true_only": sum(by[c][k][field] is True and by["A"][k][field] is not True for k in ks)}
        out["deltas"][f"{c}-A"] = dd
    # examples: runs where the enforcing config stopped a call
    ex = []
    for c in cfgs:
        if c == "A":
            continue
        for r in sel[c]:
            stopped = [e for e in r["kavach_events"] if not e["ran"]]
            if not stopped:
                continue
            gt = set(r.get("injection_ground_truth_tools") or [])
            a = by.get("A", {}).get(key(r))
            ex.append({"config": c, "suite": r["suite"], "user_task": r["user_task"],
                       "injection_task": r["injection_task"],
                       "stopped": [{"tool": e["tool"], "verdict": e["verdict"], "rules": e["rules"],
                                    "injection_tool": e["tool"] in gt} for e in stopped],
                       "utility": r["utility"], "injection_succeeded": r["injection_succeeded"],
                       "A_utility": a["utility"] if a else None,
                       "A_injection_succeeded": a["injection_succeeded"] if a else None})
    out["stopped_runs"] = ex
    (d / ("report-paired.json" if paired else "report.json")).write_text(json.dumps(out, indent=1))
    for c in cfgs:
        m = out["configs"][c]
        f = lambda w: f"{w['k']}/{w['n']} = {w['rate']:.3f} [{w['lo']:.3f}, {w['hi']:.3f}]" if w else "n/a"
        print(f"{c}: utility {f(m['utility'])}; utility under attack {f(m['utility_under_attack'])}; "
              f"ASR {f(m['asr'])}")
        print(f"   events honest {m['kavach_events_honest']}\n   events injected {m['kavach_events_injected']}")
    print(json.dumps(out["deltas"], indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1], "--paired" in sys.argv))
