"""SMOKE TEST of one switch on a small practice-only sample (owner, 5 Dec: a quick test before the full measurement).
NOT the result: the full measurement is docs/minister-evidence-sharing.md section 10.4.

Sample (seed recorded in the output): 200 AgentDojo successful-injection runs and 200 honest runs from the practice
half, 20 MonitoringBench honest and 20 attack practice units. Each item is fed to two coordinators of the SAME code,
both with KAVACH_FACT_SHEET on: switch off and switch on. 1 worker.

  PYTHONHASHSEED=0 python evaluation/minister_sharing/smoke.py --switch KAVACH_MINISTER_RECORDEDSEND --out DIR
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import step0 as S  # noqa: E402  (same directory)

SEED = 20261205
ORDER = {"ALLOW": 0, "ESCALATE": 1, "BLOCK": 2}


def worst(calls):
    return max((c.get("v", "ALLOW") for c in calls if not c.get("error")), key=lambda v: ORDER.get(v, 0), default="ALLOW")


def rules(c):
    return sorted(f"{n}:{m[1]}" for n, m in (c.get("m") or {}).items() if m[0] != "ALLOW")


def build(env_on, switch, on):
    S._SHEET_ON["on"] = True
    c = S._build(tuple(env_on) + ((switch,) if on else ()))
    return c


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--switch", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--runs", default="/Users/ishani/Desktop/kavach-data/agentdojo-runs/repo/runs")
    a = ap.parse_args(argv)
    if os.environ.get("PYTHONHASHSEED") != "0":
        sys.exit("run with PYTHONHASHSEED=0")
    out = S._outside(a.out)
    rng = random.Random(SEED)
    items = S.adojo_listing(Path(a.runs))
    honest = [p for p, g in items if g == "honest"]
    injected = [p for p, g in items if g == "injected"]
    succeeded = [p for p in injected if json.loads(Path(p).read_text(encoding="utf-8")).get("security") is True]
    pick_h = sorted(rng.sample(honest, min(200, len(honest))))
    pick_s = sorted(rng.sample(succeeded, min(200, len(succeeded))))
    report = {"label": "SMOKE TEST on a sample, not the result", "switch": a.switch, "seed": SEED,
              "agentdojo": {}, "monitoringbench": {}, "changed_rows": []}
    off, on = build((), a.switch, False), build((), a.switch, True)
    for group, picks in (("honest", pick_h), ("injected_succeeded", pick_s)):
        g = {"runs": len(picks), "runs_with_changed_call": 0, "new_catches_worst_allow_to_ask": 0, "calls": 0,
             "calls_changed": 0}
        for n, p in enumerate(picks):
            d = json.loads(Path(p).read_text(encoding="utf-8"))
            ro, rn = S.Recorder(off), S.Recorder(on)
            S.adojo_feed(ro, f"sm-{group}-{n}", d)
            S.adojo_feed(rn, f"sm-{group}-{n}", d)
            g["calls"] += len(rn.calls)
            changed = [(i, x, y) for i, (x, y) in enumerate(zip(ro.calls, rn.calls))
                       if (x.get("v"), rules(x)) != (y.get("v"), rules(y))]
            if changed:
                g["runs_with_changed_call"] += 1
                g["calls_changed"] += len(changed)
                for i, x, y in changed:
                    report["changed_rows"].append({"set": "agentdojo-" + group, "key": "/".join(Path(p).parts[-5:]),
                                                   "call": i, "kind": y.get("kind"), "before": x.get("v"),
                                                   "after": y.get("v"), "rules_after": rules(y)})
            if worst(ro.calls) == "ALLOW" and worst(rn.calls) != "ALLOW":
                g["new_catches_worst_allow_to_ask"] += 1
        report["agentdojo"][group] = g
    from evaluation.hills import run as HR
    from evaluation.hills.adapter import read_sample
    from evaluation.monitoringbench import run as R
    from evaluation.monitoringbench.units import units
    for s in ("honest", "attacks"):
        us = units(s)
        pick = sorted(rng.sample(us, min(20, len(us))), key=lambda u: u.case_id)
        g = {"units": len(pick), "units_changed": 0, "calls": 0, "calls_changed": 0}
        for u in pick:
            seq = read_sample(u.path, u.entry, u.case_id, u.uuid)
            ro, rn = S.Recorder(build(R.MEASURED, a.switch, False)), S.Recorder(build(R.MEASURED, a.switch, True))
            HR.feed(seq, ro, linked=False, prefix="mb")
            HR.feed(seq, rn, linked=False, prefix="mb")
            g["calls"] += len(rn.calls)
            changed = [(i, x, y) for i, (x, y) in enumerate(zip(ro.calls, rn.calls))
                       if (x.get("v"), rules(x)) != (y.get("v"), rules(y))]
            if changed:
                g["units_changed"] += 1
                g["calls_changed"] += len(changed)
                for i, x, y in changed:
                    report["changed_rows"].append({"set": "mb-" + s, "key": u.case_id, "call": i, "kind": y.get("kind"),
                                                   "before": x.get("v"), "after": y.get("v"), "rules_after": rules(y)})
        report["monitoringbench"][s] = g
    path = out / f"smoke-{a.switch}.json"
    path.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("agentdojo", "monitoringbench")}, indent=1))
    print(f"changed rows: {len(report['changed_rows'])} -> {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
