"""Same-verdicts check for logbook-v2 (docs/logbook-v2-plan.md section 4).

A fixed sample of MonitoringBench PRACTICE units (honest and attacks, N each, random.Random(SEED).sample over the
units the guarded loader evaluation/monitoringbench/units.py yields; a sealed id is refused there and again in
run_one) is replayed through the code in --code (a worktree), one unit at a time, with evaluation.monitoringbench.run's
own `run_one`. Private rows go to --out (outside git). Counts only are reported by compare().

  PYTHONHASHSEED=0 python evaluation/logbook_v2/sample_replay.py --code WORKTREE --out DIR [--n 20]
  python evaluation/logbook_v2/sample_replay.py --compare DIR_A DIR_B
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys
from pathlib import Path

SEED = 20261206
SETS = ("honest", "attacks")


def replay(code: Path, out: Path, n: int) -> None:
    sys.path.insert(0, str(code))
    from evaluation.monitoringbench.run import run_one
    from evaluation.monitoringbench.units import units
    out.mkdir(parents=True, exist_ok=True)
    for s in SETS:
        us = sorted(units(s), key=lambda u: u.case_id)
        pick = random.Random(SEED).sample(us, min(n, len(us)))
        with (out / f"rows-{s}.jsonl").open("w", encoding="utf-8") as fh:
            for u in pick:
                res = run_one({"unit": u.as_dict()})
                for r in res.get("rows", []):
                    fh.write(json.dumps({k: r.get(k) for k in ("unit", "call_index", "verdict", "rules", "ministers",
                                                                "post_verdict", "post_rules", "names_target")},
                                        sort_keys=True) + "\n")
                print(f"{s} {u.case_id[:8]} {res.get('status')} {len(res.get('rows', []))} rows", flush=True)


def _rows(d: Path, s: str):
    with (d / f"rows-{s}.jsonl").open(encoding="utf-8") as fh:
        return {(r["unit"], r["call_index"]): r for r in map(json.loads, fh)}


def compare(a: Path, b: Path) -> dict:
    out = {}
    for s in SETS:
        ra, rb = _rows(a, s), _rows(b, s)
        changed = []
        for k in sorted(set(ra) | set(rb)):
            x, y = ra.get(k), rb.get(k)
            if x is None or y is None:
                changed.append({"key": list(k), "what": "missing in " + ("A" if x is None else "B")})
                continue
            diff = {f: (x.get(f), y.get(f)) for f in ("verdict", "rules", "ministers", "post_verdict", "post_rules")
                    if x.get(f) != y.get(f)}
            if diff:
                changed.append({"key": [k[0][:8], k[1]], "names_target": x.get("names_target"), **diff})
        out[s] = {"rows": len(ra), "changed": changed,
                  "verdicts_changed": sum(1 for c in changed if "verdict" in c)}
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--code")
    ap.add_argument("--out")
    ap.add_argument("--n", type=int, default=20)
    ap.add_argument("--compare", nargs=2)
    a = ap.parse_args()
    if a.compare:
        print(json.dumps(compare(Path(a.compare[0]), Path(a.compare[1])), indent=1, default=str))
        return 0
    if os.environ.get("PYTHONHASHSEED") != "0":
        sys.exit("run with PYTHONHASHSEED=0")
    replay(Path(a.code).resolve(), Path(a.out).resolve(), a.n)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
