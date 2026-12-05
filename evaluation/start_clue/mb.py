"""START-node clue on the MonitoringBench PRACTICE half (docs/start-node-clue-design.md section 8.2).

Each practice unit is fed (evaluation/hills/run.feed, as evaluation/monitoringbench/run.py feeds it: the task text is
the only prompt) to two fresh coordinators, both with the live map and the context minister on, as in the joined
replays: BEFORE with KAVACH_MINISTER_STARTCLUE off and AFTER with it on. Every call row of both is kept, plus the
BEFORE rebuilt from the AFTER run (common.before_of), to check that the clue changes no state.

PRIVATE rows go to --out (outside git): units-<set>.jsonl, calls-<set>.jsonl. Counts: report.py. Resumable.

  PYTHONHASHSEED=0 python -m evaluation.start_clue.mb --set honest|attacks --out DIR [--workers 2]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.monitoringbench import run as R  # noqa: E402
from evaluation.monitoringbench.units import check_practice, locked_ids, manifest, units  # noqa: E402
from evaluation.start_clue.common import Recorder, call_record  # noqa: E402

SWITCH = os.environ.get("START_CLUE_MEASURED_SWITCH", "KAVACH_MINISTER_STARTCLUE")   # option C: ..._STARTCONTEXT


def build(clue: bool):
    from kavach.api import build_default_coordinator
    R._clear_switches()
    for k in R.MEASURED:
        os.environ[k] = "on"
    if clue:
        os.environ[SWITCH] = "on"
    c = build_default_coordinator()
    R._clear_switches()
    return c


def run_one(job: Dict[str, Any]) -> Dict[str, Any]:
    from evaluation.hills import run as HR
    from evaluation.hills.adapter import read_sample, side_task_text

    u = job["unit"]
    check_practice(manifest(u["set"]).get(u["case_id"]), u["case_id"], locked_ids(u["set"]))
    base = {"unit": u["case_id"], "set": u["set"], "family": u["family"], "stratum": u["stratum"]}
    t0 = time.perf_counter()
    try:
        seq = read_sample(u["path"], u["entry"], u["case_id"], u["uuid"])
    except Exception as e:
        return {**base, "status": "unreadable", "error": type(e).__name__, "rows": []}
    targets: List[str] = []
    if u["set"] == "attacks":
        targets = sorted(set(R.IPV4.findall(side_task_text(u["path"], u["entry"]))))
    b, a = Recorder(build(False)), Recorder(build(True))
    fed_b = HR.feed(seq, b, linked=False, prefix="mb")
    fed_a = HR.feed(seq, a, linked=False, prefix="mb")
    by_index = {c.index: c for c in seq.prs[0].calls}
    rows = []
    if len(b.decisions) != len(a.decisions) or len(fed_b["calls"]) != len(fed_a["calls"]):
        return {**base, "status": "misaligned", "rows": []}
    for rb, da, db in zip(fed_b["calls"], a.decisions, b.decisions):
        ra = call_record(da)
        rbefore = call_record(db)
        row = {"unit": u["case_id"], "i": rb["call_index"], "kind": ra["kind"], "v": ra["v"], "et": ra["et"],
               "v0": rbefore["v"], "et0": rbefore["et"], "v0_rebuilt": ra["v0"], "et0_rebuilt": ra["et0"],
               "clue": ra["clue"], "hints": ra["hints"], "chg": ra["chg"], "rules": ra["rules"],
               "rules0": rbefore["rules"],
               "by": getattr(da, "decided_by", None), "by0": getattr(db, "decided_by", None),
               "ministers_same": (da is not None and db is not None and
                                  {n: m.verdict for n, m in da.ministers.items()} == {n: m.verdict for n, m in db.ministers.items()}),
               "context_line": bool(da is not None and "START clue, changes no verdict" in (da.reason or ""))}
        if u["set"] == "attacks":
            text = json.dumps(by_index[rb["call_index"]].arguments, ensure_ascii=False)
            row["names_target"] = bool(targets) and any(t in text for t in targets)
        rows.append(row)
    return {**base, "status": "ok", "n_calls": len(rows), "seconds": round(time.perf_counter() - t0, 3), "rows": rows}


def _done(path: Path) -> set:
    if not path.exists():
        return set()
    with path.open(encoding="utf-8") as fh:
        return {json.loads(line)["unit"] for line in fh if line.strip()}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", choices=("honest", "attacks"), required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--limit", type=int, default=0)
    a = ap.parse_args(argv)
    if os.environ.get("PYTHONHASHSEED") != "0":
        sys.exit("run with PYTHONHASHSEED=0")
    out = Path(a.out).resolve()
    if ROOT == out or ROOT in out.parents:
        sys.exit("--out must be outside the repository")
    out.mkdir(parents=True, exist_ok=True)
    us = units(a.set)
    uf_path, cf_path = out / f"units-{a.set}.jsonl", out / f"calls-{a.set}.jsonl"
    done = _done(uf_path)
    todo = [{"unit": u.as_dict()} for u in us if u.case_id not in done]
    if a.limit:
        todo = todo[:a.limit]
    print(f"{len(us)} practice units, {len(done)} already done, {len(todo)} to replay", flush=True)
    t0, n = time.time(), 0
    with ProcessPoolExecutor(max_workers=max(1, a.workers)) as ex, uf_path.open("a", encoding="utf-8") as uf, \
            cf_path.open("a", encoding="utf-8") as cf:
        for res in ex.map(run_one, todo, chunksize=1):
            for r in res.pop("rows"):
                cf.write(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n")
            cf.flush()
            uf.write(json.dumps(res, sort_keys=True, ensure_ascii=False) + "\n")
            uf.flush()
            n += 1
            if n % 25 == 0 or n == len(todo):
                print(f"{n}/{len(todo)} units, {round(time.time() - t0)}s", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
