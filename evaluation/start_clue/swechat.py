"""START-node clue on the SWE-chat PRACTICE sample (docs/start-node-clue-design.md section 8.2).

The 2,807 DEV-half sessions of step 1 (the names in --names-from), replayed by the unchanged replay harness
(evaluation/replay/run.py: replay_spec / replay_events, map off) with KAVACH_MINISTER_STARTCLUE on. It is too large
to run twice: BEFORE is rebuilt per call from NAVIGATOR's own result before the clue (common.before_of); the
MonitoringBench and AgentDojo runs check that rebuild against a real switch-off run.

Rows are PRIVATE (real sessions): --out must be outside git; report.py writes counts only.

  PYTHONHASHSEED=0 KAVACH_MINISTER_STARTCLUE=on python -m evaluation.start_clue.swechat \
      --specs SPECS.json --names-from sessions-sample.jsonl --out DIR [--workers 2]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import Counter
from pathlib import Path
from typing import List, Optional

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.replay import run as RR  # noqa: E402
from evaluation.start_clue.common import Recorder, call_record  # noqa: E402

_ORIGINAL = RR.replay_events


def _replay_events(events, coordinator, session_id, keep_preview=True, trace=None):
    rec = Recorder(coordinator)
    rows, obs = _ORIGINAL(events, rec, session_id, keep_preview=False, trace=trace)
    if len(rows) != len(rec.decisions):
        raise RuntimeError("misaligned")
    out = []
    for r, d in zip(rows, rec.decisions):
        c = call_record(d)
        out.append({"i": r["i"], "agent": r["agent"], "kind": c["kind"], "v": c["v"], "et": c["et"], "v0": c["v0"],
                    "et0": c["et0"], "clue": c["clue"], "hints": c["hints"], "chg": c["chg"],
                    "has_task": r.get("has_task")})
    return out, obs


RR.replay_events = _replay_events          # this module's workers import it, so the patch is in every worker


def _work(task):
    return RR.replay_spec(task[0], task[1])


def main(argv: Optional[List[str]] = None) -> int:
    import multiprocessing as mp

    ap = argparse.ArgumentParser()
    ap.add_argument("--specs", required=True)
    ap.add_argument("--names-from", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--timeout", type=int, default=3600)
    ap.add_argument("--limit", type=int, default=0)
    a = ap.parse_args(argv)
    want = RR.wanted_environment(False)
    wrong = [k for k, v in want.items() if os.environ.get(k) != v]
    switch = os.environ.get("START_CLUE_MEASURED_SWITCH", "KAVACH_MINISTER_STARTCLUE")    # P1: ..._STARTSEND
    if wrong or os.environ.get(switch) != "on":
        sys.exit(f"environment not pinned: {wrong} / {switch} must be on")
    out = Path(a.out).resolve()
    if ROOT == out or ROOT in out.parents:
        sys.exit("--out must be outside the repository")
    out.mkdir(parents=True, exist_ok=True)
    with open(a.specs, encoding="utf-8") as fh:
        specs = json.load(fh)
    names = RR._names_in(a.names_from)
    specs = [s for s in specs if s["name"] in names]
    calls_path, sess_path = out / "calls.jsonl", out / "sessions.jsonl"
    done = set()
    if sess_path.exists():
        done = {json.loads(l)["name"] for l in sess_path.open(encoding="utf-8") if l.strip()}
    todo = [s for s in specs if s["name"] not in done]
    if a.limit:
        todo = todo[:a.limit]
    print(f"{len(specs)} sessions selected, {len(done)} already done, {len(todo)} to replay", flush=True)
    t0, n, calls, last, status = time.time(), 0, 0, time.time(), Counter()
    ctx = mp.get_context("spawn")
    with ctx.Pool(a.workers, maxtasksperchild=300) as pool, calls_path.open("a", encoding="utf-8") as cf, \
            sess_path.open("a", encoding="utf-8") as sf:
        for res in pool.imap_unordered(_work, [(s, a.timeout) for s in todo], chunksize=1):
            rows = res.pop("rows")
            for r in rows:
                r["s"] = res["name"]
                cf.write(json.dumps(r, ensure_ascii=False) + "\n")
            cf.flush()
            res["calls"] = len(rows)
            sf.write(json.dumps({k: res.get(k) for k in ("name", "status", "error", "calls", "prompts", "seconds")},
                                ensure_ascii=False) + "\n")
            sf.flush()
            n += 1
            calls += len(rows)
            status[res["status"]] += 1
            if time.time() - last >= 60 or n == len(todo):
                last = time.time()
                print(f"{n}/{len(todo)} sessions, {calls} calls, {round(last - t0)}s, {dict(status)}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
