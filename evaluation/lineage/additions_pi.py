#!/usr/bin/env python3
"""Mark A4 of docs/mapper-additions-prereg.md: on the real-pi replay, the calls marked blocked on the live
map equal the BLOCK verdicts. The same three parts as `evaluation/step1/measure.sh` (s1/s2/s3: seeds and
exclusions), run in one process with KAVACH_LIVE_MAP on so the map of each session can be read back after
it is replayed. The per-call rows are written in the replay's own shape (outside git), so they can also be
compared with the accepted rows by `evaluation/step1/compare_rows.py`.

Run:  KAVACH_LIVE_MAP=on python -m evaluation.lineage.additions_pi OUT_DIR
"""
from __future__ import annotations

import json
import os
import sys
from collections import Counter
from pathlib import Path

R = Path("evaluation/live/results")
EX1 = R / "shadow-pi-real-convos-20261129-183313.json"
EX2 = R / "shadow-pi-real-convos-heldout-v2-20261129-235419.json"
PARTS = (("s1", 20261129, []), ("s2", 20261130, [EX1]), ("s3", 20261201, [EX1, EX2]))


def main(out_dir: str) -> int:
    if os.environ.get("KAVACH_LIVE_MAP", "").lower() not in ("1", "true", "yes", "on"):
        raise SystemExit("set KAVACH_LIVE_MAP=on")
    from evaluation.live import shadow_real_convos as S
    S._init_worker()
    coord = S._WORKER_COORDINATOR
    lm = coord.live_map
    os.makedirs(out_dir, exist_ok=True)
    total: Counter = Counter()
    for part, seed, excl in PARTS:
        done = os.path.join(out_dir, part + ".json")
        if os.path.exists(done):                         # resumable: a finished part is kept
            with open(done, encoding="utf-8") as fh:
                total.update(json.load(fh)["counts"])
            continue
        excluded = S._load_excluded_source_files(excl)
        prov, sessions = S.fetch_pi_sessions(100, seed, 80, excluded, [str(p) for p in excl])
        c: Counter = Counter()
        rows = []
        errors_before = lm.errors
        for idx, s in enumerate(sessions, 1):
            out = S._evaluate_one_session((idx, "pi", prov["dataset_name"], prov["pinned_commit_sha"], s))
            domain = f"shadow-pi-{idx:04d}-{s['session_id'][:48]}"
            m = lm._maps.get(domain)
            c["sessions"] += 1
            c["calls"] += len(out["records"])
            c["block_verdicts"] += sum(1 for r in out["records"] if r["verdict"] == "BLOCK")
            rows.extend(out["records"])
            if m is None:
                c["sessions_without_map"] += 1
                continue
            c["map_blocked_calls"] += m.blocked_calls
            c["feed_blocked_records"] += sum(1 for r in m.feed if r["kind"] == "call" and r["status"] == "blocked")
            c["feed_dropped"] += m.feed_dropped
            c["maps_incomplete"] += m.snapshot()["incomplete"]
        c["live_map_errors"] = lm.errors - errors_before
        with open(os.path.join(out_dir, part + "_rows_PRIVATE.jsonl"), "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r, sort_keys=True) + "\n")
        with open(done, "w", encoding="utf-8") as fh:
            json.dump({"part": part, "seed": seed, "counts": dict(c)}, fh, indent=1, sort_keys=True)
        total.update(c)
    print(json.dumps(dict(sorted(total.items())), indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
