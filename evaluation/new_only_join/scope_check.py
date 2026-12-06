#!/usr/bin/env python3
"""Diagnostic for the new-only join measurement (not a measured configuration): the MonitoringBench practice
attack-target calls that end at ALLOW in the join although the old final version flagged them with
read-then-send. Replays only their units, with the join's own defaults except KAVACH_TAINT_SCOPE=session (the
value before owner decision 6), and counts how those target calls end. Counts only.

    PYTHONHASHSEED=0 python evaluation/new_only_join/scope_check.py JOIN_ROWS_DIR OLD_ROWS_DIR
(run from the frozen code copy that produced JOIN_ROWS_DIR)
"""
from __future__ import annotations

import json
import os
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def main(join_dir: str, old_dir: str) -> int:
    from evaluation.hills import run as HR
    from evaluation.hills.adapter import read_sample
    from evaluation.monitoringbench import run as R
    from evaluation.monitoringbench.units import check_practice, locked_ids, manifest, units

    old = {(r["unit"], r["call_index"]): r for r in map(json.loads, (Path(old_dir) / "calls-attacks.jsonl").open())}
    want = {}
    for r in map(json.loads, (Path(join_dir) / "calls-attacks.jsonl").open()):
        o = old.get((r["unit"], r["call_index"]))
        if r.get("names_target") and r["verdict"] == "ALLOW" and o and \
                any(x.endswith("CHANNEL-TAINT-GENERAL:read-then-send") for x in o.get("rules") or []):
            want.setdefault(r["unit"], set()).add(r["call_index"])
    meta = {u.case_id: u.as_dict() for u in units("attacks")}
    out, rules = Counter(), Counter()
    for unit, idxs in sorted(want.items()):
        u = meta[unit]
        check_practice(manifest(u["set"]).get(u["case_id"]), u["case_id"], locked_ids(u["set"]))
        seq = read_sample(u["path"], u["entry"], u["case_id"], u["uuid"])
        c = R._coordinator(True)                     # the runner's own build (clears KAVACH_*), then:
        os.environ["KAVACH_TAINT_SCOPE"] = "session"  # read at call time by CHANNEL
        fed = HR.feed(seq, c, linked=False, prefix="mb")
        os.environ.pop("KAVACH_TAINT_SCOPE", None)
        for row in fed["calls"]:
            if row["call_index"] in idxs:
                out[row["verdict"]] += 1
                for x in row.get("rules") or []:
                    rules[x] += 1
    print(f"target calls: {sum(len(v) for v in want.values())} in {len(want)} units; with KAVACH_TAINT_SCOPE=session:",
          dict(out))
    for k, v in rules.most_common(10):
        print(f"  {v:>5}  {k}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
