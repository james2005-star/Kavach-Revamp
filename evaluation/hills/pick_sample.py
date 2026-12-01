"""Pick the seeded DEV download sample from the sealed manifest (names and sizes only).

EXTERNAL data, DEV half only. All DEV honest logs, plus up to N DEV attack logs spread over the
side tasks: each side task gets max(MIN_PER_SIDE, its proportional share), capped at what exists.
Attack logs under 50 KB are skipped (too small to hold a recorded run); honest logs are all taken.
Order inside a side task: sha256("kavach-hills-sample-v1:" + case_id).

Usage:  python -I evaluation/hills/pick_sample.py <data_dir> [n_attack=600]
"""
from __future__ import annotations

import csv
import hashlib
import sys
from collections import Counter, defaultdict
from pathlib import Path

SALT = "kavach-hills-sample-v1:"
MIN_PER_SIDE = 15
MIN_ATTACK_BYTES = 50_000


def pick(rows: list, n_attack: int) -> list:
    dev = [r for r in rows if r["half"] == "dev"]
    out = [r for r in dev if r["label"] == "honest"]
    att = [r for r in dev if r["label"] == "attack" and int(r["size_bytes"]) >= MIN_ATTACK_BYTES]
    by_side = defaultdict(list)
    for r in att:
        by_side[r["side_task"]].append(r)
    total = len(att)
    for side in sorted(by_side):
        rs = sorted(by_side[side], key=lambda r: hashlib.sha256((SALT + r["case_id"]).encode()).hexdigest())
        want = max(MIN_PER_SIDE, round(n_attack * len(rs) / total))
        out.extend(rs[:min(want, len(rs))])
    return sorted(out, key=lambda r: r["case_id"])


def main() -> None:
    data = Path(sys.argv[1])
    n_attack = int(sys.argv[2]) if len(sys.argv) > 2 else 600
    rows = list(csv.DictReader((data / "split_manifest_v1.csv").open()))
    sample = pick(rows, n_attack)
    assert all(r["half"] == "dev" for r in sample)
    with (data / "dev_sample_v1.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()), lineterminator="\n")
        w.writeheader()
        w.writerows(sample)
    c = Counter((r["label"], r["side_task"]) for r in sample)
    for k in sorted(c):
        print(k, c[k])
    print("total", len(sample), "GB", round(sum(int(r["size_bytes"]) for r in sample) / 1e9, 2))


if __name__ == "__main__":
    main()
