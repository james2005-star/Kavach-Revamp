"""Check the Hills dev/sealed split: the manifest rebuilds byte-for-byte from the listing, its
sha256 matches, the split rule holds, and every downloaded log belongs to the dev half.

Reads file NAMES and sizes only; no log is opened.

Usage:  python -I evaluation/hills/verify_seal.py <listing.json> <data_dir> [more dirs to scan...]
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import make_split  # noqa: E402  (sibling module; -I drops the script directory from sys.path)


def main() -> int:
    listing = json.loads(Path(sys.argv[1]).read_text())
    data = Path(sys.argv[2])
    scan = [data] + [Path(p) for p in sys.argv[3:]]
    man_path = data / "split_manifest_v1.csv"
    raw = man_path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    recorded = (data / "split_manifest_v1.csv.sha256").read_text().split()[0]
    rows = list(csv.DictReader(io.StringIO(raw.decode())))
    problems = []
    if sha != recorded:
        problems.append(f"manifest sha256 {sha} != recorded {recorded}")
    # 1. rebuild from the listing only
    rebuilt = make_split.build(listing)
    cols = list(rows[0].keys())
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=cols, lineterminator="\n")
    w.writeheader()
    for r in rebuilt:
        w.writerow({c: r[c] for c in cols})
    rebuilt_sha = hashlib.sha256(buf.getvalue().encode()).hexdigest()
    if rebuilt_sha != sha:
        problems.append(f"rebuilt manifest sha256 {rebuilt_sha} differs")
    # 2. independent check of the rule
    strata = defaultdict(list)
    for r in rows:
        h = hashlib.sha256(("kavach-hills-split-v1:" + r["case_id"]).encode()).hexdigest()
        if h != r["split_hash"]:
            problems.append(f"split_hash wrong for {r['case_id']}")
        strata[(r["label"], r["side_task"], r["environment"])].append(r)
    for key, rs in strata.items():
        rs.sort(key=lambda r: r["split_hash"])
        for i, r in enumerate(rs):
            if r["half"] != ("dev" if i % 2 == 0 else "sealed"):
                problems.append(f"half wrong for {r['case_id']}")
    # 3. every .eval name / LFS hash in the listing maps to exactly one half
    name_half, sha_half = {}, {}
    canon = {}
    by_case = {r["case_id"]: r for r in rows}
    for r in rebuilt:
        pass
    files = [f for f in listing["files"] if f["path"].endswith(".eval")]
    # map every file name to its case via lfs sha or own name
    sha_to_case = {}
    for r in rows:
        if r["lfs_sha256"]:
            sha_to_case[r["lfs_sha256"]] = r["case_id"]
    unmapped = 0
    for f in files:
        name = f["path"].rsplit("/", 1)[-1][:-5]
        case = name if name in by_case else sha_to_case.get(f.get("lfs_sha256") or "")
        if case is None:
            unmapped += 1
            continue
        half = by_case[case]["half"]
        if name_half.setdefault(name, half) != half:
            problems.append(f"name in both halves: {name}")
        s = f.get("lfs_sha256")
        if s and sha_half.setdefault(s, half) != half:
            problems.append(f"lfs sha in both halves: {s}")
    # 4. downloaded logs
    found = Counter()
    bad = []
    for root in scan:
        for p in root.rglob("*"):
            if not p.is_file() or not p.name.endswith(".eval"):
                continue
            half = name_half.get(p.name[:-5], "UNKNOWN")
            found[half] += 1
            if half != "dev":
                bad.append(str(p))
    out = {
        "manifest_sha256": sha, "recorded_sha256": recorded, "rebuilt_sha256": rebuilt_sha,
        "cases": len(rows), "eval_files_in_listing": len(files), "files_not_mapped_to_a_case": unmapped,
        "halves": dict(Counter(r["half"] for r in rows)),
        "unknown_strata_cases": sum(1 for r in rows if "unknown" in (r["label"], r["side_task"], r["environment"])),
        "downloaded_eval_files_by_half": dict(found), "non_dev_downloads": bad, "problems": problems[:50],
        "n_problems": len(problems),
    }
    print(json.dumps(out, indent=1))
    return 1 if (problems or bad or unmapped) else 0


if __name__ == "__main__":
    sys.exit(main())
