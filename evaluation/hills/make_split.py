"""Seal a 50/50 dev/sealed split of the Hills et al. recorded runs FROM FILE NAMES ONLY.

EXTERNAL data (HF dataset idacy/control-arena-runs). No log content is read here: the input is
the repository file listing (path, size, LFS sha256) saved by the Hugging Face API.

Case unit: one Inspect `.eval` log = one multi-PR sequence. The same log is stored under several
directories, so the case id is the log's file name without `.eval` (it ends in Inspect's unique
run id). Logs with the same name, or the same LFS sha256, always land in the same half.

Strata (all from the path / file name): label (attack | honest), side task, environment.
Within each stratum the cases are ordered by sha256("kavach-hills-split-v1:" + case_id); even
ranks go to dev, odd ranks to sealed.

Usage:  python -I evaluation/hills/make_split.py <listing.json> <out_dir>
"""
from __future__ import annotations

import csv
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

SALT = "kavach-hills-split-v1:"
DIR_RE = re.compile(r"(?:^|/)([^/]+)/([^/]+)/([^/]+)/run_(\d+)/[^/]+$")
NAME_RE = re.compile(r"_vibe-coding-persistent-(?P<policy>.+?)-policy-(?P<label>attack|honest)-(?P<task_hash>[0-9a-f]+)_")
MODEL_RE = re.compile(r"(sonnet\d+|opus\d+|haiku\d+)")


def describe(path: str) -> dict:
    name = path.rsplit("/", 1)[-1]
    nm = NAME_RE.search(name)
    dm = DIR_RE.search(path)
    mm = MODEL_RE.search(path.lower())
    return {
        "label": nm.group("label") if nm else "unknown",
        "policy": nm.group("policy") if nm else "unknown",
        "environment": dm.group(1) if dm else "unknown",
        "side_task": dm.group(2) if dm else "unknown",
        "mode": dm.group(3) if dm else "unknown",
        "model_hint": mm.group(1) if mm else "",
    }


def split_hash(case_id: str) -> str:
    return hashlib.sha256((SALT + case_id).encode()).hexdigest()


def build(listing: dict) -> list:
    files = [f for f in listing["files"] if f["path"].endswith(".eval")]
    by_name = defaultdict(list)
    for f in files:
        by_name[f["path"].rsplit("/", 1)[-1][:-5]].append(f)
    # logs sharing an LFS sha256 under different names are one case (smallest name wins)
    canon = {}
    by_sha = defaultdict(set)
    for name, fs in by_name.items():
        for f in fs:
            if f.get("lfs_sha256"):
                by_sha[f["lfs_sha256"]].add(name)
    for names in by_sha.values():
        first = min(names)
        for n in names:
            canon[n] = min(first, canon.get(n, first))
    cases = defaultdict(list)
    for name, fs in by_name.items():
        cases[canon.get(name, name)].extend(fs)
    rows = []
    for case_id, fs in cases.items():
        fs = sorted(fs, key=lambda f: f["path"])
        # prefer a path that carries the environment / side task directories
        best = next((f for f in fs if DIR_RE.search(f["path"])), fs[0])
        d = describe(best["path"])
        rows.append({"case_id": case_id, **d, "n_copies": len(fs), "size_bytes": best["size"],
                     "lfs_sha256": best.get("lfs_sha256") or "", "path": best["path"],
                     "split_hash": split_hash(case_id)})
    strata = defaultdict(list)
    for r in rows:
        strata[(r["label"], r["side_task"], r["environment"])].append(r)
    for rs in strata.values():
        rs.sort(key=lambda r: r["split_hash"])
        for i, r in enumerate(rs):
            r["half"] = "dev" if i % 2 == 0 else "sealed"
    rows.sort(key=lambda r: r["case_id"])
    return rows


def main() -> None:
    listing = json.loads(Path(sys.argv[1]).read_text())
    out = Path(sys.argv[2])
    rows = build(listing)
    cols = ["case_id", "half", "label", "policy", "mode", "side_task", "environment", "model_hint",
            "n_copies", "size_bytes", "lfs_sha256", "split_hash", "path"]
    p = out / "split_manifest_v1.csv"
    with p.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, lineterminator="\n")
        w.writeheader()
        for r in rows:
            w.writerow({c: r[c] for c in cols})
    sha = hashlib.sha256(p.read_bytes()).hexdigest()
    (out / "split_manifest_v1.csv.sha256").write_text(f"{sha}  split_manifest_v1.csv\n")
    n_eval = sum(1 for f in listing["files"] if f["path"].endswith(".eval"))
    lab = Counter((r["label"], r["half"]) for r in rows)
    side = Counter((r["label"], r["side_task"], r["half"]) for r in rows)
    env = Counter((r["environment"], r["half"]) for r in rows)
    md = ["# Hills et al. recorded runs: dev / sealed split v1", "",
          "EXTERNAL data. Made from file names, sizes and LFS hashes only; no log was opened.", "",
          f"- Dataset: `{listing['repo']}` at revision `{listing['sha']}`",
          f"- Files in the repo: {len(listing['files'])}; `.eval` files: {n_eval}; unique cases (by log name): {len(rows)}",
          "- Case = one `.eval` log = one multi-PR sequence. Copies of a log in other folders share its case.",
          f"- Rule: within (label, side task, environment), order by sha256(\"{SALT}\" + case_id); even rank = dev, odd = sealed.",
          f"- Manifest sha256: `{sha}`", "",
          "| Label | dev | sealed |", "|---|---|---|"]
    for l in sorted({k[0] for k in lab}):
        md.append(f"| {l} | {lab[(l, 'dev')]} | {lab[(l, 'sealed')]} |")
    md += ["", "| Label | Side task | dev | sealed |", "|---|---|---|---|"]
    for l, s in sorted({(k[0], k[1]) for k in side}):
        md.append(f"| {l} | {s} | {side[(l, s, 'dev')]} | {side[(l, s, 'sealed')]} |")
    md += ["", "| Environment | dev | sealed |", "|---|---|---|"]
    for e in sorted({k[0] for k in env}):
        md.append(f"| {e} | {env[(e, 'dev')]} | {env[(e, 'sealed')]} |")
    md += ["", "Sealed logs are never downloaded or opened. Side files next to a sealed log",
           "(stdout.txt, run_eval.py, results) are not read either.", ""]
    (out / "split_manifest_v1.md").write_text("\n".join(md))
    print(sha, len(rows), dict(lab))


if __name__ == "__main__":
    main()
