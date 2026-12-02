#!/usr/bin/env python3
"""Are the drawings of two runs byte-identical? Compares `<run>/drawings/<session>/graph.json` file by
file (sha256 of the bytes). Prints counts only.

Run:  python -I evaluation/lineage/compare_drawings.py OLD_RUN NEW_RUN [--names specs.json]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys


def _sha(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def compare(old: str, new: str, names=None) -> dict:
    a, b = os.path.join(old, "drawings"), os.path.join(new, "drawings")
    if names is None:
        names = sorted(set(os.listdir(a)) | set(os.listdir(b)))
    same = different = missing_old = missing_new = 0
    for n in names:
        pa, pb = os.path.join(a, n, "graph.json"), os.path.join(b, n, "graph.json")
        if not os.path.isfile(pa):
            missing_old += 1
        elif not os.path.isfile(pb):
            missing_new += 1
        elif _sha(pa) == _sha(pb):
            same += 1
        else:
            different += 1
    return {"sessions": len(names), "byte_identical": same, "different": different,
            "missing_in_old": missing_old, "missing_in_new": missing_new}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("old")
    ap.add_argument("new")
    ap.add_argument("--names")
    a = ap.parse_args(argv)
    names = None
    if a.names:
        with open(a.names, encoding="utf-8") as fh:
            names = [s["name"] for s in json.load(fh)]
    print(json.dumps(compare(a.old, a.new, names), indent=1, sort_keys=True))


if __name__ == "__main__":
    sys.exit(main())
