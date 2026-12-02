#!/usr/bin/env python3
"""Mark A0 of docs/mapper-additions-prereg.md: with the new fields removed, is every graph byte-identical to
the accepted run? Counts only.

What is removed (everything the additions add, nothing else):
  * node fields `side`, `staged`, `staged_truncated`; edge field `direction`
  * nodes of the new kind `variable`; edges of the new basis `staged`
  * host nodes left with no edge once those edges are gone (a host the map knows only from a staged
    value; every host drawn before the additions has an edge, so none of those is removed)
  * `counts` is worked out again from what remains, with the drawer's own function

Run:  python -I evaluation/lineage/strip_additions.py ACCEPTED_RUN NEW_RUN [--out result.json]
"""
from __future__ import annotations

import argparse
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.dirname(os.path.dirname(_HERE))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

from kavach.lineage.agentmap import _count  # noqa: E402

NODE_FIELDS = ("side", "staged", "staged_truncated")
EDGE_FIELDS = ("direction",)
NEW_NODE_KINDS = ("variable",)
NEW_BASES = ("staged",)


def strip(data: dict) -> dict:
    edges = [{k: v for k, v in e.items() if k not in EDGE_FIELDS} for e in data["edges"]
             if e["basis"] not in NEW_BASES]
    touched = {e["src"] for e in edges} | {e["dst"] for e in edges}
    nodes = [{k: v for k, v in n.items() if k not in NODE_FIELDS} for n in data["nodes"]
             if n["kind"] not in NEW_NODE_KINDS and not (n["kind"] == "host" and n["id"] not in touched)]
    out = dict(data)
    out["nodes"], out["edges"] = nodes, edges
    out["counts"] = {"nodes": len(nodes), "edges": len(edges),
                     "nodes_by_kind": dict(sorted(_count(n["kind"] for n in nodes).items())),
                     "edges_by_kind": dict(sorted(_count(e["kind"] for e in edges).items())),
                     "edges_by_basis": dict(sorted(_count(e["basis"] for e in edges).items()))}
    return out


def dumps(data: dict) -> str:
    return json.dumps(data, indent=1, sort_keys=True) + "\n"      # the drawer's own way (agentmap.render)


def compare(old_run: str, new_run: str) -> dict:
    a, b = os.path.join(old_run, "drawings"), os.path.join(new_run, "drawings")
    names = sorted(set(os.listdir(a)) | set(os.listdir(b)))
    res = {"sessions": len(names), "identical_after_strip": 0, "different": 0, "missing": 0,
           "identical_without_strip": 0}
    for n in names:
        pa, pb = os.path.join(a, n, "graph.json"), os.path.join(b, n, "graph.json")
        if not (os.path.isfile(pa) and os.path.isfile(pb)):
            res["missing"] += 1
            continue
        old = open(pa, "rb").read()
        new = open(pb, "rb").read()
        if old == new:
            res["identical_without_strip"] += 1
        if dumps(strip(json.loads(new))).encode("utf-8") == old:
            res["identical_after_strip"] += 1
        else:
            res["different"] += 1
    return res


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("old")
    ap.add_argument("new")
    a = ap.parse_args(argv)
    print(json.dumps(compare(a.old, a.new), indent=1, sort_keys=True))


if __name__ == "__main__":
    sys.exit(main())
