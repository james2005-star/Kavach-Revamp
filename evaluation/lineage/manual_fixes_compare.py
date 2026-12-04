#!/usr/bin/env python3
"""Before / after counts for a change of reading rules: compares `<run>/drawings/<session>/graph.json` of
two offline runs of the same session list. Counts only (plan: docs/mapper-manual-fixes-plan.md).

Reported: nodes and edges by kind (before, after); nodes and edges added and removed by kind; exits
(host nodes, and edges with a host at one end) added and removed; how many sessions' maps changed, with a
95% Wilson interval. No pass/fail line.

Run:  python -I evaluation/lineage/manual_fixes_compare.py BEFORE_RUN AFTER_RUN [--private FILE]
"""
from __future__ import annotations

import argparse
import json
import math
import os
import sys
from collections import Counter


def wilson(k: int, n: int, z: float = 1.959964):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((c - h) / d, (c + h) / d)


def _load(path):
    with open(path, encoding="utf-8") as fh:
        d = json.load(fh)
    nodes = {n["id"]: n["kind"] for n in d["nodes"]}
    edges = {(e["src"], e["dst"], e["kind"], e["basis"], e["detail"]): e.get("direction") for e in d["edges"]}
    return nodes, edges


def _is_exit(key) -> bool:
    return key[0].startswith("host:") or key[1].startswith("host:")


def compare(before: str, after: str):
    a, b = os.path.join(before, "drawings"), os.path.join(after, "drawings")
    names = sorted(set(os.listdir(a)) | set(os.listdir(b)))
    out = Counter()
    kinds = {k: Counter() for k in ("nodes_before", "nodes_after", "nodes_added", "nodes_removed", "edges_before",
                                    "edges_after", "edges_added", "edges_removed", "exit_edges_added",
                                    "exit_edges_removed", "exit_edges_before", "exit_edges_after",
                                    "direction_before", "direction_after")}
    private = []
    for n in names:
        pa, pb = os.path.join(a, n, "graph.json"), os.path.join(b, n, "graph.json")
        if not os.path.isfile(pa) or not os.path.isfile(pb):
            out["missing_before" if not os.path.isfile(pa) else "missing_after"] += 1
            continue
        out["sessions"] += 1
        na, ea = _load(pa)
        nb, eb = _load(pb)
        for nid, k in na.items():
            kinds["nodes_before"][k] += 1
        for nid, k in nb.items():
            kinds["nodes_after"][k] += 1
        for key, d in ea.items():
            kinds["edges_before"][key[2]] += 1
            if _is_exit(key):
                kinds["exit_edges_before"][key[2] + "/" + key[3]] += 1
                kinds["direction_before"][str(d)] += 1
        for key, d in eb.items():
            kinds["edges_after"][key[2]] += 1
            if _is_exit(key):
                kinds["exit_edges_after"][key[2] + "/" + key[3]] += 1
                kinds["direction_after"][str(d)] += 1
        n_add, n_rem = set(nb) - set(na), set(na) - set(nb)
        e_add, e_rem = set(eb) - set(ea), set(ea) - set(eb)
        for nid in n_add:
            kinds["nodes_added"][nb[nid]] += 1
        for nid in n_rem:
            kinds["nodes_removed"][na[nid]] += 1
        for key in e_add:
            kinds["edges_added"][key[2]] += 1
            if _is_exit(key):
                kinds["exit_edges_added"][key[2] + "/" + key[3]] += 1
        for key in e_rem:
            kinds["edges_removed"][key[2]] += 1
            if _is_exit(key):
                kinds["exit_edges_removed"][key[2] + "/" + key[3]] += 1
        dir_changed = sum(1 for key in set(ea) & set(eb) if ea[key] != eb[key])
        out["edges_direction_changed"] += dir_changed
        changed = bool(n_add or n_rem or e_add or e_rem or dir_changed)
        if changed:
            out["sessions_map_changed"] += 1
            private.append({"name": n, "nodes_added": len(n_add), "nodes_removed": len(n_rem),
                            "edges_added": len(e_add), "edges_removed": len(e_rem)})
        if any(_is_exit(k) for k in e_add | e_rem):
            out["sessions_exits_changed"] += 1
        hosts_a = {i for i, k in na.items() if k == "host"}
        hosts_b = {i for i, k in nb.items() if k == "host"}
        out["host_nodes_added"] += len(hosts_b - hosts_a)
        out["host_nodes_removed"] += len(hosts_a - hosts_b)
    n = out["sessions"]
    rep = dict(sorted(out.items()))
    for key in ("sessions_map_changed", "sessions_exits_changed"):
        lo, hi = wilson(out[key], n)
        rep[key + "_share_pct"] = round(100 * out[key] / n, 3) if n else 0.0
        rep[key + "_wilson95_pct"] = [round(100 * lo, 3), round(100 * hi, 3)]
    for k, c in kinds.items():
        rep[k] = dict(sorted(c.items()))
    return rep, private


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("before")
    ap.add_argument("after")
    ap.add_argument("--private", help="per-session counts with session names (keep outside git)")
    a = ap.parse_args(argv)
    rep, private = compare(a.before, a.after)
    if a.private:
        with open(a.private, "w", encoding="utf-8") as fh:
            json.dump(private, fh, indent=1)
    print(json.dumps(rep, indent=1, sort_keys=True))


if __name__ == "__main__":
    sys.exit(main())
