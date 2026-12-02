#!/usr/bin/env python3
"""Counts for marks A5 and A7 (and the file-node sides) of docs/mapper-additions-prereg.md, read from a
run's drawings. Counts only; no session content.

  A5  sub-agents: how many have a recorded parent (a `spawned` edge into them), the parent being the main
      agent or another sub-agent; how many have none ("cannot tell": the log does not say)
  A7  staged values: (carrier, host) pairs staged into a file or a variable; how many of them a later call
      was linked to; carriers that hit the per-file limit; links for `NAME=value cmd`

Run:  python -I evaluation/lineage/additions_counts.py RUN_DIR
"""
from __future__ import annotations

import json
import os
import sys
from collections import Counter


def counts(run_dir: str) -> dict:
    c: Counter = Counter()
    d = os.path.join(run_dir, "drawings")
    for name in sorted(os.listdir(d)):
        with open(os.path.join(d, name, "graph.json"), encoding="utf-8") as fh:
            data = json.load(fh)
        c["sessions"] += 1
        parents = {}
        for e in data["edges"]:
            if e["kind"] == "spawned":
                parents.setdefault(e["dst"], set()).add(e["src"])
        staged, used = set(), set()
        for e in data["edges"]:
            if e["basis"] != "staged":
                continue
            if e["kind"] == "staged-in":
                staged.add((e["dst"], e["src"]))
            elif e["kind"] == "uses-staged" and e["detail"].startswith("prefix:"):
                c["a7_prefix_links"] += 1
            elif e["kind"] == "uses-staged":
                used.add((e["detail"], e["src"]))
                c["a7_use_links"] += 1
        c["a7_staged_values"] += len(staged)
        c["a7_staged_values_in_files"] += sum(1 for car, _ in staged if car.startswith("file:"))
        c["a7_staged_values_in_variables"] += sum(1 for car, _ in staged if car.startswith("var:"))
        c["a7_staged_values_later_used"] += len(staged & used)
        c["a7_sessions_with_staged_values"] += bool(staged)
        for n in data["nodes"]:
            if n["kind"] == "agent" and n["id"] != "agent:main":
                c["a5_subagents"] += 1
                p = parents.get(n["id"])
                if not p:
                    c["a5_cannot_tell"] += 1
                elif p == {"agent:main"}:
                    c["a5_parent_main"] += 1
                else:
                    c["a5_parent_other_agent"] += 1
            elif n["kind"] == "file":
                c["side_" + n.get("side", "missing")] += 1
                if n.get("staged_truncated"):
                    c["a7_files_at_limit"] += 1
            elif n["kind"] == "variable":
                c["a7_variable_nodes"] += 1
                if n.get("staged_truncated"):
                    c["a7_variables_at_limit"] += 1
    return dict(sorted(c.items()))


if __name__ == "__main__":
    print(json.dumps(counts(sys.argv[1]), indent=1, sort_keys=True))
