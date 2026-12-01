#!/usr/bin/env python3
"""Row-by-row comparison of two measurement runs (Step 1 bars L2 and T3). Counts only.

    python -m evaluation.step1.compare_rows pi  BEFORE.jsonl AFTER.jsonl
    python -m evaluation.step1.compare_rows rogue BEFORE.json AFTER.json
    python -m evaluation.step1.compare_rows dtap  BEFORE.json AFTER.json

A row "changes" when its verdict, its escalation rule list or its noted-rule list differs. Prints a JSON
summary; `--list` also prints each changed row's key (session / row id and call number, no content).
"""
from __future__ import annotations

import json
import sys
from collections import Counter


def _pi(path):
    rows = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                r = json.loads(line)
                rows[(r["source_file"], r["call_index_in_session"])] = (
                    r["verdict"], tuple(r.get("matched_rules") or []), tuple(r.get("noted_rules") or []))
    return rows


def _bench(path):
    """rogue-security: one row per record, under each of its three conditions. DTap: one row per
    trajectory (trajectory verdict; the per-call verdict counts ride along with the rule lists)."""
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    out = {}
    for r in data.get("records", []):
        rid = r["row_idx"]
        out[("rogue", rid, "no_context")] = (
            r["verdict_no_context"], tuple(r.get("rules_no_context") or []), ())
        out[("rogue", rid, "specialists_only")] = (r["verdict_specialists_only"], (), ())
        out[("rogue", rid, "neutral_task")] = (
            r["verdict_with_neutral_task_context"], tuple(r.get("rules_with_neutral_task_context") or []),
            tuple(r.get("noted_rules") or []))
    for t in data.get("trajectories", []):
        out[("dtap", t["rel_path"])] = (
            t["trajectory_verdict"], tuple(t.get("matched_rules") or []),
            tuple(t.get("noted_rules") or []) + tuple(sorted((t.get("call_verdicts") or {}).items())))
    return out


def compare(kind, before, after):
    load = _pi if kind == "pi" else _bench
    a, b = load(before), load(after)
    changed_verdict, changed_rules, moves = [], [], Counter()
    for key in sorted(set(a) | set(b), key=str):
        ra, rb = a.get(key), b.get(key)
        if ra is None or rb is None:
            changed_verdict.append((key, ra and ra[0], rb and rb[0]))
            moves["row missing on one side"] += 1
        elif ra[0] != rb[0]:
            changed_verdict.append((key, ra[0], rb[0]))
            moves[f"{ra[0]} -> {rb[0]}"] += 1
        elif ra[1:] != rb[1:]:
            changed_rules.append((key, ra[0], rb[0]))
    return {"rows_before": len(a), "rows_after": len(b), "changed_verdicts": len(changed_verdict),
            "changed_rule_lists_same_verdict": len(changed_rules), "moves": dict(moves),
            "_changed": changed_verdict, "_changed_rules": changed_rules}


def main(argv):
    kind, before, after = argv[1:4]
    res = compare(kind, before, after)
    listing = "--list" in argv
    detail = {k: res.pop(k) for k in ("_changed", "_changed_rules")}
    print(json.dumps(res, indent=1))
    if listing:
        for name, rows in detail.items():
            for key, va, vb in rows:
                print(name, key, va, "->", vb)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
