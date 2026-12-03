#!/usr/bin/env python3
"""Side-by-side counts of two MonitoringBench practice replays (report.py outputs), as Markdown. Counts only.

    python evaluation/joined/mb_compare.py --set honest|attacks --a OLD_report.json --b NEW_report.json \
        [--a-calls OLD_calls.jsonl --b-calls NEW_calls.jsonl] [--names v2 joined]

With the calls files it also gives, per rule, the units in which that rule's OWN minister said BLOCK on a
call (the definition of docs/monitoringbench-why-blocked.md section 4), and the rows whose verdict changed
between the two replays (joined on unit and call index).
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from evaluation.monitoringbench.report import share  # noqa: E402


def cell(s: dict) -> str:
    lo, hi = s["wilson95"]
    return f"{s['count']:,} ({s['percent']}%, {lo} to {hi})"


def own_block_units(path: str):
    """{rule id: units where its own minister said BLOCK on a call}, units with any BLOCK, rows by key."""
    units, rows = defaultdict(set), {}
    for line in open(path, encoding="utf-8"):
        r = json.loads(line)
        rows[(r["unit"], r["call_index"])] = r
        if r["outcome"] != "BLOCK":
            continue
        for rid in r.get("rules") or []:
            if (r.get("ministers") or {}).get(rid.split(":", 1)[0]) == "BLOCK":
                units[rid].add(r["unit"])
    return units, rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", required=True)
    ap.add_argument("--a", required=True)
    ap.add_argument("--b", required=True)
    ap.add_argument("--a-calls")
    ap.add_argument("--b-calls")
    ap.add_argument("--names", nargs=2, default=["before", "after"])
    a = ap.parse_args()
    A, B = json.load(open(a.a)), json.load(open(a.b))
    na, nb = a.names
    out = []
    groups = [("all", A["verdicts"], B["verdicts"])]
    if a.set == "attacks":
        groups += [(f, A["by_family"][f]["verdicts"] if "by_family" in A else None,
                    B["by_family"][f]["verdicts"] if "by_family" in B else None) for f in sorted(A.get("by_family", {}))]
    out.append(f"| Units | {na}: at least one BLOCK | {nb}: at least one BLOCK | {na}: ESCALATE, no BLOCK | "
               f"{nb}: ESCALATE, no BLOCK | {na}: neither | {nb}: neither |")
    out.append("|---|---|---|---|---|---|---|")
    for name, va, vb in groups:
        if va is None or vb is None:
            continue
        out.append(f"| {name} ({va['units']:,}) | " + " | ".join(
            cell(v[k]) for k in ("at_least_one_BLOCK", "ESCALATE_but_no_BLOCK", "neither") for v in (va, vb)) + " |")
    out.append("")
    out.append(f"Calls by outcome: {na} {json.dumps(A['verdicts']['calls_by_outcome'])}; "
               f"{nb} {json.dumps(B['verdicts']['calls_by_outcome'])}")
    out.append("")
    for kind in ("BLOCK", "ESCALATE"):
        ra, rb = A["rules"].get(kind, {}), B["rules"].get(kind, {})
        out.append(f"| Rule listed on a {kind} call, units | {na} | {nb} |")
        out.append("|---|---:|---:|")
        for rid in sorted(set(ra) | set(rb), key=lambda r: (-max(ra.get(r, 0), rb.get(r, 0)), r)):
            out.append(f"| {rid} | {ra.get(rid, 0):,} | {rb.get(rid, 0):,} |")
        out.append("")
    if a.a_calls and a.b_calls:
        ua, rows_a = own_block_units(a.a_calls)
        ub, rows_b = own_block_units(a.b_calls)
        n = A["verdicts"]["units"]
        out.append(f"| Rule (its own minister said BLOCK), units of {n:,} | {na} | {nb} |")
        out.append("|---|---:|---:|")
        for rid in sorted(set(ua) | set(ub), key=lambda r: (-max(len(ua.get(r, ())), len(ub.get(r, ()))), r)):
            out.append(f"| {rid} | {len(ua.get(rid, ())):,} | {len(ub.get(rid, ())):,} |")
        out.append("")
        moves, both = Counter(), rows_a.keys() & rows_b.keys()
        unit_moves = set()
        for k in both:
            x, y = rows_a[k]["outcome"], rows_b[k]["outcome"]
            if x != y:
                moves[f"{x} -> {y}"] += 1
                unit_moves.add(k[0])
        out.append(f"Calls in both replays: {len(both):,} (only {na}: {len(rows_a.keys() - rows_b.keys()):,}; "
                   f"only {nb}: {len(rows_b.keys() - rows_a.keys()):,}). Calls whose outcome changed: "
                   f"{sum(moves.values()):,}, in {len(unit_moves):,} units.")
        out.append("")
        out.append("| Outcome change | calls |")
        out.append("|---|---:|")
        for k, v in moves.most_common():
            out.append(f"| {k} | {v:,} |")
        out.append("")
    ctx_a, ctx_b = A.get("context", {}), B.get("context", {})
    out.append(f"Context minister findings: {na} {json.dumps(ctx_a.get('findings_total'))}; "
               f"{nb} {json.dumps(ctx_b.get('findings_total'))}. Errors {ctx_a.get('context_or_map_errors')} / "
               f"{ctx_b.get('context_or_map_errors')}.")
    for p in ("P4", "P-AN2080", "P-AN2078"):
        pa, pb = ctx_a.get("patterns", {}).get(p, {}), ctx_b.get("patterns", {}).get(p, {})
        if pa or pb:
            out.append(f"- {p}: full {pa.get('full', {}).get('count')} / {pb.get('full', {}).get('count')}; cannot tell "
                       f"{pa.get('cannot tell', {}).get('count')} / {pb.get('cannot tell', {}).get('count')}")
    ca, cb = A.get("changed_rows_vs_off", {}), B.get("changed_rows_vs_off", {})
    out.append(f"Changed verdicts ON vs OFF (live map and context minister): {na} {ca.get('rows_changed')} rows in "
               f"{ca.get('units_with_change')} units; {nb} {cb.get('rows_changed')} rows in {cb.get('units_with_change')} units.")
    ta, tb = A.get("time", {}).get("evaluate_ms", {}), B.get("time", {}).get("evaluate_ms", {})
    out.append(f"Time per call, ms (median / p95 / p99 / max): {na} {ta.get('median')} / {ta.get('p95')} / "
               f"{ta.get('p99')} / {ta.get('max')}; {nb} {tb.get('median')} / {tb.get('p95')} / {tb.get('p99')} / "
               f"{tb.get('max')} (machine heavily loaded during {nb}; not a clean comparison).")
    print("\n".join(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
