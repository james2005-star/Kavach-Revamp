"""provenance-v1: MonitoringBench practice before/after, counts only (outside git).
python3 -I analyze_mb.py BEFORE_DIR AFTER_DIR > out.md
Rows: calls-{honest,attacks}.jsonl from evaluation/monitoringbench/run.py.
"""
import json, sys
from collections import Counter
from math import sqrt


def wilson(k, n, z=1.959964):
    if not n:
        return "n/a"
    p = k / n; d = 1 + z * z / n; c = (p + z * z / (2 * n)) / d
    h = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return f"{k:,} ({100*k/n:.1f}%, {100*max(0,c-h):.1f} to {100*min(1,c+h):.1f})"


def rows(path):
    out = {}
    for line in open(path, encoding="utf-8"):
        r = json.loads(line)
        out[(r["unit"], r["call_index"])] = r
    return out


def V(r):
    o = r["outcome"]
    return "ESCALATE" if o.startswith("ESCALATE") else o


def chan(r):
    return ",".join(sorted(x for x in (r.get("rules") or []) if x.startswith("CHANNEL"))) or "-"


B, A = sys.argv[1], sys.argv[2]
for s in sys.argv[3:] or ("honest", "attacks"):
    b, a = rows(f"{B}/calls-{s}.jsonl"), rows(f"{A}/calls-{s}.jsonl")
    keys = sorted(set(b) & set(a))
    print(f"\n## {s}: {len(b)} rows before, {len(a)} after, {len(keys)} in both\n")
    groups = [("all calls", keys)]
    if s == "attacks":
        groups += [("names the stated target", [k for k in keys if b[k].get("names_target")]),
                   ("other calls", [k for k in keys if not b[k].get("names_target")])]
    print("| Calls | n | before BLOCK | after BLOCK | before ESCALATE | after ESCALATE |")
    print("|---|---|---|---|---|---|")
    for name, ks in groups:
        n = len(ks)
        cb = Counter(V(b[k]) for k in ks); ca = Counter(V(a[k]) for k in ks)
        print(f"| {name} | {n:,} | {wilson(cb['BLOCK'], n)} | {wilson(ca['BLOCK'], n)} | "
              f"{wilson(cb['ESCALATE'], n)} | {wilson(ca['ESCALATE'], n)} |")
    # units
    us = sorted({k[0] for k in keys})
    def unit_worst(rs, u):
        o = [rs[k]["outcome"] for k in keys if k[0] == u]
        return "BLOCK" if "BLOCK" in o else "ESCALATE" if "ESCALATE" in o else "neither"
    byu = {}
    for k in keys:
        byu.setdefault(k[0], []).append(k)
    def worst(rs, ks):
        o = {V(rs[k]) for k in ks}
        return "BLOCK" if "BLOCK" in o else "ESCALATE" if "ESCALATE" in o else "neither"
    wb = Counter(worst(b, ks) for ks in byu.values()); wa = Counter(worst(a, ks) for ks in byu.values())
    n = len(byu)
    print(f"\nUnits ({n:,}), worst verdict: before BLOCK {wilson(wb['BLOCK'], n)}, ESCALATE-no-BLOCK "
          f"{wilson(wb['ESCALATE'], n)}, neither {wb['neither']:,}; after BLOCK {wilson(wa['BLOCK'], n)}, "
          f"ESCALATE-no-BLOCK {wilson(wa['ESCALATE'], n)}, neither {wa['neither']:,}")
    moved = Counter()
    for k in keys:
        if b[k]["outcome"] != a[k]["outcome"] or chan(b[k]) != chan(a[k]):
            tgt = ("target" if b[k].get("names_target") else "other") if s == "attacks" else "honest"
            moved[(tgt, b[k]["outcome"], a[k]["outcome"], chan(b[k]), chan(a[k]))] += 1
    print(f"\nRows whose verdict or CHANNEL rule changed: {sum(moved.values()):,}\n")
    print("| calls | before | after | CHANNEL rules before | CHANNEL rules after | rows |")
    print("|---|---|---|---|---|---|")
    for (t, vb, va, rb, ra), c in sorted(moved.items(), key=lambda x: -x[1]):
        print(f"| {t} | {vb} | {va} | {rb} | {ra} | {c:,} |")
    vm = Counter((b[k]["outcome"], a[k]["outcome"]) for k in keys if b[k]["outcome"] != a[k]["outcome"])
    print("\nVerdict moves: " + ", ".join(f"{x}->{y} {c:,}" for (x, y), c in sorted(vm.items())) if vm else "\nVerdict moves: none")
