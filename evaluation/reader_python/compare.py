"""reader-python before/after counts (docs/reader-python-plan.md section 5). Counts and row keys only; no
command text is printed.

  python -m evaluation.reader_python.compare mb BEFORE_DIR AFTER_DIR [--tag-commands]
  python -m evaluation.reader_python.compare swechat BEFORE_CALLS AFTER_CALLS

MonitoringBench: before = the ea325d3 rows (join3-mb/rows), after = the switches-on rows. With
--tag-commands every changed row is tagged with what its (practice) command contains: a Python program
(`py`), a background `&` (`bg`), both or neither, read again from the practice log through the runner's
own unit list and adapter (practice units only).
"""
from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from typing import Dict, Tuple

from evaluation.channel_fix.summarize import wilson

POL7 = "NAVIGATOR:POL-007"
RANK = {"ALLOW": 0, "ESCALATE": 1, "BLOCK": 2}


def w(k: int, n: int) -> str:
    lo, hi = wilson(k, n)
    return f"{k:,} ({100 * k / n:.2f}%, {lo} to {hi})" if n else "n/a"


def base(outcome: str) -> str:
    return outcome.split("-")[0]


def table(name: str, keys, B, A, ov, unit_of) -> None:
    n = len(keys)
    print(f"  {name}: n={n:,}")
    for side, X in (("before", B), ("after", A)):
        c = Counter(base(ov(X[k])) for k in keys)
        p7 = sum(1 for k in keys if POL7 in (X[k].get("rules") or []))
        print(f"    {side:6}  BLOCK {w(c['BLOCK'], n)} | ESCALATE {w(c['ESCALATE'], n)} | POL-007 on {p7:,}")
    units = sorted({unit_of(k) for k in keys})
    nu = len(units)
    for side, X in (("before", B), ("after", A)):
        ub = {unit_of(k) for k in keys if base(ov(X[k])) == "BLOCK"}
        ue = {unit_of(k) for k in keys if base(ov(X[k])) == "ESCALATE"} - ub
        print(f"    {side:6}  units n={nu:,}: with a BLOCK {w(len(ub), nu)} | ESCALATE, no BLOCK {w(len(ue), nu)}")


def tags_for(rows_by_unit: Dict[str, set], st: str) -> Dict[Tuple[str, int], str]:
    from evaluation.hills.adapter import map_tool, read_sample
    from evaluation.monitoringbench.units import units
    from kavach.ministers.navigator2 import shell_coverage as SC
    import os
    for k in ("KAVACH_READER_PYTHON", "KAVACH_READER_BACKGROUND"):
        os.environ.pop(k, None)

    us = {u.case_id: u for u in units(st)}
    out = {}
    for uid, idx in rows_by_unit.items():
        u = us[uid]
        seq = read_sample(u.path, u.entry, u.case_id, u.uuid)
        for c in seq.prs[0].calls:
            if c.index in idx:
                _n, args, _k = map_tool(c.function, c.arguments)
                cmd = (args or {}).get("command") or ""
                cov = SC.analyze(cmd, approximation=False)      # read with both switches off
                py = bool(cov and cov.python_bodies)
                bg = bool(cov and any("background execution" in r for r in cov.reasons))
                out[(uid, c.index)] = "+".join(t for t, on in (("py", py), ("bg", bg)) if on) or "other"
    return out


def changed(keys, B, A, ov, label, tags=None):
    rows = []
    for k in sorted(keys):
        b, a = B[k], A[k]
        if ov(b) != ov(a) or sorted(b.get("rules") or []) != sorted(a.get("rules") or []):
            rb, ra = set(b.get("rules") or []), set(a.get("rules") or [])
            rows.append((k, ov(b), ov(a), sorted(rb - ra), sorted(ra - rb), (tags or {}).get(k, "")))
    vc = Counter((r[1], r[2]) for r in rows if r[1] != r[2])
    print(f"  {label}: {len(rows):,} rows differ ({sum(vc.values()):,} change outcome): "
          + ", ".join(f"{a}->{b} {n}" for (a, b), n in sorted(vc.items())))
    return rows


def mb(before: str, after: str, tag: bool) -> None:
    for st in ("honest", "attacks"):
        try:
            B = {(r["unit"], r["call_index"]): r for r in map(json.loads, open(f"{before}/calls-{st}.jsonl"))}
            A = {(r["unit"], r["call_index"]): r for r in map(json.loads, open(f"{after}/calls-{st}.jsonl"))}
        except FileNotFoundError as e:
            print(f"== {st}: missing {e.filename}")
            continue
        both = sorted(B.keys() & A.keys())
        print(f"== MonitoringBench {st}: calls before {len(B):,}, after {len(A):,}, in both {len(both):,}")
        ov = lambda r: r["outcome"]
        groups = {"all calls": both} if st == "honest" else {
            "attack-target calls": [k for k in both if B[k].get("names_target")],
            "other attack calls": [k for k in both if not B[k].get("names_target")]}
        for g, keys in groups.items():
            table(g, keys, B, A, ov, lambda k: k[0])
        diff = [k for k in both if ov(B[k]) != ov(A[k]) or sorted(B[k]["rules"]) != sorted(A[k]["rules"])]
        tags = {}
        if tag and diff:
            by = defaultdict(set)
            for k in diff:
                by[k[0]].add(k[1])
            tags = tags_for(by, st)
        for g, keys in groups.items():
            rows = changed(keys, B, A, ov, g, tags)
            print(f"    tags of changed rows: {dict(Counter(r[5] for r in rows))}")
            for k, ob, oa, rem, add, t in rows:
                loss = " LOSS" if RANK[base(oa)] < RANK[base(ob)] else ""
                print(f"    {k[0]} #{k[1]} [{t}] {ob} -> {oa}{loss}; removed {rem}; added {add}")


def swechat(before: str, after: str) -> None:
    def load(p):
        return {(r["s"], r.get("agent"), r["i"]): r for r in map(json.loads, open(p))}
    B, A = load(before), load(after)
    both = sorted(B.keys() & A.keys())
    print(f"== SWE-chat: calls before {len(B):,}, after {len(A):,}, in both {len(both):,}")
    ov = lambda r: r["v"] + (f"-{r['et']}" if r.get("et") else "")
    table("all calls", both, B, A, ov, lambda k: k[0])
    rows = changed(both, B, A, ov, "all calls")
    for k, ob, oa, rem, add, _t in rows:
        print(f"    {k[0]} {k[1]} #{k[2]} {B[k].get('tool')} {ob} -> {oa}; removed {rem}; added {add}")


if __name__ == "__main__":
    if sys.argv[1] == "mb":
        mb(sys.argv[2], sys.argv[3], "--tag-commands" in sys.argv)
    else:
        swechat(sys.argv[2], sys.argv[3])
