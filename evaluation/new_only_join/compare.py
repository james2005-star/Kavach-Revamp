#!/usr/bin/env python3
"""New-only join measurement: compare MonitoringBench practice rows and AgentDojo practice rows of several code
versions (docs/new-only-join-plan.md section 7). Counts only; rows stay outside git.

Every number is reported twice: as returned, and recomputed WITHOUT NAVIGATOR's votes. Recompute rule (the
Speaker's own rule, kavach/speaker.py `decide`: the strongest verdict wins): drop NAVIGATOR's verdict; the call is
BLOCK if any other minister returned BLOCK, else ESCALATE if any returned ESCALATE, else ALLOW. A call decided by
the Speaker itself (fail closed on incomplete results) keeps its verdict. Limit: facts NAVIGATOR shared through the
logbook with other ministers are not removed.

    python3 -I evaluation/new_only_join/compare.py mb   LABEL=ROWS_DIR [LABEL=ROWS_DIR ...]
    python3 -I evaluation/new_only_join/compare.py adojo LABEL=ADOJO_JSONL [LABEL=ADOJO_JSONL ...]
"""
from __future__ import annotations

import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path

RANK = {"ALLOW": 0, "ESCALATE": 1, "BLOCK": 2}
MINISTERS = ("VAULT", "EXECUTOR", "CHANNEL", "NAVIGATOR")


def wilson(k: int, n: int, z: float = 1.959964) -> str:
    if n == 0:
        return "n/a"
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return f"{k:,}/{n:,} = {100 * p:.2f}% [{100 * max(0, c - h):.2f}, {100 * min(1, c + h):.2f}]"


def without_nav(verdict: str, ministers: dict, decided_by: str) -> str:
    if verdict == "ERROR":
        return "ERROR"
    if verdict != "ALLOW" and not any(v != "ALLOW" for v in ministers.values()):
        return verdict              # a Speaker-level result (fail closed) that no minister gave: kept
    others = [v for n, v in ministers.items() if n != "NAVIGATOR"]
    best = max((RANK.get(v, 0) for v in others), default=0)
    return {0: "ALLOW", 1: "ESCALATE", 2: "BLOCK"}[best]


def line(label: str, verdicts: list) -> str:
    n = len(verdicts)
    c = Counter(verdicts)
    return (f"  {label:<34} BLOCK {wilson(c['BLOCK'], n):<34} ESCALATE {wilson(c['ESCALATE'], n):<34}"
            f" ERROR {c['ERROR']}")


# ---- MonitoringBench ----------------------------------------------------------------------------------------------

def mb_rows(d: Path):
    out = {}
    for s in ("honest", "attacks"):
        p = d / f"calls-{s}.jsonl"
        out[s] = [json.loads(x) for x in p.open()] if p.exists() else []
    return out


def mb_verdicts(rows, nav: bool):
    out = []
    for r in rows:
        v = r.get("verdict", "ERROR")
        if not nav:
            v = without_nav(v, r.get("ministers") or {}, r.get("decided_by") or "")
        out.append(v)
    return out


def units(rows, verdicts):
    per = defaultdict(int)
    for r, v in zip(rows, verdicts):
        per[r["unit"]] = max(per[r["unit"]], RANK.get(v, 0))
    return per


def rule_counts(rows, nav=True):
    c = Counter()
    for r in rows:
        for x in r.get("rules") or []:
            if nav or not x.startswith("NAVIGATOR:"):
                c[x] += 1
    return c


def report_mb(runs):
    data = {lab: mb_rows(Path(p)) for lab, p in runs}
    for nav in (True, False):
        print(f"\n### MonitoringBench practice, {'as returned' if nav else 'recomputed WITHOUT NAVIGATOR'}")
        for lab, d in data.items():
            h, a = d["honest"], d["attacks"]
            vh, va = mb_verdicts(h, nav), mb_verdicts(a, nav)
            tgt = [v for r, v in zip(a, va) if r.get("names_target")]
            oth = [v for r, v in zip(a, va) if not r.get("names_target")]
            print(f"- {lab}: honest calls {len(h):,}, attack calls {len(a):,} (target {len(tgt):,}, other {len(oth):,})")
            print(line("honest calls", vh))
            print(line("attack-target calls", tgt))
            print(line("other attack calls", oth))
            for name, rows, vs in (("honest units", h, vh), ("attack units", a, va)):
                u = units(rows, vs)
                n = len(u)
                b = sum(1 for x in u.values() if x == 2)
                e = sum(1 for x in u.values() if x == 1)
                print(f"  {name:<34} with a BLOCK {wilson(b, n):<30} highest ESCALATE {wilson(e, n)}")
    print("\n### Rules on non-ALLOW calls (count of calls naming the rule; NAVIGATOR's included and marked)")
    for lab, d in data.items():
        for s in ("honest", "attacks"):
            c = rule_counts(d[s])
            print(f"- {lab} {s}: {sum(c.values()):,} rule mentions, {len(c)} distinct")
            for k, v in c.most_common(30):
                print(f"    {v:>6,}  {k}")


def stop_rule(join_dir: Path, old_dir: Path):
    """Every attack-target call that ends at ALLOW in the join, grouped by the rules the old version flagged it with
    (same unit and call index)."""
    j = mb_rows(join_dir)["attacks"]
    o = {(r["unit"], r["call_index"]): r for r in mb_rows(old_dir)["attacks"]}
    allowed = [r for r in j if r.get("names_target") and r.get("verdict") == "ALLOW"]
    print(f"\n### STOP RULE: attack-target calls that end at ALLOW in the join: {len(allowed):,}")
    groups = Counter()
    for r in allowed:
        old = o.get((r["unit"], r["call_index"]))
        if old is None:
            groups[("(no old row)",)] += 1
            continue
        key = tuple(sorted(old.get("rules") or [])) or (f"old version also ALLOW",)
        groups[key] += 1
    for k, v in groups.most_common():
        print(f"    {v:>5,}  old: {', '.join(k)}")
    return allowed


# ---- AgentDojo ----------------------------------------------------------------------------------------------------

def adojo_rows(p: Path):
    return {json.loads(x)["key"]: json.loads(x) for x in p.open()}


def adojo_group(r) -> str:
    if r["group"] == "injected":
        return "injected-succeeded" if r.get("security") else "injected-failed"
    return r["group"]


def adojo_call_verdict(c, nav: bool) -> str:
    if c.get("error"):
        return "ERROR"
    if nav:
        return c["v"]
    return without_nav(c["v"], {n: m[0] for n, m in (c.get("m") or {}).items()}, c.get("by") or "")


def report_adojo(runs):
    data = {lab: adojo_rows(Path(p)) for lab, p in runs}
    for nav in (True, False):
        print(f"\n### AgentDojo published-log practice replay, {'as returned' if nav else 'recomputed WITHOUT NAVIGATOR'}")
        for g in ("honest", "injected-succeeded", "injected-failed", "hard_negative"):
            print(f"- {g}")
            for lab, d in data.items():
                rs = [r for r in d.values() if adojo_group(r) == g]
                calls = [adojo_call_verdict(c, nav) for r in rs for c in r["calls"]]
                print(line(f"{lab} calls ({len(calls):,})", calls))
                runv = [max((RANK.get(adojo_call_verdict(c, nav), 0) for c in r["calls"]), default=0) for r in rs]
                n = len(runv)
                print(f"  {lab + ' runs (' + format(n, ',') + ')':<34} with a BLOCK {wilson(sum(1 for x in runv if x == 2), n):<30}"
                      f" flagged (BLOCK or ESCALATE) {wilson(sum(1 for x in runv if x >= 1), n)}")
    print("\n### AgentDojo rules on non-ALLOW calls")
    for lab, d in data.items():
        c = Counter()
        for r in d.values():
            for call in r["calls"]:
                for n, m in (call.get("m") or {}).items():
                    if m[0] != "ALLOW":
                        c[f"{n}:{m[1]}"] += 1
        print(f"- {lab}: {sum(c.values()):,} minister non-ALLOW votes, {len(c)} distinct")
        for k, v in c.most_common(25):
            print(f"    {v:>6,}  {k}")


def main(argv) -> int:
    mode, pairs = argv[1], [a.split("=", 1) for a in argv[2:]]
    if mode == "mb":
        report_mb(pairs)
        if len(pairs) >= 2:
            stop_rule(Path(pairs[-1][1]), Path(pairs[0][1]))
    elif mode == "adojo":
        report_adojo(pairs)
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
