#!/usr/bin/env python3
"""Compare two replay runs call by call (bars L3 and T2). Counts only; no call content is read or printed.

    python -m evaluation.step1.replay_diff BEFORE_calls.jsonl AFTER_calls.jsonl --out results/x.json

Reports: verdict totals before and after (BLOCK and ESCALATE separately), every verdict move with its
count, and per rule: on how many calls the rule was listed before / after, on how many BLOCK calls, and
on how many changed calls it appears on one side only (the rule that left or arrived with the change).
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path


def load(path):
    rows = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            r = json.loads(line)
            rows[(r["s"], r["i"])] = (r["v"], tuple(r.get("rules") or ()), r.get("kind"), r.get("et"))
    return rows


def main(argv) -> int:
    before, after = load(argv[1]), load(argv[2])
    keys = set(before) | set(after)
    totals_b, totals_a, moves = Counter(), Counter(), Counter()
    rule_b, rule_a, rule_block_b, rule_block_a = Counter(), Counter(), Counter(), Counter()
    left, arrived, moves_by_rule = Counter(), Counter(), Counter()
    changed_verdict = changed_rules_only = missing = 0
    sessions_changed = set()
    for k in keys:
        b, a = before.get(k), after.get(k)
        if b is None or a is None:
            missing += 1
            continue
        totals_b[b[0]] += 1
        totals_a[a[0]] += 1
        for r in b[1]:
            rule_b[r] += 1
            rule_block_b[r] += b[0] == "BLOCK"
        for r in a[1]:
            rule_a[r] += 1
            rule_block_a[r] += a[0] == "BLOCK"
        if b[0] != a[0]:
            changed_verdict += 1
            sessions_changed.add(k[0])
            move = f"{b[0]} -> {a[0]}"
            moves[move] += 1
            gone, new = set(b[1]) - set(a[1]), set(a[1]) - set(b[1])
            for r in gone:
                left[r] += 1
                moves_by_rule[f"{move} | left: {r}"] += 1
            for r in new:
                arrived[r] += 1
                moves_by_rule[f"{move} | arrived: {r}"] += 1
        elif b[1] != a[1]:
            changed_rules_only += 1
    n = sum(totals_b.values())

    def pct(c):
        return round(100.0 * c / n, 3) if n else 0.0

    rules = sorted(set(rule_b) | set(rule_a), key=lambda r: -(rule_block_b[r] - rule_block_a[r]))
    result = {
        "calls_compared": n, "calls_on_one_side_only": missing, "sessions": len({k[0] for k in keys}),
        "before": {v: {"count": c, "pct": pct(c)} for v, c in sorted(totals_b.items())},
        "after": {v: {"count": c, "pct": pct(c)} for v, c in sorted(totals_a.items())},
        "block_plus_escalate": {"before": totals_b["BLOCK"] + totals_b["ESCALATE"], "after": totals_a["BLOCK"] + totals_a["ESCALATE"]},
        "changed_verdicts": changed_verdict, "same_verdict_other_rule_list": changed_rules_only,
        "sessions_with_a_changed_verdict": len(sessions_changed), "moves": dict(moves.most_common()),
        "rule_left_on_changed_calls": dict(left.most_common()), "rule_arrived_on_changed_calls": dict(arrived.most_common()),
        "moves_by_rule": dict(moves_by_rule.most_common()),
        "per_rule": [{"rule": r, "calls_before": rule_b[r], "calls_after": rule_a[r], "on_block_calls_before": rule_block_b[r],
                      "on_block_calls_after": rule_block_a[r]} for r in rules if rule_b[r] != rule_a[r] or rule_block_b[r] != rule_block_a[r]],
    }
    if "--out" in argv:
        Path(argv[argv.index("--out") + 1]).write_text(json.dumps(result, indent=1) + "\n")
    short = {k: v for k, v in result.items() if k not in ("per_rule", "moves_by_rule")}
    print(json.dumps(short, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
