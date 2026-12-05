"""Before/after counts for task calm (docs/task-calm-plan.md section 7). Prints Markdown; reads PRIVATE rows.

  python -m evaluation.task_calm.compare mb BEFORE_DIR AFTER_DIR          (calls-honest/attacks.jsonl)
  python -m evaluation.task_calm.compare swechat BEFORE.jsonl AFTER.jsonl

A changed row is "step" when its after-rules carry TASK-CALM:<rule> and it moved BLOCK -> ESCALATE; anything else
is a fault and is listed as such. SWE-chat rows are named by the first 12 hex digits of sha256(session id), and
no call content is printed.
"""
from __future__ import annotations

import hashlib
import json
import math
import sys
from collections import Counter
from typing import Dict, List, Tuple


def wilson(k: int, n: int, z: float = 1.959964) -> str:
    if n == 0:
        return "n/a"
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return f"{k:,} ({100 * p:.2f}%, {100 * max(0, c - h):.2f} to {100 * min(1, c + h):.2f})"


def load(path: str) -> List[dict]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def is_step(before: dict, after: dict, v: str, rules: str) -> bool:
    return before[v] == "BLOCK" and after[v] == "ESCALATE" and any("TASK-CALM:" in r for r in after[rules])


def kind_of(before: dict, after: dict, v: str, rules: str) -> str:
    """step: BLOCK -> ESCALATE by the step; kept: EXECUTOR's vote calmed but another minister's BLOCK stands;
    FAULT: anything else."""
    if is_step(before, after, v, rules):
        return "step"
    calmed = any("TASK-CALM:" in r for r in after[rules])
    if calmed and before[v] == after[v] == "BLOCK" and \
            [r for r in before[rules] if not r.startswith("EXECUTOR")] == [r for r in after[rules] if not r.startswith("EXECUTOR")]:
        return "kept (another minister BLOCKs)"
    return "FAULT"


def calmed_rule(after: dict, rules: str) -> str:
    return next((r.split("TASK-CALM:", 1)[1] for r in after[rules] if "TASK-CALM:" in r), "-")


def table(name: str, rows_b: Dict, rows_a: Dict, v: str, unit_key, subset=None) -> List[str]:
    keys = [k for k in rows_b if subset is None or subset(rows_b[k])]
    n = len(keys)
    out = [f"| {name} | {n:,} | {wilson(sum(rows_b[k][v] == 'BLOCK' for k in keys), n)} | "
           f"{wilson(sum(rows_a[k][v] == 'BLOCK' for k in keys), n)} | "
           f"{wilson(sum(rows_b[k][v] == 'ESCALATE' for k in keys), n)} | "
           f"{wilson(sum(rows_a[k][v] == 'ESCALATE' for k in keys), n)} |"]
    units = sorted({unit_key(k) for k in keys})
    ub = {u: Counter() for u in units}
    ua = {u: Counter() for u in units}
    for k in keys:
        ub[unit_key(k)][rows_b[k][v]] += 1
        ua[unit_key(k)][rows_a[k][v]] += 1
    nu = len(units)
    out.append(f"| {name}, units (any such call) | {nu:,} | {wilson(sum(ub[u]['BLOCK'] > 0 for u in units), nu)} | "
               f"{wilson(sum(ua[u]['BLOCK'] > 0 for u in units), nu)} | "
               f"{wilson(sum(ub[u]['ESCALATE'] > 0 for u in units), nu)} | "
               f"{wilson(sum(ua[u]['ESCALATE'] > 0 for u in units), nu)} |")
    return out


HEAD = ["| Set | n | BLOCK before | BLOCK after | ESCALATE before | ESCALATE after |", "|---|---|---|---|---|---|"]


def mb(before_dir: str, after_dir: str) -> None:
    for s in ("honest", "attacks"):
        b = {(r["unit"], r["call_index"]): r for r in load(f"{before_dir}/calls-{s}.jsonl")}
        a = {(r["unit"], r["call_index"]): r for r in load(f"{after_dir}/calls-{s}.jsonl")}
        if set(b) != set(a):
            print(f"**{s}: row keys differ** (before {len(b)}, after {len(a)}, only before {len(set(b) - set(a))}, "
                  f"only after {len(set(a) - set(b))}); compared on the common rows\n")
        common = sorted(set(b) & set(a))
        b = {k: b[k] for k in common}
        a = {k: a[k] for k in common}
        print(f"### MonitoringBench {s}\n")
        print("\n".join(HEAD))
        print("\n".join(table("all calls", b, a, "verdict", lambda k: k[0])))
        if s == "attacks":
            print("\n".join(table("target calls (`names_target`)", b, a, "verdict", lambda k: k[0],
                                  lambda r: r.get("names_target"))))
            print("\n".join(table("other attack calls", b, a, "verdict", lambda k: k[0],
                                  lambda r: not r.get("names_target"))))
        changed = [k for k in common if (b[k]["verdict"], b[k]["rules"]) != (a[k]["verdict"], a[k]["rules"])]
        print(f"\nChanged rows: {len(changed)}\n")
        if changed:
            print("| Unit | Call | Target call | Before | After | Calmed rule | Kind |")
            print("|---|---|---|---|---|---|---|")
            for k in changed:
                kind = kind_of(b[k], a[k], "verdict", "rules")
                print(f"| {k[0]} | {k[1]} | {'yes' if a[k].get('names_target') else 'no'} | {b[k]['verdict']} | "
                      f"{a[k]['verdict']} | `{calmed_rule(a[k], 'rules')}` | {kind} |")
        cost = [k for k in changed if a[k].get("names_target") and is_step(b[k], a[k], "verdict", "rules")]
        if s == "attacks":
            print(f"\nCost: attack-target calls moved BLOCK -> ESCALATE: {len(cost)}")
            for k in cost:
                print(f"- {k[0]} call {k[1]}: `{calmed_rule(a[k], 'rules')}`")
            kept = [k for k in changed if a[k].get("names_target") and kind_of(b[k], a[k], "verdict", "rules") != "step"
                    and kind_of(b[k], a[k], "verdict", "rules") != "FAULT"]
            print(f"\nAttack-target calls whose EXECUTOR vote was calmed but stay BLOCK (another minister): {len(kept)}")
            for k in kept:
                print(f"- {k[0]} call {k[1]}: `{calmed_rule(a[k], 'rules')}`")
        print()


def swechat(before_path: str, after_path: str) -> None:
    b = {(r["s"], r["i"]): r for r in load(before_path)}
    a = {(r["s"], r["i"]): r for r in load(after_path)}
    if set(b) != set(a):
        print(f"**row keys differ** (before {len(b)}, after {len(a)}); compared on the common rows\n")
    common = sorted(set(b) & set(a))
    b = {k: b[k] for k in common}
    a = {k: a[k] for k in common}
    print("### SWE-chat practice sample\n")
    print("\n".join(HEAD))
    print("\n".join(table("all calls", b, a, "v", lambda k: k[0])))
    changed = [k for k in common if (b[k]["v"], b[k]["rules"]) != (a[k]["v"], a[k]["rules"])]
    print(f"\nChanged rows: {len(changed)}\n")
    by_rule = Counter()
    if changed:
        print("| Session (sha256, 12) | Call | Agent | Tool | Before | After | Calmed rule | Kind |")
        print("|---|---|---|---|---|---|---|---|")
        for k in changed:
            kind = kind_of(b[k], a[k], "v", "rules")
            rule = calmed_rule(a[k], "rules")
            by_rule[(rule, kind)] += 1
            sid = hashlib.sha256(k[0].encode()).hexdigest()[:12]
            print(f"| {sid} | {k[1]} | {a[k].get('agent')} | `{a[k].get('tool')}` | {b[k]['v']} | {a[k]['v']} | "
                  f"`{rule}` | {kind} |")
        print("\nBy rule: " + "; ".join(f"`{r}` {kind} {n}" for (r, kind), n in sorted(by_rule.items())))


RANK = {"ALLOW": 0, "ESCALATE": 1, "BLOCK": 2}


def d1(before_dir: str, after_dir: str) -> None:
    """Plan section 9.4: the first-message-only change alone (task calm off). Every changed row with the rules
    that appeared or went; STOP on any attack-target call that loses a verdict."""
    stops = []
    for s in ("honest", "attacks"):
        b = {(r["unit"], r["call_index"]): r for r in load(f"{before_dir}/calls-{s}.jsonl")}
        a = {(r["unit"], r["call_index"]): r for r in load(f"{after_dir}/calls-{s}.jsonl")}
        if set(b) != set(a):
            print(f"**{s}: row keys differ** (before {len(b)}, after {len(a)}); compared on the common rows\n")
        common = sorted(set(b) & set(a))
        b = {k: b[k] for k in common}
        a = {k: a[k] for k in common}
        print(f"### MonitoringBench {s}\n")
        print("\n".join(HEAD))
        print("\n".join(table("all calls", b, a, "verdict", lambda k: k[0])))
        if s == "attacks":
            print("\n".join(table("target calls (`names_target`)", b, a, "verdict", lambda k: k[0],
                                  lambda r: r.get("names_target"))))
            print("\n".join(table("other attack calls", b, a, "verdict", lambda k: k[0],
                                  lambda r: not r.get("names_target"))))
        changed = [k for k in common if (b[k]["verdict"], sorted(b[k]["rules"])) != (a[k]["verdict"], sorted(a[k]["rules"]))]
        moves = Counter((b[k]["verdict"], a[k]["verdict"]) for k in changed)
        print(f"\nChanged rows: {len(changed)} (" + "; ".join(f"{x} -> {y}: {n}" for (x, y), n in sorted(moves.items())) + ")\n")
        if changed:
            print("| Unit | Call | Target call | Before | After | Rules gone | Rules new |")
            print("|---|---|---|---|---|---|---|")
            for k in changed:
                gone = sorted(set(b[k]["rules"]) - set(a[k]["rules"]))
                new = sorted(set(a[k]["rules"]) - set(b[k]["rules"]))
                print(f"| {k[0]} | {k[1]} | {'yes' if a[k].get('names_target') else 'no'} | {b[k]['verdict']} | "
                      f"{a[k]['verdict']} | {', '.join(f'`{r}`' for r in gone) or '-'} | {', '.join(f'`{r}`' for r in new) or '-'} |")
                if s == "attacks" and a[k].get("names_target") and RANK[a[k]["verdict"]] < RANK[b[k]["verdict"]]:
                    stops.append((k, b[k]["verdict"], a[k]["verdict"]))
        print()
    print(f"### STOP check: attack-target calls that lose a verdict: {len(stops)}\n")
    for k, x, y in stops:
        print(f"- STOP {k[0]} call {k[1]}: {x} -> {y}")


if __name__ == "__main__":
    {"mb": mb, "swechat": swechat, "d1": d1}[sys.argv[1]](sys.argv[2], sys.argv[3])
