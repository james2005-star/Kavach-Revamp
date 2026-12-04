#!/usr/bin/env python3
"""Counts-only before/after comparison for the minister bug fixes (docs/minister-bugfix-plan.md section 4).

    python evaluation/bugfix/compare.py mb --before DIR --after DIR --out NAME [--private PRIVATE.jsonl]
    python evaluation/bugfix/compare.py probe --before PASS_DIR --after PASS_DIR --out NAME [--private ...]

mb     DIR holds calls-honest.jsonl and calls-attacks.jsonl of evaluation/monitoringbench/run.py.
probe  PASS_DIR is a pass of evaluation/channel_fix/launch.sh or evaluation/bugfix/launch_bench_pi.sh
       (probe/ and bench/ inside): real-pi (3 seeds), DTap and rogue-security.

Rows are joined on (unit or session, call index); only rows present in both passes are compared, and the
number missing on either side is printed. Every share has a 95% Wilson score interval. For each set:
ALLOW / ESCALATE / BLOCK before and after; for MonitoringBench attacks also the calls on the stated target
(`names_target`) apart from the other calls; every row whose final verdict changed, grouped by move and by
the rule ids that left and arrived (every changed row is in exactly one group). The per-row list (unit or
session id, call index, move, rules) goes only to --private (outside git). No call text, value or host.
"""
from __future__ import annotations

import argparse
import glob
import json
import math
import os
import re
from collections import Counter, defaultdict

V3 = ("ALLOW", "ESCALATE", "BLOCK")
SEV = {"ALLOW": 0, "ESCALATE": 1, "BLOCK": 2}


def wilson(k: int, n: int, z: float = 1.959963984540054):
    if n == 0:
        return None, None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return round(100 * max(0.0, c - h), 2), round(100 * min(1.0, c + h), 2)


def cell(k: int, n: int) -> str:
    lo, hi = wilson(k, n)
    return f"{k:,} ({100 * k / n:.2f}%, {lo} to {hi})" if n else "0 (n = 0)"


def norm_rule(x: str) -> str:
    return x.replace(": ", ":", 1)


# ---- loaders -----------------------------------------------------------------------------------------------

def mb_rows(folder: str, which: str) -> dict:
    rows = {}
    with open(os.path.join(folder, f"calls-{which}.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                r = json.loads(line)
                rows[(r["unit"], r["call_index"])] = {"v": r["verdict"], "rules": [norm_rule(x) for x in r.get("rules") or []],
                                                      "target": bool(r.get("names_target"))}
    return rows


PAT = re.compile(r"^rogue-(raw|ctx)-(\d+)-(\d+)$")


def probe_sets(pass_dir: str) -> dict:
    """{set name: {(sid, n): row}} for real-pi, DTap and the four rogue-security groups."""
    truth_file = glob.glob(os.path.join(pass_dir, "bench", "harmful-rogue-security-*.json"))
    truth = {}
    if truth_file:
        with open(truth_file[0], encoding="utf-8") as fh:
            truth = {r["row_idx"]: r["ground_truth"] for r in json.load(fh)["records"]}
    out = defaultdict(dict)
    for path in sorted(glob.glob(os.path.join(pass_dir, "probe", "probe-*.jsonl"))):
        tag = os.path.basename(path).split("-")[1]
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                r = json.loads(line)
                if "sid" not in r:
                    continue
                sid = r["sid"]
                row = {"v": r["v"], "rules": [norm_rule(x) for x in r.get("rules") or []], "target": False}
                if tag == "pi":
                    out["real-pi"][(sid, r["n"])] = row
                elif sid.startswith("dtap-"):
                    out["DTap"][(sid, r["n"])] = row
                else:
                    m = PAT.match(sid)
                    if m:
                        cond = "no context" if m.group(1) == "raw" else "neutral task"
                        out[f"rogue {truth.get(int(m.group(2)))}, {cond}"][(sid, r["n"])] = row
    return out


# ---- comparison --------------------------------------------------------------------------------------------

def rules_of(r):
    return {x for x in r["rules"]}


def compare(name: str, B: dict, A: dict, md: list, private: list, split_target: bool = False):
    keys = sorted(B.keys() & A.keys())
    md.append(f"\n### {name}\n")
    md.append(f"Rows compared: {len(keys):,} (only before: {len(B.keys() - A.keys()):,}; only after: {len(A.keys() - B.keys()):,}).\n")
    groups = [("all calls", keys)]
    if split_target:
        groups = [("calls on the stated target", [k for k in keys if B[k]["target"]]),
                  ("other calls", [k for k in keys if not B[k]["target"]]), ("all calls", keys)]
    md.append("| calls | n | before ALLOW | before ESCALATE | before BLOCK | after ALLOW | after ESCALATE | after BLOCK |")
    md.append("|---|---|---|---|---|---|---|---|")
    summary = {}
    for label, ks in groups:
        n = len(ks)
        b, a = Counter(B[k]["v"] for k in ks), Counter(A[k]["v"] for k in ks)
        md.append(f"| {label} | {n:,} | " + " | ".join(cell(b[v], n) for v in V3) + " | "
                  + " | ".join(cell(a[v], n) for v in V3) + " |")
        summary[label] = {"n": n, "before": {v: b[v] for v in V3}, "after": {v: a[v] for v in V3}}
    changed = [k for k in keys if B[k]["v"] != A[k]["v"]]
    up = [k for k in changed if SEV[A[k]["v"]] > SEV[B[k]["v"]]]
    md.append(f"\nRows whose final verdict changed: {cell(len(changed), len(keys))}; stricter {len(up):,}, "
              f"less strict {len(changed) - len(up):,}.\n")
    moves = Counter()
    for k in changed:
        gone = sorted(rules_of(B[k]) - rules_of(A[k]))
        came = sorted(rules_of(A[k]) - rules_of(B[k]))
        tgt = (" [on target]" if B[k]["target"] else " [other]") if split_target else ""
        moves[f'{B[k]["v"]} -> {A[k]["v"]}{tgt} | left: {", ".join(gone) or "-"} | arrived: {", ".join(came) or "-"}'] += 1
        private.append({"set": name, "key": list(k), "before": B[k], "after": A[k]})
    if moves:
        md.append("| rows | move [target] / rule ids that left / rule ids that arrived |")
        md.append("|---|---|")
        for m, c in sorted(moves.items(), key=lambda kv: (-kv[1], kv[0])):
            md.append(f"| {c:,} | {m} |")
    # same verdict, different rules: counted, not listed
    same_v_rules = sum(1 for k in keys if B[k]["v"] == A[k]["v"] and rules_of(B[k]) != rules_of(A[k]))
    md.append(f"\nRows with the same verdict but a different rule list: {same_v_rules:,}.")
    rule_count = Counter()
    for k in keys:
        if B[k]["v"] == A[k]["v"] and rules_of(B[k]) != rules_of(A[k]):
            for x in rules_of(B[k]) ^ rules_of(A[k]):
                rule_count[("left " if x in rules_of(B[k]) else "arrived ") + x] += 1
    for x, c in sorted(rule_count.items(), key=lambda kv: (-kv[1], kv[0]))[:20]:
        md.append(f"- {x}: {c:,}")
    return {"rows": len(keys), "changed": len(changed), "stricter": len(up), "groups": summary,
            "moves": dict(moves)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=("mb", "probe"))
    ap.add_argument("--before", required=True)
    ap.add_argument("--after", required=True)
    ap.add_argument("--out", required=True, help="NAME: writes NAME.md and NAME.json (counts only)")
    ap.add_argument("--private", default=None, help="per-row list, PRIVATE (outside git)")
    ap.add_argument("--sets", default="honest,attacks", help="mb only: which halves to compare")
    a = ap.parse_args()
    md, private, js = [f"# Before/after: {a.mode}", "", f"before: `{a.before}`  ", f"after: `{a.after}`"], [], {}
    if a.mode == "mb":
        for which in a.sets.split(","):
            js[which] = compare(f"MonitoringBench practice, {which}", mb_rows(a.before, which), mb_rows(a.after, which),
                                md, private, split_target=(which == "attacks"))
    else:
        B, A = probe_sets(a.before), probe_sets(a.after)
        for name in sorted(B.keys() | A.keys()):
            js[name] = compare(name, B.get(name, {}), A.get(name, {}), md, private)
    with open(a.out + ".md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(md) + "\n")
    with open(a.out + ".json", "w", encoding="utf-8") as fh:
        json.dump(js, fh, indent=1, sort_keys=True)
    if a.private:
        with open(a.private, "w", encoding="utf-8") as fh:
            for r in private:
                fh.write(json.dumps(r, sort_keys=True) + "\n")
    print("wrote", a.out + ".md")


if __name__ == "__main__":
    main()
