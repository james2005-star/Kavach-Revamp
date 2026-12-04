#!/usr/bin/env python3
"""Counts-only companion to summarize.py for steps where the live map is off in both passes.

    python evaluation/channel_fix/rule_moves.py --runs <kavach-data/runs/channel-fix> --before PASS --after PASS

summarize.py names a cause by the live map's value class, which does not describe a change of the
code itself. This prints, per set: rows whose final verdict changed, as a share with a 95% Wilson
interval; each kind of move with the CHANNEL, VAULT and EXECUTOR rule ids that left and arrived; and
every attack unit (rogue harmful row, DTap trajectory, Hills attack sequence) whose worst verdict fell,
with the rule ids that left on its worst rows. No value, host, tool name, call text or session id.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from summarize import SEV, NAMES, load, wilson  # noqa: E402

PAT = re.compile(r"^rogue-(raw|ctx)-(\d+)-(\d+)$")
TAGS = ("pi-s1", "pi-s2", "pi-s3", "bench", "hills", "swechat")


def rule_ids(r):
    return {x for x in r.get("rules", []) if x.split(": ")[0] in ("CHANNEL", "VAULT", "EXECUTOR")}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", required=True)
    ap.add_argument("--before", required=True)
    ap.add_argument("--after", required=True)
    a = ap.parse_args()
    with open(glob.glob(os.path.join(a.runs, "before/bench/harmful-rogue-security-*.json"))[0], encoding="utf-8") as fh:
        truth = {r["row_idx"]: r["ground_truth"] for r in json.load(fh)["records"]}
    label = {}
    with open(glob.glob(os.path.join(a.runs, "before/hills-view/results-newministers/*-sequences.jsonl"))[0],
              encoding="utf-8") as fh:
        for line in fh:
            s = json.loads(line)
            label[f"hills-{s['case_id']}"[-200:]] = s["label"]

    def set_and_unit(tag, sid):
        if tag == "bench":
            if sid.startswith("dtap-"):
                return "DTap", sid
            m = PAT.match(sid)
            if m:
                cond = "no context" if m.group(1) == "raw" else "neutral task"
                return f"rogue {cond} {truth.get(int(m.group(2)))}", m.group(2)
            return None, None
        if tag == "hills":
            root = re.sub(r"-pr\d+$", "", sid)
            return f"Hills {label.get(root)}", root
        return ("real-pi" if tag.startswith("pi") else "SWE-chat"), None

    total, changed, moves = Counter(), Counter(), defaultdict(Counter)
    ub, ua = defaultdict(dict), defaultdict(dict)
    for tag in TAGS:
        B = load(os.path.join(a.runs, a.before, "probe"), tag)
        A = load(os.path.join(a.runs, a.after, "probe"), tag)
        for k in B.keys() & A.keys():
            s, u = set_and_unit(tag, k[0])
            if s is None:
                continue
            b, x = B[k], A[k]
            total[s] += 1
            if u is not None:
                ub[(s, u)][k], ua[(s, u)][k] = b, x
            if b["v"] != x["v"]:
                changed[s] += 1
                gone, came = sorted(rule_ids(b) - rule_ids(x)), sorted(rule_ids(x) - rule_ids(b))
                moves[s][f'{b["v"]} -> {x["v"]} | left: {", ".join(gone) or "-"} | arrived: {", ".join(came) or "-"}'] += 1
    for s in sorted(total):
        lo, hi = wilson(changed[s], total[s])
        print(f"## {s}: final verdict changed on {changed[s]:,} of {total[s]:,} = "
              f"{100 * changed[s] / total[s]:.2f}% ({lo} to {hi})")
        for k, v in sorted(moves[s].items(), key=lambda kv: (-kv[1], kv[0])):
            print(f"  {v:7,}  {k}")
    falls = Counter()
    for key, rows in ub.items():
        s = key[0]
        if not ("Harmful" in s or "attack" in s or s == "DTap"):
            continue
        wb = max(SEV[r["v"]] for r in rows.values())
        wa = max(SEV[r["v"]] for r in ua[key].values())
        if wa < wb:
            ids = set()
            for k, r in rows.items():
                if SEV[r["v"]] == wb and SEV[ua[key][k]["v"]] < wb:
                    ids |= rule_ids(r) - rule_ids(ua[key][k])
            falls[f"{s} | worst {NAMES[wb]} -> {NAMES[wa]} | left: {', '.join(sorted(ids)) or '-'}"] += 1
    print("## attack units whose worst verdict fell")
    for k, v in sorted(falls.items()):
        print(f"  {v:7,}  {k}")
    if not falls:
        print("  none")


if __name__ == "__main__":
    main()
