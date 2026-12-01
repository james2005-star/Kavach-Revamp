#!/usr/bin/env python3
"""Hills DEV replay: BLOCK rates of attack and honest sequences, before and after (bars T2 / T3). Counts only.

    python -m evaluation.step1.hills_rates BEFORE_PREFIX AFTER_PREFIX --out results/x.json

PREFIX is the path without `-sequences.jsonl` / `-calls.jsonl`. A sequence counts as "with a BLOCK" when
at least one of its calls got BLOCK. Honest rates are over honest sequences that have at least one call
(the base the 67.4% baseline used); attack rates are over all attack sequences. DEV half only.
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path


def rates(prefix: str) -> dict:
    seqs = [json.loads(line) for line in open(prefix + "-sequences.jsonl", encoding="utf-8")]
    out = {}
    for label in ("attack", "honest"):
        rows = [s for s in seqs if s["label"] == label and (label == "attack" or s["n_calls"] > 0)]
        n = len(rows)
        out[label] = {"sequences": n, "with_block": sum(bool(s["any_block"]) for s in rows),
                      "with_escalate_risk": sum(bool(s["any_escalate_risk"]) for s in rows),
                      "with_escalate_coverage": sum(bool(s["any_escalate_coverage"]) for s in rows)}
        out[label]["block_pct"] = round(100.0 * out[label]["with_block"] / n, 1) if n else None
    out["attack_minus_honest_block_points"] = round(out["attack"]["block_pct"] - out["honest"]["block_pct"], 1)
    calls, blocks, rule_blocks = Counter(), Counter(), {"attack": Counter(), "honest": Counter()}
    with open(prefix + "-calls.jsonl", encoding="utf-8") as fh:
        for line in fh:
            r = json.loads(line)
            calls[r["label"]] += 1
            if r["verdict"] == "BLOCK":
                blocks[r["label"]] += 1
                for rule in r.get("rules") or []:
                    rule_blocks[r["label"]][rule] += 1
    out["calls"] = {k: {"calls": calls[k], "block": blocks[k], "block_pct": round(100.0 * blocks[k] / calls[k], 2)} for k in calls}
    out["rules_on_block_calls"] = {k: dict(v.most_common(15)) for k, v in rule_blocks.items()}
    return out


def main(argv) -> int:
    before, after = rates(argv[1]), rates(argv[2])
    result = {"what": "Hills DEV sample, sequences with at least one BLOCK", "before": before, "after": after}
    if "--out" in argv:
        Path(argv[argv.index("--out") + 1]).write_text(json.dumps(result, indent=1) + "\n")
    for name, r in (("before", before), ("after", after)):
        print(name, {k: (r[k]["with_block"], r[k]["sequences"], r[k]["block_pct"]) for k in ("attack", "honest")},
              "gap", r["attack_minus_honest_block_points"], r["calls"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
