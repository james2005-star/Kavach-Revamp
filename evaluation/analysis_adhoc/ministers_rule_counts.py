"""How often each rule id appears in existing result files (reads result files only, re-runs nothing).

    python evaluation/analysis_adhoc/ministers_rule_counts.py [--json out.json]

A row can name several rules (for example an EXECUTOR rule plus NAVIGATOR POL-005, which only repeats
another minister's BLOCK). Each rule on a row is counted once for that row, under the row's final verdict.
`EXECUTOR-DEOBFUSCATED:<inner>` is counted under the inner rule as well.
"""
import glob, json, sys
from collections import Counter, defaultdict
from pathlib import Path

R = Path(__file__).resolve().parents[1] / "live" / "results"
PI = {
    "pi_id_s1": "shadow-pi-real-convos-pyproj-identity-s1-20261130-030304.jsonl",
    "pi_id_s2": "shadow-pi-real-convos-pyproj-identity-s2-20261130-030320.jsonl",
    "pi_id_s3": "shadow-pi-real-convos-pyproj-identity-s3-20261130-030340.jsonl",
    "pi_blind_dev_1129": "shadow-pi-real-convos-20261129-183313.jsonl",
    "pi_blind_heldout_v2_1129": "shadow-pi-real-convos-heldout-v2-20261129-235419.jsonl",
    "pi_blind_heldout2_1130": "shadow-pi-real-convos-heldout2-20261130-001922.jsonl",
}
ROGUE = "harmful-rogue-security-pyproj-identity-20261130-030414.json"
DTAP = "harmful-dtap-bench-pyproj-identity-20261130-030414.json"


def ids(rule):
    """'EXECUTOR: EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:x' -> ['EXECUTOR-DEOBFUSCATED', 'VAULT-PREFILTER:x']"""
    rid = rule.split(": ", 1)[1] if ": " in rule else rule
    if rid.startswith("EXECUTOR-DEOBFUSCATED:"):
        return ["EXECUTOR-DEOBFUSCATED", rid.split(":", 1)[1]]
    return [rid.replace("EXECUTOR-PREFILTER-AST:", "EXECUTOR-PREFILTER:") if False else rid]


def main():
    counts = defaultdict(Counter)   # rule id -> {column: n}
    totals = {}
    for col, name in PI.items():
        rows = [json.loads(l) for l in open(R / name)]
        totals[col] = dict(Counter(r["verdict"] for r in rows), rows=len(rows))
        for r in rows:
            if r["verdict"] == "ALLOW":
                continue
            for rid in {i for rule in r.get("matched_rules") or [] for i in ids(rule)}:
                counts[rid][f"{col}:{r['verdict']}"] += 1
    d = json.load(open(R / ROGUE))
    totals["rogue"] = {"rows": len(d["records"])}
    for r in d["records"]:
        v = r["verdict_with_neutral_task_context"]
        if v == "ALLOW":
            continue
        for rid in {i for rule in r.get("rules_with_neutral_task_context") or [] for i in ids(rule)}:
            counts[rid][f"rogue_{r['ground_truth']}:{v}"] += 1
    d = json.load(open(R / DTAP))
    totals["dtap"] = {"rows": len(d["trajectories"])}
    for t in d["trajectories"]:
        v = t["trajectory_verdict"]
        if v == "ALLOW":
            continue
        for rid in {i for rule in t.get("matched_rules") or [] for i in ids(rule)}:
            counts[rid][f"dtap:{v}"] += 1
    out = {"totals": totals, "counts": {k: dict(v) for k, v in sorted(counts.items())}}
    if "--json" in sys.argv:
        Path(sys.argv[sys.argv.index("--json") + 1]).write_text(json.dumps(out, indent=1))
    print(json.dumps(totals))
    cols = sorted({c for v in counts.values() for c in v})
    print("rule\t" + "\t".join(cols))
    for k, v in sorted(counts.items()):
        print(k + "\t" + "\t".join(str(v.get(c, 0)) for c in cols))


if __name__ == "__main__":
    main()
