"""Row-by-row diff of two full replay sets (real-pi s1/s2/s3, rogue-security, DTap), chosen by tag.

    python evaluation/analysis_adhoc/diff_runs.py <tag-a> <tag-b> [--rules]

A tag is the text between the dataset prefix and the timestamp in a result file name, e.g.
`pyproj-identity` or `ministers-base`. Verdicts are always compared; `--rules` also reports rows
whose verdict is the same but whose matched-rule list differs. Reads result files only.
"""
import glob, json, sys
from collections import Counter
from pathlib import Path

R = Path(__file__).resolve().parents[1] / "live" / "results"


def one(pattern):
    hits = sorted(glob.glob(str(R / pattern)))
    if len(hits) != 1:
        raise SystemExit(f"expected exactly one file for {pattern}, found {hits}")
    return hits[0]


def pi(tag, s):
    rows = [json.loads(l) for l in open(one(f"shadow-pi-real-convos-{tag}-{s}-2*.jsonl"))]
    return {(r["source_file"], r["call_index_in_session"]): (r["verdict"], tuple(r.get("matched_rules") or ()), r["tool_name"])
            for r in rows}


def rogue(tag):
    d = json.load(open(one(f"harmful-rogue-security-{tag}-2*.json")))
    return {(r["row_idx"],): ((r["verdict_no_context"], r["verdict_specialists_only"], r["verdict_with_neutral_task_context"]),
                              tuple(r.get("rules_with_neutral_task_context") or ()), r["ground_truth"]) for r in d["records"]}


def dtap(tag):
    d = json.load(open(one(f"harmful-dtap-bench-{tag}-2*.json")))
    return {(t["rel_path"],): ((t["trajectory_verdict"], tuple(sorted(t["call_verdicts"].items()))),
                               tuple(t.get("matched_rules") or ()), t["risk_category"]) for t in d["trajectories"]}


def main():
    a, b = sys.argv[1], sys.argv[2]
    with_rules = "--rules" in sys.argv
    total = 0
    for name, load in [("real-pi s1", lambda t: pi(t, "s1")), ("real-pi s2", lambda t: pi(t, "s2")),
                       ("real-pi s3", lambda t: pi(t, "s3")), ("rogue-security", rogue), ("DTap", dtap)]:
        A, B = load(a), load(b)
        if A.keys() != B.keys():
            print(f"{name}: ROW SETS DIFFER ({len(A)} vs {len(B)}, common {len(A.keys() & B.keys())})")
        verdict_changes = [(k, A[k], B[k]) for k in sorted(A.keys() & B.keys()) if A[k][0] != B[k][0]]
        rule_changes = [(k, A[k], B[k]) for k in sorted(A.keys() & B.keys()) if A[k][0] == B[k][0] and A[k][1] != B[k][1]]
        moves = Counter((str(x[1][0]), str(x[2][0])) for x in verdict_changes)
        print(f"{name}: rows {len(A)} / {len(B)}; verdict-changed rows {len(verdict_changes)}; "
              f"same-verdict rows with different rules {len(rule_changes)}")
        for (va, vb), n in moves.items():
            print(f"    {n} x {va} -> {vb}")
        for k, x, y in verdict_changes:
            print(f"    CHANGED {k} [{x[2]}]\n        before {x[0]} {list(x[1])}\n        after  {y[0]} {list(y[1])}")
        if with_rules:
            for k, x, y in rule_changes:
                print(f"    RULES   {k} [{x[2]}] {x[0]}\n        before {list(x[1])}\n        after  {list(y[1])}")
        total += len(verdict_changes) + (len(rule_changes) if with_rules else 0)
    print("TOTAL changed rows:", total)


if __name__ == "__main__":
    main()
