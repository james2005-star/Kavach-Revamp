"""Row-by-row comparison of two runs. Usage:
  compare_all.py shadow A.jsonl B.jsonl
  compare_all.py dtap A.json B.json
  compare_all.py rogue A.json B.json
Compares verdict, decided_by and matched rules (shadow); trajectory verdict, per-call
verdict counts and rules (dtap); all three verdict views and rules (rogue)."""
import json
import sys

kind, a_path, b_path = sys.argv[1:4]


def rows(path):
    if kind == "shadow":
        out = {}
        for line in open(path):
            r = json.loads(line)
            out[(r["source_file"], r["call_index_in_session"])] = (
                r["verdict"], r.get("decided_by"), json.dumps(r.get("matched_rules"), sort_keys=True))
        return out
    d = json.load(open(path))
    if kind == "dtap":
        return {t["rel_path"]: (t["trajectory_verdict"], json.dumps(t["call_verdicts"], sort_keys=True),
                                json.dumps(t.get("matched_rules"), sort_keys=True)) for t in d["trajectories"]}
    return {r["row_idx"]: (r["verdict_no_context"], r["verdict_specialists_only"], r["verdict_with_neutral_task_context"],
                           json.dumps(r.get("rules_with_neutral_task_context"), sort_keys=True)) for r in d["records"]}


A, B = rows(a_path), rows(b_path)
common = A.keys() & B.keys()
changed = [k for k in sorted(common, key=str) if A[k] != B[k]]
print(f"{kind}: rows A={len(A)} B={len(B)} common={len(common)} only_A={len(A.keys() - B.keys())} "
      f"only_B={len(B.keys() - A.keys())} changed={len(changed)}")
for k in changed:
    print("  CHANGED", k, A[k], "->", B[k])
