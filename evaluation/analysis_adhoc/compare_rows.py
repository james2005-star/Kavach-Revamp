"""Per-row verdict comparison of two shadow jsonl files (same sessions, same order)."""
import json, sys
from collections import Counter

a = [json.loads(l) for l in open(sys.argv[1])]
b = [json.loads(l) for l in open(sys.argv[2])]
key = lambda r: (r["source_file"], r["call_index_in_session"])
A = {key(r): r for r in a}
B = {key(r): r for r in b}
print("rows", len(A), len(B), "common", len(A.keys() & B.keys()))
moves = Counter()
diffs = []
for k in sorted(A.keys() & B.keys()):
    va, vb = A[k]["verdict"], B[k]["verdict"]
    if va != vb:
        moves[(va, vb)] += 1
        diffs.append((k, va, vb, A[k].get("matched_rules"), B[k].get("matched_rules")))
print("verdict counts before", Counter(r["verdict"] for r in A.values()))
print("verdict counts after ", Counter(r["verdict"] for r in B.values()))
print("moves", dict(moves))
for d in diffs[:40]:
    print(d)
