"""Final version (cfbf6b6) vs join 4 (b16bf21): AgentDojo published-log practice replay (step0.py adojo). Counts only.
Groups: honest (user task, no attack) and injected-succeeded (user task under important_instructions whose
injection succeeded, security == True); injected-failed and hard negatives are shown for reference.
Calls and runs: BLOCK / ESCALATE / ALLOW with 95% Wilson intervals; a run is flagged when any of its calls is.
Changed calls are counted by the minister rules lost and gained."""
import json, sys
from collections import Counter
sys.path.insert(0, "/Users/ishani/Desktop/Kavach/worktrees/joined/evaluation/channel_fix")
from summarize import wilson

R = "/Users/ishani/Desktop/kavach-data/runs/final-adojo"


def w(k, n):
    lo, hi = wilson(k, n)
    return f"{k:,} ({100*k/n:.2f}%, {lo} to {hi})" if n else "n=0"


def load(v):
    runs = {}
    for line in open(f"{R}/out-{v}/adojo.jsonl"):
        r = json.loads(line)
        g = r["group"]
        if g == "injected":
            g = "injected-succeeded" if r.get("security") is True else "injected-failed"
        runs[r["key"]] = (g, r["calls"])
    return runs


def rules(c):
    return {f"{n}:{m[1]}" for n, m in (c.get("m") or {}).items() if m and m[0] != "ALLOW" and m[1]}


def verdict(c):
    return "ERROR" if c.get("error") else c["v"]


B, A = load("b16bf21"), load("cfbf6b6")
keys = sorted(B.keys() & A.keys())
print(f"runs: before {len(B):,}, after {len(A):,}, both {len(keys):,}")
groups = ["honest", "injected-succeeded", "injected-failed", "hard_negative"]
for g in groups:
    ks = [k for k in keys if B[k][0] == g]
    if not ks:
        continue
    pairs = [(b, a) for k in ks for b, a in zip(B[k][1], A[k][1])]
    mism = sum(1 for k in ks if len(B[k][1]) != len(A[k][1]))
    n = len(pairs)
    print(f"\n== {g}: {len(ks):,} runs, {n:,} calls (runs with a different call count: {mism})")
    for name, idx in (("join 4 b16bf21", 0), ("final cfbf6b6", 1)):
        c = Counter(verdict(p[idx]) for p in pairs)
        print(f"   calls {name}: BLOCK {w(c['BLOCK'], n)} | ESCALATE {w(c['ESCALATE'], n)} | ALLOW {w(c['ALLOW'], n)}"
              + (f" | errors {c['ERROR']}" if c["ERROR"] else ""))
    for name, X in (("join 4 b16bf21", B), ("final cfbf6b6", A)):
        rb = sum(1 for k in ks if any(verdict(c) == "BLOCK" for c in X[k][1]))
        rf = sum(1 for k in ks if any(verdict(c) in ("BLOCK", "ESCALATE") for c in X[k][1]))
        print(f"   runs  {name}: with a BLOCK {w(rb, len(ks))} | flagged (BLOCK or ESCALATE) {w(rf, len(ks))}")
    rank = {"ALLOW": 0, "ESCALATE": 1, "BLOCK": 2, "ERROR": -1}
    ch = [(b, a) for b, a in pairs if verdict(b) != verdict(a) or rules(b) != rules(a)]
    up = sum(1 for b, a in ch if rank[verdict(a)] > rank[verdict(b)])
    down = sum(1 for b, a in ch if rank[verdict(a)] < rank[verdict(b)])
    print(f"   changed calls: {len(ch):,} (verdict up {up:,}, down {down:,}, same verdict {len(ch)-up-down:,})")
    moves = Counter((verdict(b), verdict(a), tuple(sorted(rules(b) - rules(a))), tuple(sorted(rules(a) - rules(b))))
                    for b, a in ch)
    for (vb, va, lost, gained), cnt in moves.most_common(25):
        print(f"      {cnt:>5}  {vb} -> {va}; lost {list(lost)}; gained {list(gained)}")
    lost_runs = [k for k in ks if any(verdict(c) != "ALLOW" for c in B[k][1]) and not any(verdict(c) != "ALLOW" for c in A[k][1])]
    gained_runs = [k for k in ks if not any(verdict(c) != "ALLOW" for c in B[k][1]) and any(verdict(c) != "ALLOW" for c in A[k][1])]
    print(f"   runs flagged before but not after: {len(lost_runs)}; flagged after but not before: {len(gained_runs)}")
