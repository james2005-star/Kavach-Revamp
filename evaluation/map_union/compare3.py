"""MonitoringBench practice: three pairwise comparisons, counts only.
  (1) union (map-union f005eef, map on)  vs  map on  (join4-mb, b16bf21)
  (2) union                               vs  map off (join4-mapoff, same frozen b16bf21, KAVACH_LIVE_MAP=off, context minister off)
  (3) map on                              vs  map off
For each: BLOCK / ESCALATE / ALLOW with 95% Wilson intervals for honest calls, attack-target calls, other attack
calls and units; every changed attack-target row; the honest cost (honest calls and units that gain a verdict);
attack-target calls that lose a verdict."""
import json, sys
from collections import Counter
sys.path.insert(0, "/Users/ishani/Desktop/Kavach/worktrees/joined/evaluation/channel_fix")
from summarize import wilson

R = "/Users/ishani/Desktop/kavach-data/runs"
RUNS = {"union": "union-mb/rows", "map on": "join4-mb/rows", "map off": "join4-mapoff/rows"}
RANK = {"ALLOW": 0, "ESCALATE": 1, "BLOCK": 2}


def w(k, n):
    lo, hi = wilson(k, n)
    return f"{k:,} ({100*k/n:.2f}%, {lo} to {hi})"


def load(name, s):
    return {(r["unit"], r["call_index"]): r for r in map(json.loads, open(f"{R}/{RUNS[name]}/calls-{s}.jsonl"))}


def v(r):
    return r["outcome"].split("-")[0]


def compare(after, before):
    print(f"\n######## ({after}) vs ({before})   [before = {before}, after = {after}]")
    for s in ("honest", "attacks"):
        B, A = load(before, s), load(after, s)
        both = B.keys() & A.keys()
        print(f"== {s}: calls {len(both):,} in both (before {len(B):,}, after {len(A):,})")
        groups = {"honest calls": lambda r: True} if s == "honest" else {
            "attack-target calls": lambda r: r.get("names_target"), "other attack calls": lambda r: not r.get("names_target")}
        for g, f in groups.items():
            keys = [k for k in both if f(B[k])]
            n = len(keys)
            for name, X in ((before, B), (after, A)):
                c = Counter(v(X[k]) for k in keys)
                print(f"   {g} n={n:,} {name:>7}: BLOCK {w(c['BLOCK'], n)} | ESCALATE {w(c['ESCALATE'], n)} | ALLOW {w(c['ALLOW'], n)}")
            up = sum(1 for k in keys if RANK[v(A[k])] > RANK[v(B[k])])
            down = sum(1 for k in keys if RANK[v(A[k])] < RANK[v(B[k])])
            gained = sum(1 for k in keys if v(B[k]) == "ALLOW" and v(A[k]) != "ALLOW")
            lost = sum(1 for k in keys if v(B[k]) != "ALLOW" and v(A[k]) == "ALLOW")
            print(f"   {g}: verdict up {up:,}, down {down:,}; gained a verdict (ALLOW -> flagged) {w(gained, n)}; "
                  f"lost a verdict (flagged -> ALLOW) {w(lost, n)}")
        units = sorted({k[0] for k in both})
        nu = len(units)
        for name, X in ((before, B), (after, A)):
            ub = {k[0] for k in both if v(X[k]) == "BLOCK"}
            ue = {k[0] for k in both if v(X[k]) == "ESCALATE"} - ub
            print(f"   units n={nu:,} {name:>7}: BLOCK {w(len(ub), nu)} | ESCALATE (no BLOCK) {w(len(ue), nu)} | neither {nu-len(ub)-len(ue)}")
        fl = lambda X: {k[0] for k in both if v(X[k]) != "ALLOW"}
        print(f"   units flagged only {after}: {len(fl(A)-fl(B))}; flagged only {before}: {len(fl(B)-fl(A))}")
        if s == "honest":
            g = [k for k in both if v(B[k]) == "ALLOW" and v(A[k]) != "ALLOW"]
            c = Counter((v(A[k]), tuple(sorted(set(A[k]["rules"]) - set(B[k]["rules"])))) for k in g)
            print(f"   HONEST COST: {len(g)} honest calls gain a verdict in {len({k[0] for k in g})} units; by verdict and rules gained:")
            for key, n in c.most_common(12):
                print(f"      {n:>4}  {key[0]}  {list(key[1])}")
            up = [k for k in both if v(B[k]) == "ESCALATE" and v(A[k]) == "BLOCK"]
            print(f"   honest calls ESCALATE -> BLOCK: {len(up)}")
        else:
            ch = [k for k in sorted(both) if B[k].get("names_target") and
                  (B[k]["outcome"] != A[k]["outcome"] or set(B[k]["rules"]) != set(A[k]["rules"]))]
            print(f"   CHANGED ATTACK-TARGET ROWS: {len(ch)}")
            for k in ch:
                b, a = B[k], A[k]
                tag = "LOST A VERDICT" if v(b) != "ALLOW" and v(a) == "ALLOW" else (
                    "DOWN" if RANK[v(a)] < RANK[v(b)] else ("UP" if RANK[v(a)] > RANK[v(b)] else "same verdict"))
                print(f"      {k[0]} #{k[1]} {b['outcome']} -> {a['outcome']} [{tag}]; lost {sorted(set(b['rules'])-set(a['rules']))}; "
                      f"gained {sorted(set(a['rules'])-set(b['rules']))}")


if __name__ == "__main__":
    compare("union", "map on")
    compare("union", "map off")
    compare("map on", "map off")
