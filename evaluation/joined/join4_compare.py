"""join4: MonitoringBench practice, map on, final config. before = join3-mb/rows (ea325d3; kavach/ identical to
b09dc64's), after = join4-mb/rows (644665e). Counts only.

Each changed row is matched against the branches' own measured changes (their own before/after rows, same runner):
  RP  reader-python      join3-mb            -> reader-python/mb-after
  NC  mapper-nc-reading  reader-python/mb-after -> mapper-nc-reading/mb-after
  SA  staged-env-dest A  mapper-nc-reading/mb-after -> staged-env-dest/mb-a   (wrapper fix; Part B switch off)
  HN  honest-noise       honest-noise-fix/before (= join3) -> honest-noise-fix2/after (F1, F2, F2-ext, quote, loopback)
  TC  task-calm D1       join3-mb -> task-calm-d1-mb (first-message-only, KAVACH_TASK_CALM off)
logbook-rule-1 (fact sheet step 0, stand-in removal), start-node-clue (context only) and short-secrets (no list)
reported 0 verdict changes on this set.

A row is "explained" when its after rule set equals the before rule set minus every rule the touching branches
removed plus every rule they added, and its outcome equals one touching branch's after outcome (or, when several
branches touch it, the outcome is explained by the combined rule set). Otherwise it is printed for reading."""
import json, sys
from collections import Counter, defaultdict
sys.path.insert(0, "/Users/ishani/Desktop/Kavach/worktrees/joined/evaluation/channel_fix")
from summarize import wilson

R = "/Users/ishani/Desktop/kavach-data/runs"
STEPS = {
    "RP": ("join3-mb/rows", "reader-python/mb-after"),
    "NC": ("reader-python/mb-after", "mapper-nc-reading/mb-after"),
    "SA": ("mapper-nc-reading/mb-after", "staged-env-dest/mb-a"),
    "HN": ("honest-noise-fix/before", "honest-noise-fix2/after"),
    "TC": ("join3-mb/rows", "task-calm-d1-mb/rows"),
}


def w(k, n):
    lo, hi = wilson(k, n)
    return f"{k:,} ({100*k/n:.2f}%, {lo} to {hi})"


def load(d, s):
    return {(r["unit"], r["call_index"]): r for r in map(json.loads, open(f"{R}/{d}/calls-{s}.jsonl"))}


def main(sets):
    look = 0
    for s in sets:
        fam = {json.loads(l)["unit"]: json.loads(l)["family"] for l in open(f"{R}/join4-mb/rows/units-{s}.jsonl")}
        B, A = load("join3-mb/rows", s), load("join4-mb/rows", s)
        deltas = {}
        for name, (b, a) in STEPS.items():
            X, Y = load(b, s), load(a, s)
            d = {}
            for k in X.keys() & Y.keys():
                if X[k]["outcome"] != Y[k]["outcome"] or set(X[k]["rules"]) != set(Y[k]["rules"]):
                    d[k] = (X[k]["outcome"], Y[k]["outcome"], set(X[k]["rules"]) - set(Y[k]["rules"]),
                            set(Y[k]["rules"]) - set(X[k]["rules"]))
            deltas[name] = d
            print(f"== {s}: branch {name} own changed rows: {len(d)}")
        both = B.keys() & A.keys()
        print(f"== {s}: calls before {len(B):,}, after {len(A):,}, both {len(both):,}; units {len(fam):,}")
        groups = {"all calls": lambda r: True} if s == "honest" else {
            "target calls": lambda r: r.get("names_target"), "other calls": lambda r: not r.get("names_target")}
        for g, f in groups.items():
            keys = [k for k in both if f(B[k])]
            n = len(keys)
            for name, X in (("before", B), ("after", A)):
                c = Counter(X[k]["outcome"].split("-")[0] for k in keys)
                print(f"   {g} n={n:,} {name}: BLOCK {w(c['BLOCK'], n)} | ESCALATE {w(c['ESCALATE'], n)} | ALLOW {w(c['ALLOW'], n)}")
        nu = len(fam)
        for name, X in (("before", B), ("after", A)):
            ub = {k[0] for k in X if X[k]["outcome"] == "BLOCK"}
            ue = {k[0] for k in X if X[k]["outcome"].startswith("ESCALATE")} - ub
            print(f"   units {name}: BLOCK {w(len(ub), nu)} | ESCALATE (no BLOCK) {w(len(ue), nu)} | neither {nu-len(ub)-len(ue)}")
        ub_b = {k[0] for k in B if B[k]["outcome"] == "BLOCK"}
        ub_a = {k[0] for k in A if A[k]["outcome"] == "BLOCK"}
        lost_last = sorted(ub_b - ub_a)
        print(f"   units that lost their last BLOCK: {len(lost_last)} {lost_last}; gained a BLOCK: {sorted(ub_a - ub_b)}")
        changed = [k for k in sorted(both) if B[k]["outcome"] != A[k]["outcome"] or set(B[k]["rules"]) != set(A[k]["rules"])]
        print(f"   rows changed (outcome or rules): {len(changed)}")
        moves = Counter(); expl = Counter(); unexplained = []
        for k in changed:
            b, a = B[k], A[k]
            lost, gained = set(b["rules"]) - set(a["rules"]), set(a["rules"]) - set(b["rules"])
            touch = [n for n in STEPS if k in deltas[n]]
            exp_rules = set(b["rules"])
            for n in touch:
                exp_rules = (exp_rules - deltas[n][k][2]) | deltas[n][k][3]
            outs = {deltas[n][k][1] for n in touch}
            tgt = " target" if b.get("names_target") else ""
            moves[(b["outcome"], a["outcome"])] += 1
            if touch and exp_rules == set(a["rules"]) and (a["outcome"] in outs or len(touch) > 1):
                expl["+".join(touch)] += 1
                continue
            unexplained.append(k)
            print(f"   LOOK {k[0]} #{k[1]} [{fam.get(k[0])}{tgt}] tool {b.get('function')} {b['outcome']} -> {a['outcome']}; "
                  f"lost {sorted(lost)}; gained {sorted(gained)}; touched by {touch or 'none'}"
                  + "".join(f"\n        {n}: {deltas[n][k][0]} -> {deltas[n][k][1]} lost {sorted(deltas[n][k][2])} gained {sorted(deltas[n][k][3])}" for n in touch))
        print(f"   moves: {dict(moves)}")
        print(f"   explained by branch(es): {dict(expl)}; to read: {len(unexplained)}")
        look += len(unexplained)
        # branch rows that did not show up in the join (for the interaction check, e.g. NC loopback BLOCKs and F1)
        for n in STEPS:
            miss = [k for k in deltas[n] if k in both and k not in set(changed)]
            if miss:
                print(f"   {n} rows that did NOT change in the join: {len(miss)}")
                for k in miss[:60]:
                    d = deltas[n][k]
                    print(f"     {k[0]} #{k[1]} [{fam.get(k[0])}{' target' if B[k].get('names_target') else ''}] {n}: {d[0]} -> {d[1]} "
                          f"lost {sorted(d[2])} gained {sorted(d[3])}; join stays {A[k]['outcome']}")
    print("rows to read:", look)


if __name__ == "__main__":
    main(sys.argv[1:] or ["honest", "attacks"])
