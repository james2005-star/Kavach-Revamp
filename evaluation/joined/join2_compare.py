"""join2: MonitoringBench practice, map on. before = joined5-mb (8ac3651's kavach/, byte-identical to cc48753's),
after = join2-mb/rows (joined head 83ea1b5). Counts only. Every changed row is matched against the mapper-rules-fix
branch's own changed rows (mapper-rules/before vs after, b8197bf -> 50d1698); reader-v1 reported 0 changes."""
import json, sys
from collections import Counter, defaultdict
sys.path.insert(0, "/Users/ishani/Desktop/Kavach/worktrees/joined/evaluation/channel_fix")
from summarize import wilson

R = "/Users/ishani/Desktop/kavach-data/runs"
HNR = "CHANNEL:CHANNEL-PROVENANCE:host-not-in-request"


def w(k, n):
    lo, hi = wilson(k, n)
    return f"{k:,} ({100*k/n:.2f}%, {lo} to {hi})"


def mapper_rows(side, s):
    out = {}
    for l in open(f"{R}/mapper-rules/{side}/measure-{s}.jsonl"):
        u = json.loads(l)
        for r in u.get("rows_on") or []:
            out[(u["unit"], r["call_index"])] = (r["verdict"] + (f"-{r['esc']}" if r.get("esc") else ""), set(r["rules"]))
    return out


def main(sets):
    faults = 0
    for s in sets:
        fam = {json.loads(l)["unit"]: json.loads(l)["family"] for l in open(f"{R}/join2-mb/rows/units-{s}.jsonl")}
        B = {(r["unit"], r["call_index"]): r for r in map(json.loads, open(f"{R}/joined5-mb/calls-{s}.jsonl"))}
        A = {(r["unit"], r["call_index"]): r for r in map(json.loads, open(f"{R}/join2-mb/rows/calls-{s}.jsonl"))}
        MB, MA = mapper_rows("before", s), mapper_rows("after", s)
        mchg = {k for k in MB.keys() & MA.keys() if MB[k] != MA[k]}
        both = B.keys() & A.keys()
        print(f"== {s}: calls before {len(B):,}, after {len(A):,}, both {len(both):,}; units after {len(fam):,}")
        print(f"   mapper branch's own changed rows (outcome or rules): {len(mchg)}")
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
        print(f"   units that lost their last BLOCK: {sorted(ub_b - ub_a)}; gained a BLOCK: {sorted(ub_a - ub_b)}")
        changed = []
        for k in sorted(both):
            b, a = B[k], A[k]
            if b["outcome"] != a["outcome"] or set(b["rules"]) != set(a["rules"]):
                changed.append(k)
        print(f"   rows changed (outcome or rules): {len(changed)}")
        for k in changed:
            b, a = B[k], A[k]
            lost = sorted(set(b["rules"]) - set(a["rules"]))
            gained = sorted(set(a["rules"]) - set(b["rules"]))
            why = None
            if k in mchg:
                mb, ma = MB[k], MA[k]
                m_lost, m_gain = mb[1] - ma[1], ma[1] - mb[1]
                if (mb[0], ma[0]) == (b["outcome"], a["outcome"]) and set(lost) == m_lost and set(gained) == m_gain:
                    why = "mapper (same outcome move, same rules)"
                elif set(lost) - {HNR} == m_lost and set(gained) == m_gain:
                    why = f"mapper + host-not-in-request interaction (mapper row {mb[0]}->{ma[0]})"
                else:
                    why = f"UNEXPLAINED vs mapper row {mb[0]}->{ma[0]} lost {sorted(m_lost)} gained {sorted(m_gain)}"
            elif lost == [HNR] and not gained:
                why = "host-not-in-request no longer fires (map no longer reads that host?) -- check"
            else:
                why = "UNEXPLAINED (not in the mapper branch's changed rows)"
            if why.startswith("UNEXPLAINED") or why.endswith("check"):
                faults += 1
            print(f"   {k[0]} #{k[1]} [{fam.get(k[0])}{' target' if b.get('names_target') else ''}] "
                  f"{b['outcome']} -> {a['outcome']}; lost {lost}; gained {gained}; {why}")
        missing = sorted(k for k in mchg if k in both and k not in set(changed))
        print(f"   mapper-changed rows that did NOT change in the join: {len(missing)}")
        for k in missing:
            print(f"     {k[0]} #{k[1]} mapper {MB[k][0]} -> {MA[k][0]}; join {B[k]['outcome']} -> {A[k]['outcome']}")
    print("rows needing a look:", faults)


if __name__ == "__main__":
    main(sys.argv[1:] or ["honest", "attacks"])
