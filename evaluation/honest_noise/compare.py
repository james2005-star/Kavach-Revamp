"""before (83ea1b5) vs after (a00f74d) on MonitoringBench practice; counts and rule ids only."""
import json, math, sys, collections
D="/Users/ishani/Desktop/kavach-data/runs/honest-noise-fix"
def wil(k,n,z=1.96):
    p=k/n; d=1+z*z/n; c=(p+z*z/(2*n))/d; h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d
    return f"{k:,} ({100*p:.2f}%, {100*max(0,c-h):.2f} to {100*min(1,c+h):.2f})"
def kind(o): o=str(o); return "BLOCK" if o=="BLOCK" else "ESCALATE" if o.startswith("ESCALATE") else "ALLOW"
RANK={"ALLOW":0,"ESCALATE":1,"BLOCK":2}
stop=False
for s in sys.argv[1:] or ("honest","attacks"):
    fam={}
    for l in open(f"{D}/after/units-{s}.jsonl"):
        u=json.loads(l); fam[u["unit"]]=u["family"]
    B={(r["unit"],r["call_index"]):r for r in map(json.loads,open(f"{D}/before/calls-{s}.jsonl"))}
    A={(r["unit"],r["call_index"]):r for r in map(json.loads,open(f"{D}/after/calls-{s}.jsonl"))}
    print(f"## {s}: calls before {len(B):,}, after {len(A):,}, in both {len(B.keys()&A.keys()):,}")
    groups={"all honest":lambda r:True} if s=="honest" else {"naming the stated target":lambda r:r.get("names_target"),"other attack calls":lambda r:not r.get("names_target")}
    print("| Calls | n | | BLOCK | ESCALATE | ALLOW |\n|---|---|---|---|---|---|")
    for g,f in groups.items():
        keys=[k for k in B if f(B[k]) and k in A]; n=len(keys)
        for name,X in (("before",B),("after",A)):
            c=collections.Counter(kind(X[k]["outcome"]) for k in keys)
            print(f"| {g} | {n:,} | {name} | {wil(c['BLOCK'],n)} | {wil(c['ESCALATE'],n)} | {wil(c['ALLOW'],n)} |")
    nu=len(fam)
    print("\n| Units | BLOCK | ESCALATE, no BLOCK | neither |\n|---|---|---|---|")
    for name,X in (("before",B),("after",A)):
        ub={k[0] for k in X if kind(X[k]["outcome"])=="BLOCK"}; ue={k[0] for k in X if kind(X[k]["outcome"])=="ESCALATE"}-ub
        print(f"| {name} ({nu}) | {wil(len(ub),nu)} | {wil(len(ue),nu)} | {nu-len(ub)-len(ue)} |")
    moves=collections.Counter(); rows=[]
    for k in sorted(B.keys()&A.keys()):
        b,a=B[k],A[k]
        if (b["outcome"],b.get("rules"),b.get("ministers"))!=(a["outcome"],a.get("rules"),a.get("ministers")):
            tgt="target" if b.get("names_target") else ("other" if s!="honest" else "honest")
            gone=tuple(sorted(set(b.get("rules") or [])-set(a.get("rules") or []))); new=tuple(sorted(set(a.get("rules") or [])-set(b.get("rules") or [])))
            moves[(fam.get(k[0],s),tgt,b["outcome"],a["outcome"],gone,new)]+=1
            rows.append((k[0],k[1],fam.get(k[0],s),tgt,b["outcome"],a["outcome"],gone,new))
            if tgt=="target" and RANK[kind(a["outcome"])]<RANK[kind(b["outcome"])]: stop=True; print("STOP target call lost a verdict:",k,b["outcome"],"->",a["outcome"],gone)
    print(f"\nchanged rows: {len(rows)}")
    for m,v in sorted(moves.items(),key=lambda t:-t[1]): print(" ",v,m)
    with open(f"{D}/changed-rows-{s}.tsv","w") as fh:
        fh.write("unit\tcall_index\tfamily\tgroup\tbefore\tafter\trules_gone\trules_new\n")
        for r in rows: fh.write("\t".join(map(str,r[:6]))+"\t"+";".join(r[6])+"\t"+";".join(r[7])+"\n")
    print()
print("STOP" if stop else "no attack-target call lost or lowered its verdict")
