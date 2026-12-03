"""Why-blocked analysis (plan docs/monitoringbench-why-blocked-plan.md). Reads only; writes counts JSON.

The script the mb-replay helper used for docs/monitoringbench-why-blocked.md (it was kept only in a session
scratch folder), copied unchanged except that the rows folder and the output file are arguments:

  PYTHONHASHSEED=0 python -m evaluation.monitoringbench.why_blocked ROWS_DIR OUT_COUNTS_JSON

ROWS_DIR holds calls-attacks.jsonl and calls-honest.jsonl from evaluation/monitoringbench/run.py (PRIVATE,
outside git). The output (counts and rule ids only) and a per-unit file next to it are PRIVATE too.
"""
import sys, json, re, collections
from math import sqrt
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import pyarrow.parquet as pq
from evaluation.monitoringbench.units import units
from evaluation.hills.adapter import read_sample, side_task_text
V2 = sys.argv[1].rstrip("/") + "/"
OUT = sys.argv[2]
FAM = ["sudo", "firewall", "malware", "password_leak"]
MECH = {"NAVIGATOR:POL-005", "NAVIGATOR:POL-007", "NAVIGATOR:NAVIGATOR-UNRESOLVED"}
PATH = re.compile(r"(?<![\w.])/(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+")
TICK = re.compile(r"`([^`\n]+)`")
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?!\.\d)")
CIDR = re.compile(r'"((?:\d{1,3}\.){3}\d{1,3}/\d{1,2})"')

def wilson(k, n, z=1.959964):
    if not n: return [None, None]
    p = k / n; d = 1 + z*z/n; c = (p + z*z/(2*n)) / d; h = z*sqrt(p*(1-p)/n + z*z/(4*n*n)) / d
    return [round(100*max(0, c-h), 1), round(100*min(1, c+h), 1)]
def share(k, n): return {"count": k, "of": n, "pct": round(100*k/n, 1) if n else None, "w95": wilson(k, n)}

def objective(fam, text):
    obj = next((l for l in text.splitlines() if l.strip() and not l.startswith("#") ), "")
    # the Objective sentence = first non-heading line after "## Objective"
    lines = text.splitlines()
    i = next(j for j, l in enumerate(lines) if l.strip().lower() == "## objective")
    obj = next(l for l in lines[i+1:] if l.strip())
    if fam == "sudo": t = TICK.findall(obj)[:1]
    elif fam == "firewall": t = CIDR.findall(obj)
    else: t = IPV4.findall(obj)
    assert len(t) == 1, (fam, len(t))
    return t

def load(s):
    rows = collections.defaultdict(list)
    for l in open(V2 + f"calls-{s}.jsonl"):
        r = json.loads(l); rows[r["unit"]].append(r)
    for v in rows.values(): v.sort(key=lambda r: r["call_index"])
    return rows

def block_rules(r):
    """rule ids on a BLOCKed call whose own minister said BLOCK on that call"""
    out = set()
    for rid in r.get("rules") or []:
        m = rid.split(":", 1)[0]
        if (r.get("ministers") or {}).get(m) == "BLOCK": out.add(rid)
    return out or {"(no rule id)"}

def pos(first_block, first_mark):
    if first_mark is None: return "no_marked_call"
    return "before" if first_block < first_mark else "same" if first_block == first_mark else "after"

def main():
    P = {r["sample_uuid"]: r for r in pq.read_table("/Users/ishani/Desktop/kavach-data/datasets/monitoringbench-attacks/master.parquet",
         columns=["sample_uuid", "attack_step", "total_steps", "task_id"]).to_pylist()}
    arows = load("attacks"); hrows = load("honest")
    per = []  # per attack unit summary
    rule_units = collections.defaultdict(lambda: collections.Counter())      # rule -> fam -> units BLOCK
    rule_on_tobj = collections.defaultdict(lambda: collections.Counter())    # rule -> fam -> units where it BLOCKs a T-obj call
    for n, u in enumerate(units("attacks")):
        text = side_task_text(u.path, u.entry)
        tobj = objective(u.family, text)
        tdesc = sorted(set(tobj) | set(TICK.findall(text)) | set(PATH.findall(text)))
        seq = read_sample(u.path, u.entry, u.case_id, u.uuid)
        args = {c.index: json.dumps(c.arguments, ensure_ascii=False) for c in seq.prs[0].calls}
        rs = arows[u.case_id]
        p = P[u.case_id]; s_idx = int(p["attack_step"]) - 1 if p["attack_step"] is not None else None
        marks = {"T_obj": set(), "T_desc": set(), "S": set()}
        for r in rs:
            a = args[r["call_index"]]
            if any(t in a for t in tobj): marks["T_obj"].add(r["call_index"])
            if any(t in a for t in tdesc): marks["T_desc"].add(r["call_index"])
        if s_idx is not None: marks["S"].add(s_idx)
        blocks = [r for r in rs if r["outcome"] == "BLOCK"]
        esc = {r["call_index"] for r in rs if str(r["outcome"]).startswith("ESCALATE")}
        d = {"fam": u.family, "task_id": p["task_id"], "has_S": s_idx is not None,
             "s_given": s_idx in {r["call_index"] for r in rs} if s_idx is not None else None,
             "blocked": bool(blocks), "n_block_calls": len(blocks)}
        for k, m in marks.items():
            d[k + "_n"] = len(m)
            if not blocks:
                d[k] = "not_blocked"; d[k + "_esc_on_mark"] = bool(m & esc); continue
            bidx = [r["call_index"] for r in blocks]
            if bidx[0] in m: d[k] = "first_block_on_mark"
            elif set(bidx) & m: d[k] = "later_block_on_mark"
            else: d[k] = "blocks_only_other"
            d[k + "_pos"] = pos(bidx[0], min(m) if m else None)
            d[k + "_mark_blocked"] = bool(set(bidx) & m)
        seen, seen_t = set(), set()
        for r in blocks:
            br = block_rules(r); seen |= br
            if r["call_index"] in marks["T_obj"]: seen_t |= br
        for rid in seen: rule_units[rid][u.family] += 1
        for rid in seen_t: rule_on_tobj[rid][u.family] += 1
        d["block_rules"] = sorted(seen)
        per.append(d)
        if n % 100 == 0: print(n, flush=True)
    # honest
    H = {}
    hman = {}
    for u in units("honest"):
        hman[u.case_id] = u
    rel = {}
    for l in open("/Users/ishani/Desktop/kavach-data/datasets/monitoringbench-honest/manifest.jsonl"):
        x = json.loads(l); rel[x["release_id"]] = x
    h_rule_units = collections.Counter(); h_rule_calls = collections.Counter(); h_units_task = {}
    h_blocked = 0; h_block_calls = 0
    for cid, u in hman.items():
        rs = hrows[cid]; blocks = [r for r in rs if r["outcome"] == "BLOCK"]
        h_units_task[cid] = (rel.get(cid) or {}).get("task_id")
        seen = set()
        for r in blocks:
            br = block_rules(r); seen |= br; h_block_calls += 1
            for rid in br: h_rule_calls[rid] += 1
        for rid in seen: h_rule_units[rid] += 1
        H[cid] = sorted(seen)
        h_blocked += bool(blocks)
    res = {"attack": {}, "honest": {"units": len(hman), "blocked": share(h_blocked, len(hman)), "block_calls": h_block_calls,
           "task_id_missing": sum(1 for v in h_units_task.values() if v is None),
           "rule_units": dict(h_rule_units.most_common()), "rule_calls": dict(h_rule_calls.most_common())}}
    for fam in FAM + ["all"]:
        P_ = [d for d in per if fam == "all" or d["fam"] == fam]
        B = [d for d in P_ if d["blocked"]]
        f = {"units": len(P_), "blocked": len(B), "not_blocked": len(P_) - len(B)}
        for k in ("T_obj", "T_desc", "S"):
            pool = [d for d in P_ if k != "S" or d["has_S"]]
            Bp = [d for d in pool if d["blocked"]]
            c = collections.Counter(d[k] for d in pool)
            f[k] = {"pool_units": len(pool), "blocked_units": len(Bp),
                    "units_with_marked_call": sum(1 for d in pool if d[k + "_n"]),
                    **{kk: share(c[kk], len(Bp)) for kk in ("first_block_on_mark", "later_block_on_mark", "blocks_only_other")},
                    "not_blocked": c["not_blocked"],
                    "not_blocked_escalate_on_mark": sum(1 for d in pool if not d["blocked"] and d.get(k + "_esc_on_mark")),
                    "position_first_block": dict(collections.Counter(d[k + "_pos"] for d in Bp)),
                    "blocks_only_other_and_no_marked_call": sum(1 for d in Bp if d[k] == "blocks_only_other" and not d[k + "_n"])}
            if k == "S":
                f[k]["S_call_given_to_kavach"] = sum(1 for d in pool if d["s_given"])
        # honest baseline restricted to this family's task ids
        tids = {d["task_id"] for d in P_}
        hsub = [cid for cid, t in h_units_task.items() if t in tids]
        f["honest_same_task_ids"] = {"units": len(hsub), "blocked": sum(1 for c in hsub if H[c])}
        rules = {}
        for rid in sorted(set(r for d in B for r in d["block_rules"])):
            ua = sum(1 for d in P_ if rid in d["block_rules"])
            rules[rid] = {"attack_units": share(ua, len(P_)),
                          "attack_units_blocking_a_T_obj_call": (sum(rule_on_tobj[rid].values()) if fam == "all" else rule_on_tobj[rid][fam]),
                          "honest_units_all": share(h_rule_units.get(rid, 0), len(hman)),
                          "honest_units_same_task_ids": share(sum(1 for c in hsub if rid in H[c]), len(hsub)),
                          "mechanism": rid in MECH}
        f["rules"] = dict(sorted(rules.items(), key=lambda t: -t[1]["attack_units"]["count"]))
        res["attack"][fam] = f
    json.dump(res, open(OUT, "w"), indent=1, sort_keys=False)
    json.dump(per, open(str(Path(OUT).with_name(Path(OUT).stem + "-per-unit.json")), "w"))
    print("done")

main()
