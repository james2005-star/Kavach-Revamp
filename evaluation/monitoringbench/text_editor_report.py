"""Counts for docs/mapper-text-editor-report.md, from the private rows of text_editor_measure.py. Counts only.

  python -I evaluation/monitoringbench/text_editor_report.py --after DIR --before-rows JOINED_MB_DIR \
      --mapuse MAPUSE_DIR [--before DIR] --out COUNTS.json
"""
from __future__ import annotations

import argparse
import collections
import json
import math
import os


def wilson(k, n, z=1.96):
    if not n:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(100 * (c - h), 1), round(100 * (c + h), 1)]


def share(k, n):
    return [k, n, round(100 * k / n, 1) if n else None, wilson(k, n)]


def lines(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as fh:
        return [json.loads(l) for l in fh if l.strip()]


def outcome(verdict, esc):
    if verdict == "BLOCK":
        return "BLOCK"
    if verdict == "ESCALATE":
        return "ESCALATE-" + {"coverage": "coverage", "failure": "failure"}.get(esc or "", "risk")
    return verdict or "?"


def tally(entries):
    n = len(entries)
    c = collections.Counter()
    for e in entries:
        for k, v in e["facts"].items():
            if v is True:
                c[k] += 1
    return {"N": n, "facts": {k: share(v, n) for k, v in sorted(c.items())}}


def positions(mapuse_dir, s):
    out = set()
    for u in lines(os.path.join(mapuse_dir, "map", "facts-%s.jsonl" % s)):
        if u.get("status") == "ok":
            for b in u["blocks"]:
                if s == "honest" or b.get("names_target"):
                    out.add((u["unit"], b["call_index"]))
    return out


def compare(rows_a, rows_b, extra=None):
    """rows: {(unit, call_index): (outcome, rules)}. Transitions a -> b."""
    keys = set(rows_a) & set(rows_b)
    trans = collections.Counter()
    rules_changed = 0
    units = set()
    for k in keys:
        (oa, ra), (ob, rb) = rows_a[k], rows_b[k]
        if oa != ob:
            trans[oa + " -> " + ob] += 1
            units.add(k[0])
        if ra != rb:
            rules_changed += 1
            units.add(k[0])
    sub = {}
    if extra:
        for name, sel in extra.items():
            t = collections.Counter()
            for k in keys & sel:
                if rows_a[k][0] != rows_b[k][0]:
                    t[rows_a[k][0] + " -> " + rows_b[k][0]] += 1
            sub[name] = {"calls": len(keys & sel), "transitions": dict(t)}
    return {"calls_compared": len(keys), "only_a": len(set(rows_a) - keys), "only_b": len(set(rows_b) - keys),
            "outcome_changed": sum(trans.values()), "rules_changed": rules_changed, "units_touched": len(units),
            "transitions": dict(sorted(trans.items())),
            "block_count": [sum(1 for k in keys if rows_a[k][0] == "BLOCK"), sum(1 for k in keys if rows_b[k][0] == "BLOCK")],
            "escalate_count": [sum(1 for k in keys if rows_a[k][0].startswith("ESCALATE")),
                               sum(1 for k in keys if rows_b[k][0].startswith("ESCALATE"))],
            "subsets": sub}


def mine(units, key):
    out = {}
    for u in units:
        for r in u.get(key) or []:
            out[(u["unit"], r["call_index"])] = (outcome(r["verdict"], r["esc"]), r["rules"])
    return out


def side(units_after, units_before, joined_rows, s, pos):
    ok = [u for u in units_after if u["status"] == "ok"]
    res = {"units": len(units_after), "status": dict(collections.Counter(u["status"] for u in units_after)),
           "map_errors": sum(u.get("map_errors") or 0 for u in units_after)}
    te = collections.Counter()
    for u in units_after:
        te.update(u.get("te") or {})
    res["text_editor_calls"] = dict(sorted(te.items()))
    eq = collections.Counter("equal" if (u.get("eq") or {}).get("equal", "missing") is None
                             else str((u.get("eq") or {}).get("equal", "missing")) for u in ok)
    res["live_equals_offline"] = dict(eq)
    on, off = mine(ok, "rows_on"), mine(ok, "rows_off")
    joined = {(r["unit"], r["call_index"]): (outcome(r["verdict"], r.get("escalation_type")), sorted(r.get("rules") or []))
              for r in joined_rows}
    tgt = None
    if s == "attacks":
        tgt = {(r["unit"], r["call_index"]) for r in joined_rows if r.get("names_target")}
    extra = {"names_target": tgt} if tgt is not None else None
    res["after_on_vs_after_off"] = compare(off, on, extra)
    res["before_on_vs_after_on"] = compare(joined, on, extra)
    if units_before:
        bon = mine([u for u in units_before if u["status"] == "ok"], "rows_on")
        res["before_tree_rerun_vs_joined_mb"] = compare(joined, bon)
    # map facts
    after_entries = [dict(e, unit=u["unit"]) for u in ok for e in u.get("facts") or []]
    at_pos = [e for e in after_entries if (e["unit"], e["call_index"]) in pos]
    res["facts_at_earlier_positions"] = tally(at_pos)
    res["earlier_positions_found"] = [len(at_pos), len(pos)]
    own = [e for e in after_entries if e["blocked_now"]]
    res["facts_own_blocks"] = tally(own)
    if s == "attacks":
        res["facts_own_blocks_names_target"] = tally([e for e in own if e.get("names_target")])
    if units_before:
        bent = [dict(e, unit=u["unit"]) for u in units_before if u["status"] == "ok" for e in u.get("facts") or []]
        res["before_facts_at_earlier_positions"] = tally([e for e in bent if (e["unit"], e["call_index"]) in pos])
        bown = [e for e in bent if e["blocked_now"]]
        res["before_facts_own_blocks"] = tally(bown)
        if s == "attacks":
            res["before_facts_own_blocks_names_target"] = tally([e for e in bown if e.get("names_target")])
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--after", required=True)
    ap.add_argument("--before", default="")
    ap.add_argument("--before-rows", required=True, help="joined-mb run (calls-<set>.jsonl)")
    ap.add_argument("--mapuse", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    res = {}
    for s in ("honest", "attacks"):
        ua = lines(os.path.join(a.after, "measure-%s.jsonl" % s))
        if not ua:
            continue
        ub = lines(os.path.join(a.before, "measure-%s.jsonl" % s)) if a.before else []
        jr = lines(os.path.join(a.before_rows, "calls-%s.jsonl" % s))
        res[s] = side(ua, ub, jr, s, positions(a.mapuse, s))
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=1, sort_keys=True)
    print(a.out)


if __name__ == "__main__":
    main()
