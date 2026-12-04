"""Before / after comparison of two text_editor_measure.py runs (ON rows), counts only. docs/mapper-hosts-plan.md §4.

  python -I evaluation/monitoringbench/compare_measure_runs.py --before DIR --after DIR --out COUNTS.json

Per set: units, live-equals-offline (from the after run's --equal), outcome and rule-list changes with 95% Wilson
intervals over the calls compared, the transitions, and every row that gained a verdict (ALLOW -> ESCALATE or
BLOCK, ESCALATE -> BLOCK) by unit id, call index and rule ids.

When both runs were made with --digest (docs/mapper-rules-fix-plan.md §4 step 5): units whose plain offline map
changed, with a 95% Wilson interval, and nodes and edges added and removed by kind (from the short hashes).
"""
from __future__ import annotations

import argparse
import collections
import json
import math
import os

RANK = {"ALLOW": 0, "ESCALATE": 1, "BLOCK": 2}


def wilson(k, n, z=1.96):
    if not n:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(100 * (c - h), 2), round(100 * (c + h), 2)]


def lines(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as fh:
        return [json.loads(l) for l in fh if l.strip()]


def outcome(r):
    if r["verdict"] == "ESCALATE":
        return "ESCALATE-" + {"coverage": "coverage", "failure": "failure"}.get(r.get("esc") or "", "risk")
    return r["verdict"] or "?"


def rows(units):
    return {(u["unit"], r["call_index"]): r for u in units if u.get("status") == "ok" for r in u.get("rows_on") or []}


def maps(before, after):
    mb = {u["unit"]: u["map"] for u in before if u.get("status") == "ok" and isinstance(u.get("map"), dict)}
    ma = {u["unit"]: u["map"] for u in after if u.get("status") == "ok" and isinstance(u.get("map"), dict)}
    keys = sorted(set(mb) & set(ma))
    if not keys:
        return None
    changed = [k for k in keys if mb[k]["sha"] != ma[k]["sha"]]
    add, rem = collections.Counter(), collections.Counter()
    for k in changed:
        for part in ("nodes", "edges"):
            b, a = collections.Counter(mb[k][part]), collections.Counter(ma[k][part])
            for h, n in (a - b).items():
                add[part[:-1] + ":" + h.split(":", 1)[0]] += n
            for h, n in (b - a).items():
                rem[part[:-1] + ":" + h.split(":", 1)[0]] += n
    errors = sum(1 for k in keys if str(ma[k].get("sha", "")).startswith("error") or
                 str(mb[k].get("sha", "")).startswith("error"))
    return {"units_compared": len(keys), "map_changed": [len(changed), wilson(len(changed), len(keys))],
            "added_by_kind": dict(sorted(add.items())), "removed_by_kind": dict(sorted(rem.items())),
            "digest_errors": errors, "changed_units": changed}


def side(before, after):
    b, a = rows(before), rows(after)
    keys = sorted(set(a) & set(b))
    n = len(keys)
    trans, gained, lost = collections.Counter(), [], 0
    rules_changed = 0
    for k in keys:
        ob, oa = outcome(b[k]), outcome(a[k])
        if ob != oa:
            trans[ob + " -> " + oa] += 1
        if b[k]["rules"] != a[k]["rules"]:
            rules_changed += 1
        rb, ra = RANK.get(b[k]["verdict"], 0), RANK.get(a[k]["verdict"], 0)
        if ra > rb:
            gained.append({"unit": k[0], "call_index": k[1], "before": ob, "after": oa,
                           "rules_before": b[k]["rules"], "rules_after": a[k]["rules"]})
        elif ra < rb:
            lost += 1
    changed = sum(trans.values())
    eq = collections.Counter("equal" if (u.get("eq") or {}).get("equal", "missing") is None
                             else str((u.get("eq") or {}).get("equal", "missing")) for u in after if u.get("status") == "ok")
    return {"units_before": len(before), "units_after": len(after),
            "status_after": dict(collections.Counter(u.get("status") for u in after)),
            "map_errors_after": sum(u.get("map_errors") or 0 for u in after),
            "live_equals_offline": dict(eq), "calls_compared": n, "only_before": len(set(b) - set(a)),
            "only_after": len(set(a) - set(b)),
            "outcome_changed": [changed, wilson(changed, n)], "rules_changed": [rules_changed, wilson(rules_changed, n)],
            "gained_verdict": [len(gained), wilson(len(gained), n)], "lost_verdict": [lost, wilson(lost, n)],
            "transitions": dict(sorted(trans.items())), "gained_rows": gained,
            "block": [sum(1 for k in keys if b[k]["verdict"] == "BLOCK"), sum(1 for k in keys if a[k]["verdict"] == "BLOCK")],
            "escalate": [sum(1 for k in keys if b[k]["verdict"] == "ESCALATE"),
                         sum(1 for k in keys if a[k]["verdict"] == "ESCALATE")],
            "maps": maps(before, after)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--before", required=True)
    ap.add_argument("--after", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    res = {}
    for s in ("honest", "attacks"):
        ub, ua = lines(os.path.join(a.before, "measure-%s.jsonl" % s)), lines(os.path.join(a.after, "measure-%s.jsonl" % s))
        if ub and ua:
            res[s] = side(ub, ua)
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=1, sort_keys=True)
    print(a.out)


if __name__ == "__main__":
    main()
