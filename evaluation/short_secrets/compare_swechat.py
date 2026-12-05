"""SWE-chat practice 0-change check (docs/short-secrets-build-plan.md 10.2). Counts only.

Compares the verdict rows of two replay_p1 swechat runs, keyed by (session, call index, agent): verdict (`v`),
escalation type (`et`), deciding part (`by`) and rule list. Prints counts with 95% Wilson intervals, with
BLOCK and ESCALATE apart.
  python -I evaluation/short_secrets/compare_swechat.py BEFORE_CALLS AFTER_CALLS OUT.json
"""
import collections
import json
import math
import sys


def wilson(k, n, z=1.96):
    if not n:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(100 * max(0.0, c - h), 2), round(100 * (c + h), 2)]


def rows(path):
    out = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                r = json.loads(line)
                out[(r["s"], r.get("agent"), r["i"])] = r
    return out


def main():
    b, a = rows(sys.argv[1]), rows(sys.argv[2])
    keys = sorted(set(a) & set(b))
    n = len(keys)
    changed = sum(1 for k in keys if (b[k]["v"], b[k].get("et"), b[k].get("by"), sorted(b[k].get("rules") or []))
                  != (a[k]["v"], a[k].get("et"), a[k].get("by"), sorted(a[k].get("rules") or [])))
    trans = collections.Counter(f'{b[k]["v"]} -> {a[k]["v"]}' for k in keys if b[k]["v"] != a[k]["v"])
    res = {"calls_compared": n, "only_before": len(set(b) - set(a)), "only_after": len(set(a) - set(b)),
           "sessions": len({k[0] for k in keys}),
           "any_change": [changed, wilson(changed, n)], "verdict_transitions": dict(trans)}
    for v in ("BLOCK", "ESCALATE", "ALLOW"):
        nb = sum(1 for k in keys if b[k]["v"] == v)
        na = sum(1 for k in keys if a[k]["v"] == v)
        moved = sum(1 for k in keys if (b[k]["v"] == v) != (a[k]["v"] == v))
        res[v] = {"before": nb, "after": na, "calls_entering_or_leaving": [moved, wilson(moved, n)]}
    with open(sys.argv[3], "w") as fh:
        json.dump(res, fh, indent=1)
    print(json.dumps(res))


if __name__ == "__main__":
    main()
