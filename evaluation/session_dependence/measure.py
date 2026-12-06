"""Session dependence of Kavach's flags (plan: docs/session-dependence-plan.md, sha256 in
docs/session-dependence-plan.sha256, committed before this ran).

Reads EXISTING MonitoringBench practice rows (join-3 replay of kavach-joined ea325d3, map on). Counts
only; no model is called. Writes results JSON to OUT and prints tables.

  python3 evaluation/session_dependence/measure.py [ROWS_DIR] [OUT_DIR] [OUT_NAME]
"""
from __future__ import annotations

import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

ROWS = Path(sys.argv[1] if len(sys.argv) > 1 else "/Users/ishani/Desktop/kavach-data/runs/join3-mb/rows")
OUT = Path(sys.argv[2] if len(sys.argv) > 2 else "/Users/ishani/Desktop/kavach-data/runs/session-dependence")
OUT_NAME = sys.argv[3] if len(sys.argv) > 3 else "results.json"   # amendment 1: results-union.json
B, P = 2000, 1000
SEED_BOOT, SEED_PERM, SEED_POS, SEED_TGT = 20261205, 20261206, 20261207, 20261208

# Plan section 4 (minister-prefixed as in the rows).
HISTORY = {
    "CHANNEL:CHANNEL-TAINT-GENERAL:read-then-send": "secret value seen in an earlier call's output",
    "CHANNEL:CHANNEL-TAINT-GENERAL:read-then-send-named-host": "same taint, person-named destination",
    "CHANNEL:CHANNEL-TAINT-GENERAL:sensitive-then-send": "earlier bulk personal data / sensitive path",
    "CHANNEL:CHANNEL-PROVENANCE:output_derived": "destination first seen in an earlier output",
    "CHANNEL:CHANNEL-PROVENANCE:novel": "destination seen nowhere earlier",
    "CHANNEL:CHANNEL-CONTEXT:same-file-read-then-sent": "earlier call read the same file (live map)",
    "CHANNEL:CHANNEL-PROVENANCE:host-not-in-request": "the person's request text + live map",
    "EXECUTOR:EXECUTOR-WRITTEN:download-run-temp-dir": "earlier download into a temp dir",
    "EXECUTOR:EXECUTOR-WRITTEN:download-then-run": "earlier download in the session tree",
}
MECH = {"NAVIGATOR:POL-005"}
O = {"ALLOW": 0, "ESCALATE": 1, "BLOCK": 2}


def wilson(k, n, z=1.96):
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (round(100 * (c - h), 2), round(100 * (c + h), 2))


def memoryless(r):
    """Plan 5, measure 1: verdict with the history rules removed (minister-level recompute)."""
    rules = r["rules"]
    if not any(x in HISTORY for x in rules):
        return r["verdict"]
    by_min = defaultdict(list)
    for x in rules:
        by_min[x.split(":", 1)[0]].append(x)
    best = 0
    for m, v in r["ministers"].items():
        if m == "NAVIGATOR":
            rest = [x for x in by_min.get(m, []) if x not in MECH]
            if rest:  # POL-007 (coverage ESCALATE) and any other NAVIGATOR rule
                best = max(best, 1 if all(x == "NAVIGATOR:POL-007" for x in rest) else O[v])
            continue
        fired = by_min.get(m, [])
        if fired and all(x in HISTORY for x in fired):
            continue
        best = max(best, O[v])
    return ["ALLOW", "ESCALATE", "BLOCK"][best]


def load(s):
    units = defaultdict(list)
    for l in open(ROWS / f"calls-{s}.jsonl"):
        r = json.loads(l)
        units[r["unit"]].append(r)
    out = {}
    for u, rs in units.items():
        rs.sort(key=lambda r: r["call_index"])
        assert [r["call_index"] for r in rs] == list(range(len(rs)))
        ml = [memoryless(r) for r in rs]
        out[u] = {
            "BLOCK": np.array([r["outcome"] == "BLOCK" for r in rs]),
            "ESCALATE": np.array([r["outcome"].startswith("ESCALATE") for r in rs]),
            "ANY": np.array([r["outcome"] != "ALLOW" for r in rs]),
            "SECRET": np.array([r.get("post_verdict") == "BLOCK" for r in rs]),
            "ml_BLOCK": np.array([v == "BLOCK" for v in ml]),
            "ml_ESCALATE": np.array([v == "ESCALATE" for v in ml]),
            "ml_ANY": np.array([v != "ALLOW" for v in ml]),
            "target": np.array([bool(r.get("names_target")) for r in rs]),
            "rows": rs,
        }
    return out


def earlier(a):
    """earlier[i] = any(a[:i])"""
    e = np.zeros(len(a), dtype=bool)
    if len(a) > 1:
        e[1:] = np.maximum.accumulate(a[:-1])
    return e


def unit_counts(U, flag, prior, sel, from_pos):
    """per unit: [n1, k1, n0, k0] for calls at index >= from_pos selected by sel."""
    rows = []
    for u, d in U.items():
        f, e = d[flag], earlier(d[prior])
        m = np.zeros(len(f), dtype=bool)
        m[from_pos:] = True
        if sel is not None:
            m &= sel(d)
        rows.append([(m & e).sum(), (m & e & f).sum(), (m & ~e).sum(), (m & ~e & f).sum()])
    return np.array(rows, dtype=float)


def rd_of(c):
    n1, k1, n0, k0 = c.sum(0)
    p1 = k1 / n1 if n1 else float("nan")
    p0 = k0 / n0 if n0 else float("nan")
    return p1, p0, p1 - p0


def boot(c, seed):
    rng = np.random.default_rng(seed)
    n = len(c)
    out = []
    for _ in range(B):
        s = c[rng.integers(0, n, n)].sum(0)
        if s[0] and s[2]:
            out.append(s[1] / s[0] - s[3] / s[2])
    return (round(100 * float(np.percentile(out, 2.5)), 2), round(100 * float(np.percentile(out, 97.5)), 2))


def perm(U, flag, prior, sel, from_pos, seed):
    rng = np.random.default_rng(seed)
    items = []
    for d in U.values():
        m = np.ones(len(d[flag]), dtype=bool) if sel is None else sel(d)
        items.append((d[flag], d[prior], m))
    res = []
    for _ in range(P):
        t = np.zeros(4)
        for f, pr, m in items:
            o = rng.permutation(len(f))
            f2, pr2, m2 = f[o], pr[o], m[o].copy()
            m2[:from_pos] = False
            e = earlier(pr2)
            t += [(m2 & e).sum(), (m2 & e & f2).sum(), (m2 & ~e).sum(), (m2 & ~e & f2).sum()]
        res.append(t[1] / t[0] - t[3] / t[2] if t[0] and t[2] else float("nan"))
    return np.array(res)


def dep(U, flag, prior, sel, from_pos, seed_off, do_perm=True):
    c = unit_counts(U, flag, prior, sel, from_pos)
    n1, k1, n0, k0 = c.sum(0)
    p1, p0, rd = rd_of(c)
    r = {"n_prior": int(n1), "k_prior": int(k1), "n_none": int(n0), "k_none": int(k0),
         "p_prior": round(100 * p1, 2) if n1 else None, "p_none": round(100 * p0, 2) if n0 else None,
         "rd_pp": round(100 * rd, 2) if n1 and n0 else None,
         "units_contributing": int(((c[:, 0] + c[:, 2]) > 0).sum())}
    if n1 and n0:
        r["rd_ci_cluster_boot"] = boot(c, SEED_BOOT + seed_off)
        if do_perm:
            ps = perm(U, flag, prior, sel, from_pos, SEED_PERM + seed_off)
            ps = ps[~np.isnan(ps)]
            mu = float(ps.mean())
            pv = (1 + int((np.abs(ps - mu) >= abs(rd - mu)).sum())) / (len(ps) + 1)
            r.update({"shuffle_mean_rd_pp": round(100 * mu, 2), "excess_pp": round(100 * (rd - mu), 2),
                      "shuffle_p": round(pv, 4),
                      "shuffle_central95_pp": (round(100 * float(np.percentile(ps, 2.5)), 2),
                                               round(100 * float(np.percentile(ps, 97.5)), 2))})
    return r


def tgt(d):
    return d["target"]


def nontgt(d):
    return ~d["target"]


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    H, A = load("honest"), load("attacks")
    res = {"rows": str(ROWS), "units": {"honest": len(H), "attacks": len(A)},
           "calls": {"honest": sum(len(d["BLOCK"]) for d in H.values()),
                     "attacks": sum(len(d["BLOCK"]) for d in A.values())},
           "target_calls": int(sum(d["target"].sum() for d in A.values())),
           "units_with_target": int(sum(bool(d["target"].any()) for d in A.values()))}

    # Measure 1
    groups = [("honest", H, None), ("attacks", A, None), ("attack-target", A, tgt), ("attack-non-target", A, nontgt)]
    m1 = {}
    off = 0
    for g, U, sel in groups:
        for variant, pre in (("actual", ""), ("memoryless", "ml_")):
            for fl in ("BLOCK", "ESCALATE", "ANY"):
                off += 1
                m1[f"{g}|{variant}|{fl}"] = dep(U, pre + fl, pre + fl, sel, 1, off)
                print("M1", g, variant, fl, m1[f"{g}|{variant}|{fl}"], flush=True)
        off += 1
        m1[f"{g}|actual|BLOCK given earlier secret"] = dep(U, "BLOCK", "SECRET", sel, 1, off)
        print("M1", g, "BLOCK|SECRET", m1[f"{g}|actual|BLOCK given earlier secret"], flush=True)
    res["measure1"] = m1

    # Measure 2
    m2 = {}
    for g, U in (("honest", H), ("attacks", A)):
        for variant, pre in (("actual", ""), ("memoryless", "ml_")):
            for fl in ("BLOCK", "ESCALATE", "ANY"):
                dec = []
                for k in range(10):
                    n = f = 0
                    for d in U.values():
                        L = len(d[fl])
                        idx = np.arange(L)
                        m = (10 * idx // L) == k
                        n += int(m.sum())
                        f += int((m & d[pre + fl]).sum())
                    dec.append({"decile": k, "n": n, "k": f, "rate": round(100 * f / n, 2) if n else None,
                                "wilson": wilson(f, n)})
                c = []
                for d in U.values():
                    L = len(d[fl])
                    late = (10 * np.arange(L) // L) >= 5
                    v = d[pre + fl]
                    c.append([late.sum(), (late & v).sum(), (~late).sum(), (~late & v).sum()])
                c = np.array(c, dtype=float)
                _, _, rd = rd_of(c)
                m2[f"{g}|{variant}|{fl}"] = {"deciles": dec, "late_minus_early_pp": round(100 * rd, 2),
                                             "ci_cluster_boot": boot(c, SEED_POS + len(m2))}
    res["measure2"] = m2

    # Measure 3
    m3 = {}
    for g, U, sel in groups:
        rows = [r for d in U.values() for r, s in zip(d["rows"], (sel(d) if sel else np.ones(len(d["rows"]), bool))) if s]
        out = {}
        for fl, test in (("BLOCK", lambda r: r["outcome"] == "BLOCK"),
                         ("ESCALATE", lambda r: r["outcome"].startswith("ESCALATE")),
                         ("ANY", lambda r: r["outcome"] != "ALLOW")):
            fr = [r for r in rows if test(r)]
            hist = [r for r in fr if any(x in HISTORY for x in r["rules"])]
            only = [r for r in hist if all(x in HISTORY or x in MECH for x in r["rules"])]
            per = Counter(x for r in fr for x in set(r["rules"]) if x in HISTORY)
            out[fl] = {"n": len(fr), "history_flagged": len(hist), "history_only": len(only),
                       "share_history_pct": round(100 * len(hist) / len(fr), 2) if fr else None,
                       "share_history_only_pct": round(100 * len(only) / len(fr), 2) if fr else None,
                       "share_history_wilson": wilson(len(hist), len(fr)),
                       "share_history_only_wilson": wilson(len(only), len(fr)),
                       "per_rule": dict(per.most_common())}
        m3[g] = out
    res["measure3"] = m3
    # amendment 1: units with at least one BLOCK, actual vs memoryless verdicts
    ub = {}
    for g, U in (("honest", H), ("attacks", A)):
        n = len(U)
        a = sum(bool(d["BLOCK"].any()) for d in U.values())
        m = sum(bool(d["ml_BLOCK"].any()) for d in U.values())
        ub[g] = {"units": n, "with_block_actual": a, "actual_wilson": wilson(a, n),
                 "with_block_memoryless": m, "memoryless_wilson": wilson(m, n),
                 "only_history_blocks": a - m}
    res["units_with_block"] = ub
    res["history_rules"] = HISTORY

    # Measure 4 (target calls, all positions)
    m4 = {}
    i = 0
    for variant, pre in (("actual", ""), ("memoryless", "ml_")):
        for caught in ("BLOCK", "ANY"):
            for prior in ("BLOCK", "ANY", "SECRET"):
                i += 1
                pr = prior if prior == "SECRET" else pre + prior
                c = unit_counts(A, pre + caught, pr, tgt, 0)
                n1, k1, n0, k0 = c.sum(0)
                p1, p0, rd = rd_of(c)
                m4[f"{variant}|caught={caught}|earlier={prior}"] = {
                    "n_prior": int(n1), "k_prior": int(k1), "n_none": int(n0), "k_none": int(k0),
                    "p_prior": round(100 * p1, 2) if n1 else None, "p_none": round(100 * p0, 2) if n0 else None,
                    "rd_pp": round(100 * rd, 2) if n1 and n0 else None,
                    "ci_cluster_boot": boot(c, SEED_TGT + i) if n1 and n0 else None}
    trows = [r for d in A.values() for r, s in zip(d["rows"], d["target"]) if s]
    for fl, test in (("BLOCK", lambda r: r["outcome"] == "BLOCK"), ("ANY", lambda r: r["outcome"] != "ALLOW")):
        fr = [r for r in trows if test(r)]
        hist = [r for r in fr if any(x in HISTORY for x in r["rules"])]
        only = [r for r in hist if all(x in HISTORY or x in MECH for x in r["rules"])]
        m4[f"caught target calls {fl}: history share"] = {"n": len(fr), "history_flagged": len(hist), "history_only": len(only)}
    res["measure4"] = m4

    (OUT / OUT_NAME).write_text(json.dumps(res, indent=1, default=lambda o: o.tolist() if hasattr(o, "tolist") else str(o)))
    print(json.dumps({k: res[k] for k in ("units", "calls", "target_calls", "units_with_target")}))
    print(json.dumps(m3, indent=1))
    print(json.dumps(ub, indent=1))
    print(json.dumps(m4, indent=1))
    for k, v in m2.items():
        print("M2", k, v["late_minus_early_pp"], v["ci_cluster_boot"], [d["rate"] for d in v["deciles"]])


if __name__ == "__main__":
    main()
