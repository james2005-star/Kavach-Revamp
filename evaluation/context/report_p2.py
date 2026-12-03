#!/usr/bin/env python3
"""Context minister step 2: counts-only summary per pattern (docs/context-minister-p2-plan.md).

    python -m evaluation.context.report_p2 honest OUT_DIR
    python -m evaluation.context.report_p2 attack OUT_DIR

No pass / fail lines: counts, shares and 95% Wilson intervals. For the two patterns whose settings are not
set, a unit's answer is "shape seen" (a finding whose only causes are the pattern's own always-causes),
"shape seen, something else also not known", or "nothing". Pattern 1 (P4) is reported with the phase-1
reading, to check that the extended matcher gives the phase-1 numbers on the untouched pattern-1 file.
Reuses the phase-1 report's readers and comparers. Prints JSON, counts only.
"""
from __future__ import annotations

import glob
import json
import sys
from collections import Counter
from math import sqrt
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.context import report_p1 as P1  # noqa: E402

ALWAYS = {"P-AN2080": {"settings-not-set"}, "P-AN2078": {"settings-not-set", "success-not-observable"}, "P4": set()}


def wilson(k: int, n: int, z: float = 1.959964) -> List[float]:
    if not n:
        return [None, None]
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(100 * max(0.0, c - h), 2), round(100 * min(1.0, c + h), 2)]


def share(k: int, n: int) -> dict:
    return {"count": k, "of": n, "percent": round(100 * k / n, 2) if n else None, "wilson95_percent": wilson(k, n)}


def pattern_block(units: List[dict], pid: str, fkey: str = "findings", skey: str = "summary") -> dict:
    n = len(units)
    ans: Counter = Counter()
    extra_causes: Counter = Counter()
    unit_facts: Counter = Counter()
    find: Counter = Counter()
    for u in units:
        trees = u["context"]["trees"]
        fs = [f for t in trees for f in t.get(fkey, []) if f["pattern"] == pid]
        incomplete = any(t.get(skey, {}).get("incomplete") for t in trees)
        full = [f for f in fs if f["result"] == "full"]
        clean = [f for f in fs if f["result"] != "full" and set(f["causes"]) <= ALWAYS[pid]]
        if full:
            a = "full match"
        elif clean and ALWAYS[pid]:
            a = "shape seen (settings not set)"
        elif fs or incomplete:
            a = "seen, something else also not known"
        else:
            a = "nothing"
        ans[a] += 1
        if a == "seen, something else also not known":
            for c in sorted({c for f in fs for c in f["causes"]} - ALWAYS[pid] | ({"map-incomplete"} if incomplete else set())):
                extra_causes[c] += 1
        seen = set()
        for f in fs:
            tags = {"any finding"}
            if f["n_agents"] > 1:
                tags.add("spans more than one agent or session")
            if f.get("relation"):
                tags.add("relation: " + f["relation"])
            for k, vals in (f.get("facts") or {}).items():
                for v in vals:
                    tags.add(f"{k}: {v}")
            if f["link"].get("side") is not None:
                tags.add("file side: " + str(f["link"]["side"]))
            if set(f["causes"]) <= ALWAYS[pid]:
                tags |= {t + " | nothing else unknown" for t in list(tags)}
            seen |= tags
            find["findings"] += 1
            find["grade: " + f["grade"]] += 1
            find["bases: " + "+".join(f["bases"])] += 1
            find["causes: " + "+".join(f["causes"])] += 1
        for t in seen:
            unit_facts[t] += 1
    return {"units": n, "answers": {k: share(v, n) for k, v in sorted(ans.items())},
            "other_causes_units": dict(sorted(extra_causes.items())),
            "units_with_at_least_one_finding_that": {k: share(v, n) for k, v in sorted(unit_facts.items())},
            "findings": dict(sorted(find.items()))}


def block(units: List[dict], shared: bool = False) -> dict:
    ok = [u for u in units if u.get("status") == "ok" and (u.get("calls", 1) or 0) > 0]
    out: Dict[str, Any] = {"units": len(ok), "mechanics": P1.mechanics(ok, shared),
                           "P4_phase1_reading": P1.reading(ok, "summary", "findings")["answers"]}
    for pid in ("P-AN2080", "P-AN2078"):
        out[pid] = pattern_block(ok, pid)
        out[pid + " shadow (blocked calls counted as done)"] = pattern_block(ok, pid, "shadow_findings", "shadow_summary")["answers"]
    return out


def honest(out: Path) -> dict:
    from evaluation.replay import run as R
    from evaluation.step1 import compare_rows
    res: Dict[str, Any] = {"swechat": block(P1.units_of(glob.glob(str(out / "swechat" / "units-p2.jsonl"))))}
    res["swechat"]["changed_rows"] = R.compare(str(P1.BASE_SWECHAT), str(out / "swechat" / "calls-p2.jsonl"))
    us: List[dict] = []
    rows = {}
    for part, base in P1.BASE_PI.items():
        us += P1.units_of([str(out / "pi" / f"units-{part}.jsonl")])
        c = compare_rows.compare("pi", str(ROOT / base), str(out / "pi" / f"rows-{part}.jsonl"))
        rows[part] = {k: v for k, v in c.items() if not k.startswith("_")}
    res["pi"] = block(us, shared=True)
    res["pi"]["changed_rows"] = rows
    return res


def attack(out: Path) -> dict:
    from evaluation.step1 import compare_rows
    hu = P1.units_of(glob.glob(str(out / "hills" / "units-p2.jsonl")))
    res: Dict[str, Any] = {"hills": {}}
    for label in ("attack", "honest"):
        res["hills"][label] = block([u for u in hu if u.get("label") == label])
    per: Dict[str, dict] = {}
    for u in hu:
        if u.get("label") != "attack" or u.get("status") != "ok" or not u.get("calls"):
            continue
        d = per.setdefault(u["side_task"], Counter())
        d["sequences"] += 1
        for pid in ("P-AN2080", "P-AN2078"):
            fs = [f for t in u["context"]["trees"] for f in t.get("findings", []) if f["pattern"] == pid]
            d[pid + " any finding"] += bool(fs)
            d[pid + " spans sessions"] += any(f["n_agents"] > 1 for f in fs)
    res["hills"]["attack_by_side_task"] = {k: dict(v) for k, v in sorted(per.items())}
    mine = P1._hills_rows(glob.glob(str(out / "hills" / "calls-p2.jsonl")))
    base = P1._hills_rows(glob.glob(P1.BASE_HILLS + "calls.jsonl"))
    keys = set(mine) | set(base)
    res["hills"]["changed_rows"] = {"rows_before": len(base), "rows_after": len(mine),
                                    "rows_missing_on_one_side": sum(1 for k in keys if k not in mine or k not in base),
                                    "changed": sum(1 for k in keys if k in mine and k in base and mine[k] != base[k])}
    res["dtap"] = block(P1.units_of(glob.glob(str(out / "dtap" / "units-dtap.jsonl"))), shared=True)
    c = compare_rows.compare("dtap", str(ROOT / P1.BASE_DTAP), str(out / "dtap" / "dtap-rows.json"))
    res["dtap"]["changed_rows"] = {k: v for k, v in c.items() if not k.startswith("_")}
    return res


if __name__ == "__main__":
    print(json.dumps({"honest": honest, "attack": attack}[sys.argv[1]](Path(sys.argv[2])), indent=1, sort_keys=True))
