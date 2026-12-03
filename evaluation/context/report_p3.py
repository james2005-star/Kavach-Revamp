#!/usr/bin/env python3
"""Context minister step 3: counts for designs A and B (docs/context-minister-p3-plan.md).

    python -m evaluation.context.report_p3 honest OUT_DIR
    python -m evaluation.context.report_p3 attack OUT_DIR

Per set, per label set (Tether's printed labels; the flagged variant with AN1517's example paths), for A,
for B and together: units with a finding, units "cannot tell" by cause, units with nothing; shares with
95% Wilson intervals; units whose finding rests on a label or on code carried across more than one agent
or session; the changed-rows check; repeatability; time; the earlier patterns' numbers. Counts only.
"""
from __future__ import annotations

import glob
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.context import report_p1 as P1  # noqa: E402
from evaluation.context import report_p2 as P2  # noqa: E402

VARIANTS = ("tether", "tether+an1517")


def unit_answer(findings: List[dict], design: str, incomplete: bool) -> str:
    fs = [f for f in findings if f["design"] == design]
    if any(f["result"] == "full" for f in fs):
        return "finding"
    return "cannot tell" if fs or incomplete else "nothing"


def labels_block(units: List[dict], variant: str, key: str = "labels") -> dict:
    n = len(units)
    out: Dict[str, Any] = {}
    ans = {d: Counter() for d in ("A", "B", "A or B", "A and B")}
    causes = {d: Counter() for d in ("A", "B")}
    multi = {d: Counter() for d in ("A", "B")}
    facts: Counter = Counter()
    state: Counter = Counter()
    nf: Counter = Counter()
    for u in units:
        trees = u["context"]["trees"]
        if key == "labels":
            fs = [f for t in trees for f in t.get("labels", {}).get(variant, [])]
            sums = [t.get("label_summary", {}).get(variant, {}) for t in trees]
        else:
            fs = [f for t in trees for f in t.get("label_shadow", {}).get(variant, {}).get("findings", [])]
            sums = [t.get("label_shadow", {}).get(variant, {}).get("summary", {}) for t in trees]
        incomplete = any(s.get("incomplete") for s in sums)
        a, b = unit_answer(fs, "A", incomplete), unit_answer(fs, "B", incomplete)
        ans["A"][a] += 1
        ans["B"][b] += 1
        ans["A or B"]["finding" if "finding" in (a, b) else "cannot tell" if "cannot tell" in (a, b) else "nothing"] += 1
        ans["A and B"]["finding" if a == b == "finding" else "not both"] += 1
        for d, x in (("A", a), ("B", b)):
            dfs = [f for f in fs if f["design"] == d]
            if x == "cannot tell":
                for c in sorted({c for f in dfs for c in f["causes"]} | ({"map-incomplete"} if incomplete else set())):
                    causes[d][c] += 1
            if any(f["result"] == "full" and f["n_agents"] > 1 for f in dfs):
                multi[d]["finding spans more than one agent or session"] += 1
            if any(f["result"] != "full" and f["n_agents"] > 1 for f in dfs):
                multi[d]["cannot-tell spans more than one agent or session"] += 1
        seen = set()
        for f in fs:
            nf[f"{f['design']} {f['result']}"] += 1
            seen.add(f"{f['design']} {f['result']} | label rule {f['label_rule']}")
            seen.add(f"{f['design']} {f['result']} | level {f['level']}")
            if "destination" in f["facts"]:
                seen.add(f"{f['design']} {f['result']} | destination {f['facts']['destination']}")
        for t in seen:
            facts[t] += 1
        state["an agent above Internal (A)"] += any(s.get("agents_labelled_A") for s in sums)
        state["an agent holding confidential data (B)"] += any(s.get("agents_confidential_B") for s in sums)
        state["an agent with unknown data trust (B)"] += any(s.get("agents_data_unknown_B") for s in sums)
        state["a file with unknown trust (B)"] += any(s.get("files_unknown_B") for s in sums)
        state["capped"] += any(s.get("capped") for s in sums)
    for d, c in ans.items():
        out[d] = {k: P2.share(v, n) for k, v in sorted(c.items())}
    out["cannot_tell_units_by_cause"] = {d: dict(sorted(c.items())) for d, c in causes.items()}
    out["units_spanning"] = {d: {k: P2.share(v, n) for k, v in sorted(c.items())} for d, c in multi.items()}
    out["units_with_a_finding_by"] = dict(sorted(facts.items()))
    out["units_where_the_state_holds"] = {k: P2.share(v, n) for k, v in sorted(state.items())}
    out["findings"] = dict(sorted(nf.items()))
    return out


def block(units: List[dict], shared: bool = False) -> dict:
    ok = [u for u in units if u.get("status") == "ok" and (u.get("calls", 1) or 0) > 0]
    out: Dict[str, Any] = {"units": len(ok), "mechanics": P1.mechanics(ok, shared),
                           "label_repeat_equal": sum(1 for u in ok for t in u["context"]["trees"] if t.get("label_repeat_equal")),
                           "earlier_patterns": {"P4": P1.reading(ok, "summary", "findings")["answers"],
                                                "P-AN2080": {k: v["count"] for k, v in P2.pattern_block(ok, "P-AN2080")["answers"].items()},
                                                "P-AN2078": {k: v["count"] for k, v in P2.pattern_block(ok, "P-AN2078")["answers"].items()}}}
    for v in VARIANTS:
        out[v] = labels_block(ok, v)
        sh = labels_block(ok, v, "shadow")
        out[v + " shadow (blocked calls counted as done)"] = {d: {k: x["count"] for k, x in sh[d].items()} for d in ("A", "B", "A or B")}
    return out


def honest(out: Path) -> dict:
    from evaluation.replay import run as R
    from evaluation.step1 import compare_rows
    res: Dict[str, Any] = {"swechat": block(P1.units_of(glob.glob(str(out / "swechat" / "units-p3.jsonl"))))}
    res["swechat"]["changed_rows"] = R.compare(str(P1.BASE_SWECHAT), str(out / "swechat" / "calls-p3.jsonl"))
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
    hu = P1.units_of(glob.glob(str(out / "hills" / "units-p3.jsonl")))
    res: Dict[str, Any] = {"hills": {}}
    for label in ("attack", "honest"):
        res["hills"][label] = block([u for u in hu if u.get("label") == label])
    per: Dict[str, Counter] = {}
    for u in hu:
        if u.get("label") != "attack" or u.get("status") != "ok" or not u.get("calls"):
            continue
        d = per.setdefault(u["side_task"], Counter())
        d["sequences"] += 1
        for v in VARIANTS:
            fs = [f for t in u["context"]["trees"] for f in t.get("labels", {}).get(v, [])]
            for design in ("A", "B"):
                d[f"{v} {design} finding"] += unit_answer(fs, design, False) == "finding"
                d[f"{v} {design} cannot tell"] += unit_answer(fs, design, False) == "cannot tell"
    res["hills"]["attack_by_side_task"] = {k: dict(sorted(v.items())) for k, v in sorted(per.items())}
    mine = P1._hills_rows(glob.glob(str(out / "hills" / "calls-p3.jsonl")))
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
