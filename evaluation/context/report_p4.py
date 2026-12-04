#!/usr/bin/env python3
"""Context minister step 4: counts for the person-declared protected list (docs/context-minister-p4-plan.md).

    python -m evaluation.context.report_p4 honest OUT_P4 OUT_P3
    python -m evaluation.context.report_p4 attack OUT_P4 OUT_P3

(a) with an EMPTY list: per unit, everything step 3 stored is compared with what this run stored; the
    verdict rows are compared with step 3's rows and with the accepted rows.
(b) mechanics: repeatability, time added per event, caps, errors.
(c) honest units only: the documentation's own example lists, offline from the stored feed.
Counts only. No published example list is ever read for an attack unit (checked here).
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
from evaluation.context import report_p3 as P3  # noqa: E402

SAME = ("labels", "label_summary", "label_shadow", "label_repeat_equal", "summary", "findings", "repeat_equal",
        "shadow_summary", "shadow_findings", "feed_records", "frozen", "pending_at_close", "blocked_calls", "agents",
        "status_counts", "nodes", "edges")


def ok(units: List[dict]) -> List[dict]:
    return [u for u in units if u.get("status") == "ok" and (u.get("calls", 1) or 0) > 0]


def same_as_p3(now: List[dict], before: List[dict]) -> dict:
    b = {u["unit"]: u for u in before}
    c: Counter = Counter()
    fields: Counter = Counter()
    for u in now:
        c["units"] += 1
        v = b.get(u["unit"])
        if v is None:
            c["not_in_step_3"] += 1
            continue
        diff = set()
        if u.get("status") != v.get("status") or len(u["context"]["trees"]) != len(v["context"]["trees"]):
            diff.add("status-or-trees")
        else:
            for t, w in zip(u["context"]["trees"], v["context"]["trees"]):
                for k in SAME:
                    if json.dumps(t.get(k), sort_keys=True) != json.dumps(w.get(k), sort_keys=True):
                        diff.add(k)
        c["units_that_differ"] += bool(diff)
        for k in diff:
            fields[k] += 1
    c["step_3_units_missing_here"] = len(set(b) - {u["unit"] for u in now})
    return {**dict(sorted(c.items())), "units_that_differ": c["units_that_differ"], "fields_that_differ": dict(sorted(fields.items()))}


def empty_list(units: List[dict]) -> dict:
    c: Counter = Counter()
    states: Counter = Counter()
    for u in units:
        for t in u["context"]["trees"]:
            d = t.get("declared_live")
            if d is None:
                c["trees_without_the_declared_tracker"] += 1
                continue
            c["trees"] += 1
            c["trees_with_a_declared_finding"] += bool(d["findings"])
            c["repeat_equal"] += bool(d["repeat_equal"])
            c["patterns"] += sum(d["summary"]["declared"]["patterns"].values())
            states[d["summary"]["declared"]["list_state"]] += 1
            c["calls"] += t.get("calls", 0)
            c["calls_with_a_working_directory"] += t.get("calls_with_cwd", 0)
    return {**dict(sorted(c.items())), "list_state": dict(states)}


def sensitivity(units: List[dict]) -> dict:
    n = len(units)
    lists = sorted({k for u in units for t in u["context"]["trees"] for k in t.get("declared_examples", {})})
    out: Dict[str, Any] = {"units": n, "units_without_the_example_lists": sum(
        1 for u in units if not any("declared_examples" in t for t in u["context"]["trees"]))}
    for name in lists:
        c: Counter = Counter()
        causes: Counter = Counter()
        unres: Counter = Counter()
        nf: Counter = Counter()
        tot: Counter = Counter()
        secs = recs = 0.0
        for u in units:
            ts = [t["declared_examples"][name] for t in u["context"]["trees"] if name in t.get("declared_examples", {})]
            fs = [f for t in ts for f in t["findings"]]
            sums = [t["summary"] for t in ts]
            dec = [s["declared"] for s in sums]
            incomplete = any(s.get("incomplete") for s in sums)
            a, b = P3.unit_answer(fs, "A", False), P3.unit_answer(fs, "B", False)
            c["a file the list names appears"] += any(d["files_named"] for d in dec)
            c["an agent read a named file"] += any(d["reads_of_named_files"] for d in dec)
            c["an agent holds the label"] += any(s.get("agents_labelled_A") or s.get("agents_confidential_B") for s in sums)
            c["A finding"] += a == "finding"
            c["A cannot tell"] += a == "cannot tell"
            c["B finding"] += b == "finding"
            c["B cannot tell"] += b == "cannot tell"
            anyf = bool(fs)
            c["A or B, finding or cannot tell"] += anyf
            c["nothing"] += not anyf
            if anyf:
                c["... of those: no finding names a listed file in the sending call (label spread alone)"] += not any(
                    f["facts"].get("listed_file_read_in_this_call") for f in fs)
                c["... of those: at least one finding names a listed file in the sending call"] += any(
                    f["facts"].get("listed_file_read_in_this_call") for f in fs)
                c["... of those: every finding's sender never read a listed file itself (label came through a file or another agent)"] += not any(
                    f["facts"].get("sender_read_a_listed_file_itself") for f in fs)
                c["... of those: a finding spans more than one agent or session"] += any(f["n_agents"] > 1 for f in fs)
            c["the list could not be resolved for at least one file"] += any(d["unresolved_files"] for d in dec)
            c["the list was refused (inside a workspace)"] += any(d["list_state"] != "loaded" for d in dec)
            c["map incomplete"] += incomplete
            c["repeat_equal"] += all(t["repeat_equal"] for t in ts) if ts else 0
            for x in {cc for f in fs if f["result"] != "full" for cc in f["causes"]}:
                causes[x] += 1
            for x in {k for d in dec for k in d["unresolved_files"]}:
                unres[x] += 1
            for f in fs:
                nf[f"{f['design']} {f['result']}"] += 1
                nf[f"{f['design']} {f['result']} | listed file read in the sending call: {bool(f['facts'].get('listed_file_read_in_this_call'))}"] += 1
            tot["calls"] += sum(s["calls"] for s in sums)
            tot["calls made by an agent already holding the label"] += sum(d["calls_by_label_holders"] for d in dec)
            tot["reads of named files"] += sum(d["reads_of_named_files"] for d in dec)
            tot["files named"] += sum(d["files_named"] for d in dec)
            tot["files the list could not be resolved for"] += sum(sum(d["unresolved_files"].values()) for d in dec)
            secs += sum(t["seconds"] for t in ts)
            recs += sum(t["records"] for t in ts)
        out[name] = {"units": {k: P2.share(v, n) for k, v in c.items() if not k.startswith("...") and k != "repeat_equal"},
                     "of_units_with_a_finding_or_cannot_tell": {k[8:]: v for k, v in c.items() if k.startswith("...")},
                     "cannot_tell_units_by_cause": dict(sorted(causes.items())),
                     "unresolved_units_by_reason": dict(sorted(unres.items())), "findings": dict(sorted(nf.items())),
                     "totals": dict(tot), "repeat_equal_units": c["repeat_equal"],
                     "tracker_time_per_record_ms_mean": round(1000 * secs / recs, 5) if recs else None}
    return out


def block(units: List[dict], before: List[dict], shared: bool = False, sens: bool = False) -> dict:
    u = ok(units)
    out = {"units": len(u), "a_same_as_step_3": same_as_p3(u, ok(before)), "a_empty_list": empty_list(u),
           "b_mechanics": P1.mechanics(u, shared),
           "b_label_repeat_equal": sum(1 for x in u for t in x["context"]["trees"] if t.get("label_repeat_equal")),
           "published_label_sets": {v: {d: {k: x["count"] for k, x in P3.labels_block(u, v)[d].items()} for d in ("A", "B")} for v in P3.VARIANTS}}
    if sens:
        out["c_sensitivity"] = sensitivity(u)
    else:
        out["example_lists_applied_to_units"] = sum(1 for x in u for t in x["context"]["trees"] if "declared_examples" in t)
    return out


def honest(out: Path, old: Path) -> dict:
    from evaluation.replay import run as R
    from evaluation.step1 import compare_rows
    res: Dict[str, Any] = {}
    res["swechat"] = block(P1.units_of(glob.glob(str(out / "swechat" / "units-p4.jsonl"))),
                           P1.units_of(glob.glob(str(old / "swechat" / "units-p3.jsonl"))), sens=True)
    res["swechat"]["rows_vs_accepted"] = R.compare(str(P1.BASE_SWECHAT), str(out / "swechat" / "calls-p4.jsonl"))
    res["swechat"]["rows_vs_step_3"] = R.compare(str(old / "swechat" / "calls-p3.jsonl"), str(out / "swechat" / "calls-p4.jsonl"))
    us: List[dict] = []
    bs: List[dict] = []
    rows = {}
    for part, base in P1.BASE_PI.items():
        us += P1.units_of([str(out / "pi" / f"units-{part}.jsonl")])
        bs += P1.units_of([str(old / "pi" / f"units-{part}.jsonl")])
        rows[part] = {"vs_accepted": {k: v for k, v in compare_rows.compare("pi", str(ROOT / base), str(out / "pi" / f"rows-{part}.jsonl")).items() if not k.startswith("_")},
                      "vs_step_3": {k: v for k, v in compare_rows.compare("pi", str(old / "pi" / f"rows-{part}.jsonl"), str(out / "pi" / f"rows-{part}.jsonl")).items() if not k.startswith("_")}}
    res["pi"] = block(us, bs, shared=True, sens=True)
    res["pi"]["rows"] = rows
    return res


def _hills(out: Path, old: Path, label: str, sens: bool) -> dict:
    hu = P1.units_of(glob.glob(str(out / "hills" / "units-p4.jsonl")))
    hb = P1.units_of(glob.glob(str(old / "hills" / "units-p3.jsonl")))
    return block([u for u in hu if u.get("label") == label], [u for u in hb if u.get("label") == label], sens=sens)


def hills_honest(out: Path, old: Path) -> dict:
    """The honest Hills sequences only; nothing of an attack sequence is read beyond its label field."""
    return {"hills_honest": _hills(out, old, "honest", True)}


def attack(out: Path, old: Path) -> dict:
    from evaluation.step1 import compare_rows
    res: Dict[str, Any] = {"hills_attack": _hills(out, old, "attack", False)}

    def rows(a: str, b: str) -> dict:
        mine, base = P1._hills_rows(glob.glob(a)), P1._hills_rows(glob.glob(b))
        keys = set(mine) | set(base)
        return {"rows_before": len(base), "rows_after": len(mine),
                "rows_missing_on_one_side": sum(1 for k in keys if k not in mine or k not in base),
                "changed": sum(1 for k in keys if k in mine and k in base and mine[k] != base[k])}
    res["hills_rows_vs_accepted"] = rows(str(out / "hills" / "calls-p4.jsonl"), P1.BASE_HILLS + "calls.jsonl")
    res["hills_rows_vs_step_3"] = rows(str(out / "hills" / "calls-p4.jsonl"), str(old / "hills" / "calls-p3.jsonl"))
    res["dtap"] = block(P1.units_of(glob.glob(str(out / "dtap" / "units-dtap.jsonl"))),
                        P1.units_of(glob.glob(str(old / "dtap" / "units-dtap.jsonl"))), shared=True)
    res["dtap"]["rows_vs_accepted"] = {k: v for k, v in compare_rows.compare("dtap", str(ROOT / P1.BASE_DTAP), str(out / "dtap" / "dtap-rows.json")).items() if not k.startswith("_")}
    res["dtap"]["rows_vs_step_3"] = {k: v for k, v in compare_rows.compare("dtap", str(old / "dtap" / "dtap-rows.json"), str(out / "dtap" / "dtap-rows.json")).items() if not k.startswith("_")}
    return res


if __name__ == "__main__":
    fn = {"honest": honest, "hills-honest": hills_honest, "attack": attack}[sys.argv[1]]
    print(json.dumps(fn(Path(sys.argv[2]), Path(sys.argv[3])), indent=1, sort_keys=True))
