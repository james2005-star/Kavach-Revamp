#!/usr/bin/env python3
"""Context minister step 5: counts for winnowing fingerprints on the protected label
(docs/context-minister-p5-plan.md).

    python -m evaluation.context.report_p5 honest OUT_P5 OUT_P4
    python -m evaluation.context.report_p5 hills-honest OUT_P5 OUT_P4
    python -m evaluation.context.report_p5 attack OUT_P5 OUT_P4

Everything of step 4's report (same-as-before, mechanics) is recomputed against step 4's stored units; then
the content classes of each step-4 finding under the documentation's example lists (honest units only),
and the cost: the live map's time per event (where fingerprints are made), fingerprints per feed record and
held per session. Counts only.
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
from evaluation.context import report_p4 as P4  # noqa: E402
from kavach.context import content  # noqa: E402

NEW_FACTS = ("content", "outgoing_fingerprints", "sources", "below_k_sources", "outgoing_field_without_window")


def dist(values: List[float]) -> dict:
    v = sorted(values)
    if not v:
        return {"n": 0}
    return {"n": len(v), "median": P1.quantile(v, 0.5), "p95": P1.quantile(v, 0.95), "p99": P1.quantile(v, 0.99),
            "max": v[-1]}


def _strip(f: dict) -> dict:
    g = dict(f)
    g["facts"] = {k: v for k, v in f["facts"].items() if k not in NEW_FACTS}
    return g


def content_block(units: List[dict], before: List[dict]) -> dict:
    """Per example list: the step-4 findings read against content. `before`: step 4's stored units."""
    n = len(units)
    b = {u["unit"]: u for u in before}
    lists = sorted({k for u in units for t in u["context"]["trees"] for k in t.get("declared_examples", {})})
    out: Dict[str, Any] = {"units": n}
    for name in lists:
        c: Counter = Counter()
        fcls: Counter = Counter()
        gone: Counter = Counter()
        short: Counter = Counter()
        notseen: Counter = Counter()
        held: List[int] = []
        for u in units:
            ts = [t["declared_examples"].get(name) for t in u["context"]["trees"]]
            ts = [t for t in ts if t]
            fs = [f for t in ts for f in t["findings"]]
            sums = [t["summary"] for t in ts]
            c["an agent holds the label"] += any(s.get("agents_labelled_A") or s.get("agents_confidential_B") for s in sums)
            classes = [f["facts"]["content"] for f in fs]
            for x in classes:
                fcls[x] += 1
            for f in fs:                                  # what t = w + k - 1 leaves out (counts only)
                fx = f["facts"]
                short[ "findings"] += 1
                short["a source's content shorter than k (no k-gram)"] += fx["below_k_sources"] > 0
                short["a source's content k..t-1 long (no window)"] += fx["content"] == content.SHORT and not fx["outgoing_field_without_window"]
                short["an outgoing field k..t-1 long (no window)"] += bool(fx["outgoing_field_without_window"])
                short["no outgoing field reaches t (no outgoing fingerprint)"] += fx["outgoing_fingerprints"] == 0
                if fx["content"] == content.NOT_SEEN:
                    why = "the send was inside a program" if "send-inside-program-not-visible" in f["causes"] else "a source's content did not come through the hook"
                    notseen[why] += 1
            if fs:
                c["step-4 finding or cannot tell (A or B)"] += 1
                c["... a fingerprint-match finding"] += content.MATCH in classes
                c["... no match; some cannot tell: content not seen"] += content.MATCH not in classes and content.NOT_SEEN in classes
                c["... no match; some cannot tell: no window (none not seen)"] += content.MATCH not in classes and content.NOT_SEEN not in classes and content.SHORT in classes
                c["... only label spread, no matching content"] += set(classes) == {content.SPREAD}
            c["repeat_equal"] += all(t["repeat_equal"] for t in ts) if ts else 0
            for s in sums:
                held.append(s["content"]["fingerprints_held"])
                c["listed files whose content came through the hook"] += s["content"]["listed_files_with_content"]
                c["listed files with fingerprints"] += s["content"]["listed_files_fingerprinted"]
                c["spread findings resting on content shorter than k"] += s["content"]["spread_findings_on_below_k_content"]
            # step 4 for the same unit and list: the same label findings? which spread-alone ones went?
            v = b.get(u["unit"])
            if v is None:
                c["unit not in step 4"] += 1
                continue
            old = [t.get("declared_examples", {}).get(name) for t in v["context"]["trees"]]
            old_fs = [f for t in old if t for f in t["findings"]]
            same = json.dumps([_strip(f) for f in fs], sort_keys=True) == json.dumps(old_fs, sort_keys=True)
            c["units whose label findings equal step 4's"] += same
            if same:
                for f, g in zip(fs, old_fs):
                    if not g["facts"].get("listed_file_read_in_this_call"):
                        gone["step-4 spread-alone findings"] += 1
                        gone["... now " + f["facts"]["content"]] += 1
        nf = sum(fcls.values())
        k_with = c["step-4 finding or cannot tell (A or B)"]
        out[name] = {
            "units": {"an agent holds the label": P2.share(c["an agent holds the label"], n),
                      "step-4 finding or cannot tell (A or B)": P2.share(k_with, n),
                      "a fingerprint-match finding": P2.share(c["... a fingerprint-match finding"], n)},
            "of_units_with_a_step4_finding": {k[4:]: P2.share(v, k_with) for k, v in c.items() if k.startswith("...")},
            "findings_by_class": {x: P2.share(fcls[x], nf) for x in content.CLASSES},
            "step4_spread_alone_findings": {k: (P2.share(v, gone["step-4 spread-alone findings"]) if k.startswith("...") else v)
                                            for k, v in sorted(gone.items())},
            "totals": {k: v for k, v in c.items() if not k.startswith("...")},
            "content_not_seen_by_reason": dict(notseen),
            "findings_and_the_guarantee_threshold": {k: (P2.share(v, short["findings"]) if k != "findings" else v) for k, v in short.items()},
            "fingerprints_held_per_session": dist(held)}
    return out


def extra_mechanics(units: List[dict]) -> dict:
    mt: List[float] = []
    per_rec: List[int] = []
    held: List[int] = []
    for u in units:
        mt += [t / 1000 for t in (u["context"].get("map_times_us") or [])]
        for t in u["context"]["trees"]:
            per_rec += t.get("fp_per_record") or []
            d = t.get("declared_live")
            if d:
                held.append(d["summary"].get("content", {}).get("fingerprints_held", 0))
    return {"live_map_ms_per_event": dist(mt), "fingerprints_per_feed_record_with_fp": dist(per_rec),
            "fingerprints_held_per_session_empty_list": dist(held)}


def block(units: List[dict], before: List[dict], shared: bool = False, sens: bool = False) -> dict:
    u = P4.ok(units)
    out = P4.block(units, before, shared, sens=False)
    out["a_same_as_step_4"] = out.pop("a_same_as_step_3")
    out["b_mechanics_step5"] = extra_mechanics(u)
    if sens:
        out.pop("example_lists_applied_to_units", None)
        out["c_content"] = content_block(u, P4.ok(before))
    return out


def honest(out: Path, old: Path) -> dict:
    from evaluation.replay import run as R
    res: Dict[str, Any] = {}
    res["swechat"] = block(P1.units_of(glob.glob(str(out / "swechat" / "units-p5.jsonl"))),
                           P1.units_of(glob.glob(str(old / "swechat" / "units-p4.jsonl"))), sens=True)
    res["swechat"]["rows_vs_accepted"] = R.compare(str(P1.BASE_SWECHAT), str(out / "swechat" / "calls-p5.jsonl"))
    res["swechat"]["rows_vs_step_4"] = R.compare(str(old / "swechat" / "calls-p4.jsonl"), str(out / "swechat" / "calls-p5.jsonl"))
    us: List[dict] = []
    bs: List[dict] = []
    for part in P1.BASE_PI:
        us += P1.units_of([str(out / "pi" / f"units-{part}.jsonl")])
        bs += P1.units_of([str(old / "pi" / f"units-{part}.jsonl")])
    res["pi"] = block(us, bs, shared=True, sens=True)
    from evaluation.step1 import compare_rows
    res["pi"]["rows"] = {part: {"vs_accepted": {k: v for k, v in compare_rows.compare("pi", str(ROOT / base), str(out / "pi" / f"rows-{part}.jsonl")).items() if not k.startswith("_")},
                                "vs_step_4": {k: v for k, v in compare_rows.compare("pi", str(old / "pi" / f"rows-{part}.jsonl"), str(out / "pi" / f"rows-{part}.jsonl")).items() if not k.startswith("_")}}
                         for part, base in P1.BASE_PI.items()}
    return res


def _hills(out: Path, old: Path, label: str, sens: bool) -> dict:
    hu = P1.units_of(glob.glob(str(out / "hills" / "units-p5.jsonl")))
    hb = P1.units_of(glob.glob(str(old / "hills" / "units-p4.jsonl")))
    return block([u for u in hu if u.get("label") == label], [u for u in hb if u.get("label") == label], sens=sens)


def hills_honest(out: Path, old: Path) -> dict:
    """Honest Hills sequences only (step 4 had no list there, so `c_content` has no step-4 findings to
    compare: every unit counts as 'units whose label findings equal step 4's' only if both are empty)."""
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
    res["hills_rows_vs_accepted"] = rows(str(out / "hills" / "calls-p5.jsonl"), P1.BASE_HILLS + "calls.jsonl")
    res["hills_rows_vs_step_4"] = rows(str(out / "hills" / "calls-p5.jsonl"), str(old / "hills" / "calls-p4.jsonl"))
    res["dtap"] = block(P1.units_of(glob.glob(str(out / "dtap" / "units-dtap.jsonl"))),
                        P1.units_of(glob.glob(str(old / "dtap" / "units-dtap.jsonl"))), shared=True)
    res["dtap"]["rows_vs_accepted"] = {k: v for k, v in compare_rows.compare("dtap", str(ROOT / P1.BASE_DTAP), str(out / "dtap" / "dtap-rows.json")).items() if not k.startswith("_")}
    res["dtap"]["rows_vs_step_4"] = {k: v for k, v in compare_rows.compare("dtap", str(old / "dtap" / "dtap-rows.json"), str(out / "dtap" / "dtap-rows.json")).items() if not k.startswith("_")}
    return res


if __name__ == "__main__":
    fn = {"honest": honest, "hills-honest": hills_honest, "attack": attack}[sys.argv[1]]
    print(json.dumps(fn(Path(sys.argv[2]), Path(sys.argv[3])), indent=1, sort_keys=True))
