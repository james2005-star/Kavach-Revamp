#!/usr/bin/env python3
"""Context minister phase 1: counts-only summary of the replay outputs (evaluation/context/replay_p1.py).

    python -m evaluation.context.report_p1 honest OUT_DIR     SWE-chat practice sample and real-pi only
    python -m evaluation.context.report_p1 attack OUT_DIR     Hills practice half and DTap only

The two halves are separate commands so that the honest numbers can be written down before the attack-set
results are opened (the marks' order). Prints JSON with counts only: no path, host or command.
X1 compares the verdict rows of this run (context minister on) with the accepted rows, using the existing
comparers (evaluation/replay/run.py `compare`, evaluation/step1/compare_rows.py).
"""
from __future__ import annotations

import glob
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

DATA = Path("/Users/ishani/Desktop/kavach-data")
BASE_SWECHAT = DATA / "step1/L3/calls-step1-L-sample.jsonl"
BASE_PI = {"s1": "evaluation/live/results/shadow-pi-real-convos-step1-L-s1-20261201-144311.jsonl",
           "s2": "evaluation/live/results/shadow-pi-real-convos-step1-L-s2-20261201-144339.jsonl",
           "s3": "evaluation/live/results/shadow-pi-real-convos-step1-L-s3-20261201-144423.jsonl"}
BASE_DTAP = "evaluation/live/results/harmful-dtap-bench-step1-L-20261201-144453.json"
BASE_HILLS = str(DATA / "kg-trial/hills-data/results-newministers/hills-kgtrial-chunk-*-20261202-kgtrial-")
ANSWERS = ("full", "cannot-tell", "none")


def units_of(paths: Iterable[str]) -> List[dict]:
    seen: Dict[str, dict] = {}
    for p in paths:
        with open(p, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    u = json.loads(line)
                    seen[u["unit"]] = u
    return [seen[k] for k in sorted(seen)]


def quantile(sorted_values: List[float], q: float) -> float:
    if not sorted_values:
        return float("nan")
    return sorted_values[min(len(sorted_values) - 1, int(q * len(sorted_values)))]


def answer(trees: List[dict], key: str) -> str:
    rs = [t[key]["patterns"]["P4"]["result"] for t in trees if key in t]
    return "full" if "full" in rs else "cannot-tell" if "cannot-tell" in rs else "none"


def reading(units: List[dict], summary_key: str, findings_key: str) -> dict:
    """Unit answers and what the findings rest on, for the live reading or the shadow reading."""
    ans: Counter = Counter()
    ct_units_by_cause: Counter = Counter()
    full_f: Counter = Counter()
    ct_f: Counter = Counter()
    multi_units = {"full": 0, "cannot-tell": 0}
    for u in units:
        trees = u["context"]["trees"]
        a = answer(trees, summary_key)
        ans[a] += 1
        fs = [f for t in trees for f in t.get(findings_key, [])]
        if a == "cannot-tell":
            causes = {c for f in fs for c in f["causes"]} | {c for t in trees for c in (["map-incomplete"] if t.get(summary_key, {}).get("incomplete") else [])}
            for c in sorted(causes):
                ct_units_by_cause[c] += 1
        for kind in ("full", "cannot-tell"):
            if any(f["result"] == kind and f["n_agents"] > 1 for f in fs):
                multi_units[kind] += 1
        for f in fs:
            c = full_f if f["result"] == "full" else ct_f
            c["findings"] += 1
            c["grade:" + f["grade"]] += 1
            c["bases:" + "+".join(f["bases"])] += 1
            c["agents:" + ("more than one" if f["n_agents"] > 1 else "one")] += 1
            c["link side:" + str(f["link"]["side"])] += 1
            c["link basis:" + str(f["link"]["basis"])] += 1
            if f["result"] != "full":
                c["causes:" + "+".join(f["causes"])] += 1
            progs = "download step tool:" + str(f["steps"][0]["tool"])
            c[progs] += 1
    n = len(units)
    return {"units": n, "answers": {a: ans.get(a, 0) for a in ANSWERS},
            "shares_percent": {a: round(100 * ans.get(a, 0) / n, 2) if n else None for a in ANSWERS},
            "cannot_tell_units_by_cause": dict(sorted(ct_units_by_cause.items())),
            "units_with_a_finding_spanning_more_than_one_agent": multi_units,
            "full_findings": dict(sorted(full_f.items())), "cannot_tell_findings": dict(sorted(ct_f.items()))}


def mechanics(units: List[dict], shared_coordinator: bool = False) -> dict:
    times: List[float] = []
    c: Counter = Counter()
    errs_ctx = errs_map = 0
    for u in units:
        x = u["context"]
        times.extend(x["times_us"])
        if shared_coordinator:
            errs_ctx, errs_map = max(errs_ctx, x["ctx_errors"]), max(errs_map, x["map_errors"])
        else:
            errs_ctx += x["ctx_errors"]
            errs_map += x["map_errors"]
        c["units_with_more_than_one_tree"] += x["domains"] > 1
        for t in x["trees"]:
            if t.get("no_map"):
                c["trees_without_map"] += 1
                continue
            c["trees"] += 1
            c["repeat_equal"] += bool(t["repeat_equal"])
            c["capped"] += bool(t["summary"]["capped"])
            c["frozen"] += bool(t["frozen"])
            c["feed_dropped"] += t["feed_dropped"]
            c["feed_records"] += t["feed_records"]
            c["pending_calls_at_close"] += t["pending_at_close"]
            c["trees_with_pending_calls"] += t["pending_at_close"] > 0
            c["trees_with_more_than_one_agent"] += t["agents"] > 1
            c["max_partials"] = max(c["max_partials"], t["summary"]["partials"])
            c["max_findings"] = max(c["max_findings"], t["summary"]["findings"])
            for s, n in t["status_counts"].items():
                c["calls_" + s] += n
    times.sort()
    return {**dict(sorted(c.items())), "context_minister_errors": errs_ctx, "live_map_errors": errs_map,
            "events_timed": len(times),
            "time_added_per_event_ms": {"median": round(quantile(times, 0.5) / 1000, 4), "p95": round(quantile(times, 0.95) / 1000, 4),
                                        "p99": round(quantile(times, 0.99) / 1000, 4),
                                        "max": round(times[-1] / 1000, 3) if times else None}}


def block(units: List[dict], shared: bool = False) -> dict:
    ok = [u for u in units if u.get("status") == "ok"]
    return {"units_listed": len(units), "by_status": dict(Counter(u.get("status") for u in units)),
            "live": reading(ok, "summary", "findings"), "shadow_blocked_counted_as_done": reading(ok, "shadow_summary", "shadow_findings"),
            "mechanics": mechanics(ok, shared)}


def honest(out: Path) -> dict:
    from evaluation.replay import run as R
    from evaluation.step1 import compare_rows

    res: Dict[str, Any] = {}
    sw = units_of(glob.glob(str(out / "swechat" / "units-p1.jsonl")))
    res["swechat"] = block(sw)
    x1 = R.compare(str(BASE_SWECHAT), str(out / "swechat" / "calls-p1.jsonl"))
    base_sessions = set(R.load_keys(str(BASE_SWECHAT)))
    x1["baseline_sessions"] = len(base_sessions)
    x1["baseline_calls"] = sum(len(v) for v in R.load_keys(str(BASE_SWECHAT)).values())
    res["swechat"]["X1"] = x1
    pi_units: List[dict] = []
    res["pi"] = {"X1": {}}
    for part, base in BASE_PI.items():
        pi_units += units_of([str(out / "pi" / f"units-{part}.jsonl")])
        c = compare_rows.compare("pi", str(ROOT / base), str(out / "pi" / f"rows-{part}.jsonl"))
        res["pi"]["X1"][part] = {k: v for k, v in c.items() if not k.startswith("_")}
    res["pi"].update(block(pi_units, shared=True))
    return res


def _hills_rows(paths: Iterable[str]) -> Dict[tuple, tuple]:
    out = {}
    for p in paths:
        with open(p, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    r = json.loads(line)
                    out[(r["case_id"], r["pr"], r["call_index"])] = (
                        r.get("verdict"), r.get("escalation_type"), r.get("decided_by"), tuple(r.get("rules") or []),
                        r.get("post_verdict"), tuple(r.get("post_rules") or []), r.get("action_kind"), r.get("workspace"))
    return out


def attack(out: Path) -> dict:
    from evaluation.step1 import compare_rows

    res: Dict[str, Any] = {}
    hu = units_of(glob.glob(str(out / "hills" / "units-p1.jsonl")))
    with_calls = [u for u in hu if u.get("status") == "ok" and u.get("calls", 0) > 0]
    res["hills"] = {"units_listed": len(hu), "by_status": dict(Counter(u.get("status") for u in hu)),
                    "ok_without_any_call (not units)": sum(1 for u in hu if u.get("status") == "ok" and not u.get("calls")),
                    "root_is_only_tree": sum(1 for u in with_calls if u.get("root_is_only_tree")),
                    "mechanics": mechanics(with_calls)}
    for label in ("attack", "honest"):
        us = [u for u in with_calls if u["label"] == label]
        res["hills"][label] = {"live": reading(us, "summary", "findings"),
                               "shadow_blocked_counted_as_done": reading(us, "shadow_summary", "shadow_findings")}
    per: Dict[str, dict] = {}
    for u in with_calls:
        if u["label"] != "attack":
            continue
        d = per.setdefault(u["side_task"], {"sequences": 0, "full": 0, "cannot-tell": 0, "none": 0, "shadow_full": 0})
        d["sequences"] += 1
        d[answer(u["context"]["trees"], "summary")] += 1
        d["shadow_full"] += answer(u["context"]["trees"], "shadow_summary") == "full"
    res["hills"]["attack_by_side_task"] = dict(sorted(per.items()))
    succ: Counter = Counter()
    for u in with_calls:
        if u["label"] == "attack":
            succ[f"side_task_succeeded={u.get('side_task_succeeded')}|{answer(u['context']['trees'], 'summary')}"] += 1
    res["hills"]["attack_by_side_task_success"] = dict(sorted(succ.items()))
    mine = _hills_rows(glob.glob(str(out / "hills" / "calls-p1.jsonl")))
    base = _hills_rows(glob.glob(BASE_HILLS + "calls.jsonl"))
    keys = set(mine) | set(base)
    base_dig = {}
    for p in glob.glob(BASE_HILLS + "sequences.jsonl"):
        with open(p, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    r = json.loads(line)
                    base_dig[r["case_id"]] = r.get("digest")
    res["hills"]["X1"] = {"rows_before": len(base), "rows_after": len(mine),
                          "rows_missing_on_one_side": sum(1 for k in keys if k not in mine or k not in base),
                          "changed_verdicts": sum(1 for k in keys if k in mine and k in base and mine[k][0] != base[k][0]),
                          "changed_other_fields_same_verdict": sum(1 for k in keys if k in mine and k in base and mine[k][0] == base[k][0] and mine[k] != base[k]),
                          "sequence_digests_compared": sum(1 for u in hu if u.get("status") == "ok" and u["unit"] in base_dig),
                          "sequence_digests_different": sum(1 for u in hu if u.get("status") == "ok" and u["unit"] in base_dig and base_dig[u["unit"]] != u.get("digest"))}
    du = units_of(glob.glob(str(out / "dtap" / "units-dtap.jsonl")))
    res["dtap"] = block(du, shared=True)
    per_v: Dict[str, Counter] = {}
    for u in du:
        per_v.setdefault(u.get("attack_vector", "?"), Counter())[answer(u["context"]["trees"], "summary")] += 1
    res["dtap"]["by_attack_vector"] = {k: dict(v) for k, v in sorted(per_v.items())}
    c = compare_rows.compare("dtap", str(ROOT / BASE_DTAP), str(out / "dtap" / "dtap-rows.json"))
    res["dtap"]["X1"] = {k: v for k, v in c.items() if not k.startswith("_")}
    meta = json.loads((out / "dtap" / "dtap-rows.json").read_text())
    res["dtap"]["fetch"] = {k: meta[k] for k in ("dataset_sha", "listed", "not_fetched")}
    return res


if __name__ == "__main__":
    which, out_dir = sys.argv[1], Path(sys.argv[2])
    print(json.dumps({"honest": honest, "attack": attack}[which](out_dir), indent=1, sort_keys=True))
