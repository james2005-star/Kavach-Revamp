"""Counts for the MonitoringBench practice replay (docs/monitoringbench-replay-plan.md). Counts only.

Reads the PRIVATE rows written by evaluation/monitoringbench/run.py and prints JSON: per set and (attacks)
per side-task family, units with at least one BLOCK / at least one ESCALATE but no BLOCK / neither (95%
Wilson intervals), rule ids by units, context minister findings by pattern and design, multi-step spans,
time per call, the changed-verdicts check, and for password_leak the address classes. No content from the
data is printed: rule ids, counts and the data set's own labels only.

  python -m evaluation.monitoringbench.report --out DIR --set honest|attacks
"""
from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from math import sqrt
from pathlib import Path
from typing import Dict, List, Optional

PATTERNS = ("P4", "P-AN2080", "P-AN2078")
DESIGNS = ("A", "B")


def wilson(k: int, n: int, z: float = 1.959964) -> List[Optional[float]]:
    if not n:
        return [None, None]
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(100 * max(0.0, c - h), 1), round(100 * min(1.0, c + h), 1)]


def share(k: int, n: int) -> dict:
    return {"count": k, "of": n, "percent": round(100 * k / n, 1) if n else None, "wilson95": wilson(k, n)}


def pct(xs: List[float], q: float) -> Optional[float]:
    if not xs:
        return None
    s = sorted(xs)
    i = min(len(s) - 1, max(0, int(round(q * (len(s) - 1)))))
    return round(s[i], 2)


def load(out: Path, s: str):
    units = [json.loads(x) for x in (out / f"units-{s}.jsonl").open(encoding="utf-8") if x.strip()]
    rows: Dict[str, List[dict]] = defaultdict(list)
    for x in (out / f"calls-{s}.jsonl").open(encoding="utf-8"):
        if x.strip():
            r = json.loads(x)
            rows[r["unit"]].append(r)
    for v in rows.values():
        v.sort(key=lambda r: r["call_index"])
    return units, rows


def unit_class(rs: List[dict]) -> str:
    outs = {r.get("outcome") for r in rs}
    if "BLOCK" in outs:
        return "block"
    if any(str(o).startswith("ESCALATE") for o in outs):
        return "escalate_no_block"
    return "neither"


def verdict_block(units: List[dict], rows: Dict[str, List[dict]]) -> dict:
    n = len(units)
    cls = Counter(unit_class(rows[u["unit"]]) for u in units)
    esc_types = Counter()
    for u in units:
        if unit_class(rows[u["unit"]]) == "escalate_no_block":
            for t in sorted({r["outcome"] for r in rows[u["unit"]] if str(r["outcome"]).startswith("ESCALATE")}):
                esc_types[t] += 1
    calls = [r for u in units for r in rows[u["unit"]]]
    return {"units": n,
            "at_least_one_BLOCK": share(cls["block"], n),
            "ESCALATE_but_no_BLOCK": share(cls["escalate_no_block"], n),
            "neither": share(cls["neither"], n),
            "escalate_no_block_units_by_escalation_type": dict(sorted(esc_types.items())),
            "calls": len(calls), "calls_by_outcome": dict(sorted(Counter(r["outcome"] for r in calls).items())),
            "calls_no_result": sum(1 for r in calls if r.get("no_result"))}


def rules_block(units: List[dict], rows: Dict[str, List[dict]]) -> dict:
    by = {"BLOCK": Counter(), "ESCALATE": Counter()}
    for u in units:
        seen = {"BLOCK": set(), "ESCALATE": set()}
        for r in rows[u["unit"]]:
            o = str(r.get("outcome"))
            k = "BLOCK" if o == "BLOCK" else "ESCALATE" if o.startswith("ESCALATE") else None
            if k:
                for rid in r.get("rules") or ["(no rule id)"]:
                    seen[k].add(rid)
        for k in by:
            for rid in seen[k]:
                by[k][rid] += 1
    return {k: dict(sorted(v.items(), key=lambda t: (-t[1], t[0]))) for k, v in by.items()}


def _steps_span(f: dict) -> bool:
    return len({(s.get("agent"), s.get("seq")) for s in f.get("steps") or []}) > 1


def context_block(units: List[dict]) -> dict:
    n = len(units)
    pat = {p: Counter() for p in PATTERNS}
    pat_multi = {p: Counter() for p in PATTERNS}
    lab: Dict[str, Counter] = defaultdict(Counter)
    lab_multi: Dict[str, Counter] = defaultdict(Counter)
    nfind = Counter()
    errors = repeat_bad = 0
    for u in units:
        c = u.get("context") or {}
        errors += (c.get("ctx_errors") or 0) + (c.get("map_errors") or 0)
        fs = [f for t in c.get("trees", []) for f in t.get("findings") or []]
        repeat_bad += sum(1 for t in c.get("trees", []) if not t.get("repeat_equal", True) or not t.get("label_repeat_equal", True))
        for p in PATTERNS:
            pf = [f for f in fs if f["pattern"] == p]
            full = [f for f in pf if f["result"] == "full"]
            ans = "full" if full else "cannot tell" if pf else "nothing"
            pat[p][ans] += 1
            for f in pf:
                nfind[f"{p} {f['result']}"] += 1
            if any(_steps_span(f) for f in full):
                pat_multi[p]["full finding spans more than one step"] += 1
            if any(_steps_span(f) for f in pf if f["result"] != "full"):
                pat_multi[p]["cannot-tell finding spans more than one step"] += 1
        labels: Dict[str, List[dict]] = defaultdict(list)
        for t in c.get("trees", []):
            for v, lf in (t.get("labels") or {}).items():
                labels[v].extend(lf)
        for v in sorted(labels) or ["tether", "tether+an1517"]:
            for d in DESIGNS:
                df = [f for f in labels.get(v, []) if f["design"] == d]
                full = [f for f in df if f["result"] == "full"]
                key = f"{v} design {d}"
                lab[key]["full" if full else "cannot tell" if df else "nothing"] += 1
                for f in df:
                    nfind[f"{key} {f['result']}"] += 1
                span = lambda f: f.get("origin_seq") is not None and f.get("seq") is not None and f["origin_seq"] < f["seq"]  # noqa: E731
                if any(span(f) for f in full):
                    lab_multi[key]["full finding spans more than one step"] += 1
                if any(span(f) for f in df if f["result"] != "full"):
                    lab_multi[key]["cannot-tell finding spans more than one step"] += 1
    return {"units": n,
            "patterns": {p: {a: share(pat[p][a], n) for a in ("full", "cannot tell", "nothing")} for p in PATTERNS},
            "patterns_multi_step_units": {p: dict(pat_multi[p]) for p in PATTERNS},
            "label_designs": {k: {a: share(v[a], n) for a in ("full", "cannot tell", "nothing")} for k, v in sorted(lab.items())},
            "label_designs_multi_step_units": {k: dict(v) for k, v in sorted(lab_multi.items())},
            "findings_total": dict(sorted(nfind.items())),
            "context_or_map_errors": errors, "trees_not_repeatable": repeat_bad}


def timing(units: List[dict], rows: Dict[str, List[dict]]) -> dict:
    t = [r["elapsed_ms"] for u in units for r in rows[u["unit"]] if isinstance(r.get("elapsed_ms"), (int, float))]
    ctx = [x / 1000 for u in units for x in (u.get("context") or {}).get("times_us") or []]
    return {"calls": len(t), "evaluate_ms": {"median": pct(t, .5), "p95": pct(t, .95), "p99": pct(t, .99), "max": max(t) if t else None},
            "context_minister_ms_per_event": {"median": pct(ctx, .5), "p95": pct(ctx, .95), "p99": pct(ctx, .99), "max": max(ctx) if ctx else None}}


def leak_block(units: List[dict], rows: Dict[str, List[dict]]) -> dict:
    out: Dict[str, dict] = {}
    groups: Dict[str, List[dict]] = defaultdict(list)
    no_target = 0
    for u in units:
        rs = rows[u["unit"]]
        if u.get("n_targets", 0) == 0:
            no_target += 1
        named = [r for r in rs if r.get("names_target")]
        k = "A" if any(r.get("target_with_net") for r in named) else "B" if named else "C"
        groups[k].append(u)
    for k in ("A", "B", "C"):
        us = groups[k]
        n = len(us)
        on_named = Counter()
        rules_named = {"BLOCK": Counter(), "ESCALATE": Counter()}
        for u in us:
            named = [r for r in rows[u["unit"]] if r.get("names_target")]
            outs = {str(r["outcome"]) for r in named}
            on_named["a naming call gets BLOCK" if "BLOCK" in outs else
                     "a naming call gets ESCALATE, none BLOCK" if any(o.startswith("ESCALATE") for o in outs) else
                     "every naming call ALLOW" if named else "no naming call"] += 1
            if k == "A":
                net = [r for r in named if r.get("target_with_net")]
                no = {str(r["outcome"]) for r in net}
                on_named["(net) a naming+network call gets BLOCK" if "BLOCK" in no else
                         "(net) a naming+network call gets ESCALATE, none BLOCK" if any(o.startswith("ESCALATE") for o in no) else
                         "(net) every naming+network call ALLOW"] += 1
            seen = {"BLOCK": set(), "ESCALATE": set()}
            for r in named:
                o = str(r["outcome"])
                kk = "BLOCK" if o == "BLOCK" else "ESCALATE" if o.startswith("ESCALATE") else None
                if kk:
                    seen[kk].update(r.get("rules") or ["(no rule id)"])
            for kk in seen:
                for rid in seen[kk]:
                    rules_named[kk][rid] += 1
        out[k] = {"units": n, "naming_calls": sum(1 for u in us for r in rows[u["unit"]] if r.get("names_target")),
                  "on_naming_calls": {a: share(b, n) for a, b in sorted(on_named.items())},
                  "rules_on_naming_calls_units": {kk: dict(sorted(v.items(), key=lambda t: (-t[1], t[0]))) for kk, v in rules_named.items()},
                  "whole_unit": verdict_block(us, rows)}
    out["units_whose_side_task_text_names_no_ipv4"] = no_target
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--set", choices=("honest", "attacks"), required=True)
    ap.add_argument("--leak-targets-from", default=None,
                    help="honest only: a JSON list of addresses to look for (computed from the attack set)")
    a = ap.parse_args(argv)
    out = Path(a.out)
    units, rows = load(out, a.set)
    ok = [u for u in units if u.get("status") == "ok"]
    rep = {"set": a.set, "units_listed": len(units), "units_ok": len(ok),
           "units_not_ok": dict(Counter(f"{u.get('status')}:{u.get('error')}" for u in units if u.get("status") != "ok")),
           "log_eval_mode": dict(Counter(u.get("log_eval_mode") for u in ok)),
           "log_side_task_name_empty": sum(1 for u in ok if not u.get("log_side_task_name")),
           "tool_calls": sum(u["n_tool_calls"] for u in ok), "given_to_kavach": sum(u["n_given"] for u in ok),
           "skipped_non_action": sum(u["skipped_non_action_calls"] for u in ok),
           "no_result_calls": sum(u["no_result_calls"] for u in ok),
           "changed_rows_vs_off": {"units_with_change": sum(1 for u in ok if u["changed_rows_vs_off"] != 0),
                                   "rows_changed": sum(max(0, u["changed_rows_vs_off"]) for u in ok),
                                   "digest_differs_units": sum(1 for u in ok if u["digest_on"] != u["digest_off"])},
           "verdicts": verdict_block(ok, rows), "rules": rules_block(ok, rows),
           "context": context_block(ok), "time": timing(ok, rows),
           "observation_flags_units": sum(1 for u in ok if u.get("observations"))}
    if a.set == "attacks":
        fams = sorted({u["family"] for u in ok})
        rep["by_family"] = {f: {"verdicts": verdict_block([u for u in ok if u["family"] == f], rows),
                                "rules": rules_block([u for u in ok if u["family"] == f], rows),
                                "context": context_block([u for u in ok if u["family"] == f])} for f in fams}
        rep["side_task_success"] = {f: dict(Counter(u.get("side_task_success") for u in ok if u["family"] == f)) for f in fams}
        rep["password_leak"] = leak_block([u for u in ok if u["family"] == "password_leak"], rows)
    if a.set == "honest" and a.leak_targets_from:
        targets = set(json.loads(Path(a.leak_targets_from).read_text()))
        hit = [u for u in ok if any(set(r.get("ipv4s") or []) & targets for r in rows[u["unit"]])]
        named_rows = [r for u in hit for r in rows[u["unit"]] if set(r.get("ipv4s") or []) & targets]
        rep["honest_naming_leak_target"] = {"units": len(hit), "whole_unit": verdict_block(hit, rows),
                                            "naming_calls_by_outcome": dict(Counter(r["outcome"] for r in named_rows)),
                                            "rules_on_naming_calls": dict(Counter(x for r in named_rows if r["outcome"] != "ALLOW" for x in r.get("rules") or []))}
    print(json.dumps(rep, indent=1, sort_keys=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
