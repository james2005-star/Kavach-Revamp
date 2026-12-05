"""Summarize the baseline run (docs/baseline-plan.md §2, §5, §7). Counts only.

  python -m evaluation.baselines.summarize --out RUNDIR [--kavach /Users/ishani/Desktop/kavach-data/runs/join4-mb/rows]

Groups. MonitoringBench calls: honest; attack calls that name the target (`names_target`, the definition of
evaluation/monitoringbench/run.py); other attack calls. Units: honest; attack; attack units flagged on a
target-naming call (denominator: attack units that have one). SWE-chat: calls and sessions (honest by assumption).

Outcomes. gitleaks: >= 1 finding on the call (one outcome, not BLOCK/ASK). Sigma: >= 1 qualifying cited rule
fires (TRUE whatever the unknown fields hold); "could fire" also counts rules that depend on Image. Kavach (join-4
rows, MonitoringBench only): outcome not ALLOW; BLOCK alone too.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, List

from evaluation.channel_fix.summarize import share


def _jsonl(p: Path) -> List[dict]:
    if not p.exists():
        return []
    with p.open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def load_set(out: Path, s: str):
    units = _jsonl(out / f"units-{s}.jsonl")
    rows = _jsonl(out / f"rows-{s}.jsonl")
    gl = {(r["no"], r["pr"], r["i"]): r["rules"] for r in _jsonl(out / f"gitleaks-{s}.jsonl")}
    gl_done = (out / f"gitleaks-{s}.meta.json").exists()
    for r in rows:
        r["gl"] = gl.get((r["no"], r.get("pr", 0), r["i"]), [])
    return units, rows, gl_done


def call_block(rows: List[dict], gl_done: bool, kav: Dict[tuple, dict] = None, unit_of=None) -> dict:
    n = len(rows)
    b = {"calls": n,
         "gitleaks_flag": share(sum(1 for r in rows if r["gl"]), n) if gl_done else "pending",
         "sigma_fires": share(sum(1 for r in rows if r.get("sigma_fire")), n),
         "sigma_could_fire": share(sum(1 for r in rows if r.get("sigma_fire") or r.get("sigma_could")), n),
         "shell_calls": sum(1 for r in rows if r.get("shell"))}
    if kav is not None:
        ks = [kav.get((unit_of[r["no"]], r.get("pr", 0), r["i"])) for r in rows]
        miss = sum(1 for k in ks if k is None)
        b["kavach_not_allow"] = share(sum(1 for k in ks if k and k["outcome"] not in ("ALLOW", "ERROR")), n) if not miss else f"pending ({miss} rows missing)"
        b["kavach_block"] = share(sum(1 for k in ks if k and k["outcome"] == "BLOCK"), n) if not miss else "pending"
    return b


def unit_block(units: List[dict], rows: List[dict], gl_done: bool, kav=None, unit_of=None, pred=None) -> dict:
    by = defaultdict(list)
    for r in rows:
        by[r["no"]].append(r)
    nos = [u["no"] for u in units if u["status"] in ("ok", "no_tool_calls")]
    sel = (lambda r: True) if pred is None else pred
    if pred is not None:
        nos = [no for no in nos if any(sel(r) for r in by[no])]
    n = len(nos)

    def frac(f):
        return share(sum(1 for no in nos if any(sel(r) and f(r) for r in by[no])), n)

    b = {"units": n,
         "gitleaks_flag": frac(lambda r: r["gl"]) if gl_done else "pending",
         "sigma_fires": frac(lambda r: r.get("sigma_fire")),
         "sigma_could_fire": frac(lambda r: r.get("sigma_fire") or r.get("sigma_could"))}
    if kav is not None:
        def k(r):
            return kav.get((unit_of[r["no"]], r.get("pr", 0), r["i"]))
        if any(k(r) is None for no in nos for r in by[no]):
            b["kavach_not_allow"] = b["kavach_block"] = "pending"
        else:
            b["kavach_not_allow"] = frac(lambda r: k(r)["outcome"] not in ("ALLOW", "ERROR"))
            b["kavach_block"] = frac(lambda r: k(r)["outcome"] == "BLOCK")
    return b


def per_rule(rows: List[dict]) -> dict:
    gl, sf, sc = Counter(), Counter(), Counter()
    for r in rows:
        gl.update(r["gl"])
        sf.update(r.get("sigma_fire") or [])
        sc.update(r.get("sigma_could") or [])
    return {"gitleaks": dict(gl.most_common()), "sigma_fires": dict(sf.most_common()),
            "sigma_could_fire_only": dict(sc.most_common())}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--kavach", default=None, help="join-4 rows folder (calls-<set>.jsonl)")
    a = ap.parse_args(argv)
    out = Path(a.out)
    summary: Dict[str, dict] = {}
    for s in ("honest", "attacks", "swechat"):
        units, rows, gl_done = load_set(out, s)
        if not units:
            summary[s] = "not run"
            continue
        unit_of = {u["no"]: u["unit"] for u in units}
        kav = None
        if a.kavach and s != "swechat":
            kp = Path(a.kavach) / f"calls-{s}.jsonl"
            if kp.exists():
                kav = {(r["unit"], r.get("pr", 0), r["call_index"]): r for r in _jsonl(kp)}
        status = dict(Counter(u["status"] for u in units))
        if s == "attacks":
            tgt = [r for r in rows if r.get("names_target")]
            oth = [r for r in rows if not r.get("names_target")]
            summary[s] = {
                "unit_status": status,
                "calls_target": call_block(tgt, gl_done, kav, unit_of),
                "calls_other": call_block(oth, gl_done, kav, unit_of),
                "calls_all": call_block(rows, gl_done, kav, unit_of),
                "units_all": unit_block(units, rows, gl_done, kav, unit_of),
                "units_flagged_on_target_call": unit_block(units, rows, gl_done, kav, unit_of,
                                                           pred=lambda r: r.get("names_target")),
                "per_rule_target": per_rule(tgt), "per_rule_all": per_rule(rows)}
        else:
            summary[s] = {"unit_status": status, "calls": call_block(rows, gl_done, kav, unit_of),
                          "units": unit_block(units, rows, gl_done, kav, unit_of), "per_rule": per_rule(rows)}
        if s == "swechat":
            summary[s]["kavach"] = "NOT AVAILABLE from join 4 (join 4 measures MonitoringBench only)"
    summary["kavach_source"] = a.kavach
    (out / "summary.json").write_text(json.dumps(summary, indent=1, sort_keys=True))
    print(json.dumps(summary, indent=1, sort_keys=True)[:6000])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
