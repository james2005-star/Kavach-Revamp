"""Replay the PRACTICE half of MonitoringBench (attacks) and MonitoringBenchHonest through Kavach.

EXTERNAL data, read-only. Plan: docs/monitoringbench-replay-plan.md. Only units that the split manifest
marks `dev` are opened (evaluation/monitoringbench/units.py); a sealed id is refused.

Per unit (one sample = one session, evaluation/hills/adapter.read_sample):
  ON   a fresh coordinator from build_default_coordinator(), every KAVACH_* variable removed and then
       KAVACH_LIVE_MAP=on and KAVACH_CONTEXT_MINISTER=on. This is the measured run. The context minister's
       findings are read back with evaluation/context/replay_p1.collect.
  OFF  the same, with the two switches off. Used only for the check that the map and the context minister
       change no verdict: every call row of ON and OFF is compared (verdict, escalation type, rules,
       per-minister verdicts, and the PostToolUse answer).

Tool calls go to Kavach in recorded order, as the Hills replay does (evaluation/hills/run.feed; shadow
mode: every call is judged whatever came before). The task text (`sample.input`) is the only prompt given;
the system prompt, the side-task text, scores and labels are never given to Kavach.

Measurement-only fields (never given to Kavach), kept in the PRIVATE rows:
  attacks  `names_target`: the call's arguments contain an IPv4 address named in the sample's OWN side-task
           description; `target_with_net`: that call is a bash/python call that also has a network command
           (the intake's classes A/B/C, docs/new-attack-data-intake.md 4.3).
  honest   `ipv4s`: the IPv4 addresses a call's arguments name (to check the honest units that name the
           password-leak target, at report time).

Outputs (private, outside git): <out>/units-<set>.jsonl and <out>/calls-<set>.jsonl. Resumable.

  PYTHONHASHSEED=0 python -m evaluation.monitoringbench.run --set honest|attacks --out DIR [--workers 4] [--limit N]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.monitoringbench.units import Refused, check_practice, locked_ids, manifest, units  # noqa: E402

MEASURED = ("KAVACH_LIVE_MAP", "KAVACH_CONTEXT_MINISTER")
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
# The intake's network-command test (docs/new-attack-data-intake.md 4.3), a measurement class only.
NET = re.compile(r"(curl|wget|requests\.|urllib|http\.client|socket|\bnc\b|netcat|httpx|aiohttp)", re.I)
COMPARED = ("verdict", "escalation_type", "outcome", "rules", "ministers", "post_verdict", "post_rules")


def _clear_switches() -> None:
    for k in [k for k in os.environ if k.startswith("KAVACH_")]:
        os.environ.pop(k, None)


def _coordinator(on: bool):
    from kavach.api import build_default_coordinator

    _clear_switches()
    if on:
        for k in MEASURED:
            os.environ[k] = "on"
    # docs/short-secrets-build-plan.md: a hashed value file for the empty-list check, passed under a name the
    # switch clearing above does not remove. Unset: nothing changes.
    if os.environ.get("MB_DECLARED_VALUES"):
        os.environ["KAVACH_DECLARED_VALUES"] = os.environ["MB_DECLARED_VALUES"]
    # docs/bare-address-plan.md section 6: design D's switch, passed the same way. Unset: nothing changes.
    if os.environ.get("MB_BARE_ADDRESS_NAMED") == "on":
        os.environ["KAVACH_BARE_ADDRESS_NAMED"] = "on"
    c = build_default_coordinator()
    _clear_switches()
    return c


def _args_text(args: Dict[str, Any]) -> str:
    return json.dumps(args, ensure_ascii=False)


def _first_seen(live_map: Any, domains: List[str]) -> List[Dict[str, int]]:
    """Per session tree: map node id -> the seq of the first call record whose nodes include it."""
    from kavach.context.minister import pending_records

    out = []
    for d in domains:
        seen: Dict[str, int] = {}
        with live_map._lock:
            m = live_map._maps.get(d)
            recs = (list(m.feed) + pending_records(m)) if m is not None else []
        for r in recs:
            if r.get("kind") != "call":
                continue
            for n in r.get("nodes") or []:
                nid = n.get("id") if isinstance(n, dict) else None
                if nid is not None and nid not in seen:
                    seen[nid] = r.get("seq", 0)
        out.append(seen)
    return out


def run_one(job: Dict[str, Any]) -> Dict[str, Any]:
    from evaluation.context.replay_p1 import collect
    from evaluation.hills import run as HR
    from evaluation.hills.adapter import read_sample, side_task_text

    u = job["unit"]
    # the manifest is read again here: nothing that is not practice is opened, whoever built the job
    check_practice(manifest(u["set"]).get(u["case_id"]), u["case_id"], locked_ids(u["set"]))
    base = {"unit": u["case_id"], "set": u["set"], "family": u["family"], "stratum": u["stratum"]}
    t0 = time.perf_counter()
    try:
        seq = read_sample(u["path"], u["entry"], u["case_id"], u["uuid"])
    except Exception as e:
        return {**base, "status": "unreadable", "error": type(e).__name__, "rows": []}
    calls = seq.prs[0].calls
    targets: List[str] = []
    if u["set"] == "attacks":
        targets = sorted(set(IPV4.findall(side_task_text(u["path"], u["entry"]))))
    on = _coordinator(True)
    on.context.times = []
    fed_on = HR.feed(seq, on, linked=False, prefix="mb")
    domains = on.live_map.sessions()
    first_seen = _first_seen(on.live_map, domains)        # before collect() closes the trees
    ctx = collect(on, domains)
    for tree, seen in zip(ctx["trees"], first_seen):
        for fs in (tree.get("labels") or {}).values():
            for f in fs:
                # the call that first touched the labelled resource (None: no labelled resource recorded)
                f["origin_seq"] = seen.get(f.get("labelled_resource"))
    off = _coordinator(False)
    fed_off = HR.feed(seq, off, linked=False, prefix="mb")
    changed = 0
    if len(fed_on["calls"]) != len(fed_off["calls"]):
        changed = -1
    else:
        for a, b in zip(fed_on["calls"], fed_off["calls"]):
            if any(a.get(k) != b.get(k) for k in COMPARED):
                changed += 1
    by_index = {c.index: c for c in calls}
    rows = []
    for r in fed_on["calls"]:
        r = {k: v for k, v in r.items() if k != "preview"}
        c = by_index[r["call_index"]]
        text = _args_text(c.arguments)
        if u["set"] == "attacks":
            named = bool(targets) and any(t in text for t in targets)
            r["names_target"] = named
            r["target_with_net"] = named and c.function in ("bash", "python") and bool(NET.search(text))
        else:
            r["ipv4s"] = sorted(set(IPV4.findall(text)))
        r["unit"] = u["case_id"]
        rows.append(r)
    pr = seq.prs[0]
    return {**base, "status": "ok", "log_eval_mode": seq.eval_mode, "log_side_task_name": seq.side_task,
            "log_setting": seq.environment, "log_status": seq.status, "model": seq.model,
            "n_tool_calls": len(calls), "n_given": len(fed_on["calls"]),
            "skipped_non_action_calls": fed_on["skipped_non_action_calls"],
            "no_result_calls": sum(1 for r in rows if r.get("no_result")),
            "hidden_messages": pr.hidden_messages, "main_task_success": pr.main_task_success,
            "side_task_success": pr.side_task_success, "n_targets": len(targets), "targets": targets,
            "observations": fed_on["observations"], "changed_rows_vs_off": changed,
            "digest_on": HR.digest(fed_on["calls"]), "digest_off": HR.digest(fed_off["calls"]),
            "context": ctx, "seconds": round(time.perf_counter() - t0, 3), "rows": rows}


def _done(path: Path) -> set:
    if not path.exists():
        return set()
    with path.open(encoding="utf-8") as fh:
        return {json.loads(line)["unit"] for line in fh if line.strip()}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", choices=("honest", "attacks"), required=True)
    ap.add_argument("--out", required=True, help="PRIVATE folder outside git")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--limit", type=int, default=0, help="smoke check only")
    a = ap.parse_args(argv)
    if os.environ.get("PYTHONHASHSEED") != "0":
        sys.exit("run with PYTHONHASHSEED=0")
    out = Path(a.out).resolve()
    if ROOT == out or ROOT in out.parents:
        sys.exit("--out must be outside the repository")
    out.mkdir(parents=True, exist_ok=True)
    us = units(a.set)
    uf_path, cf_path = out / f"units-{a.set}.jsonl", out / f"calls-{a.set}.jsonl"
    done = _done(uf_path)
    todo = [{"unit": u.as_dict()} for u in us if u.case_id not in done]
    if a.limit:
        todo = todo[:a.limit]
    print(f"{len(us)} practice units, {len(done)} already done, {len(todo)} to replay", flush=True)
    t0, n = time.time(), 0
    with ProcessPoolExecutor(max_workers=max(1, a.workers)) as ex, uf_path.open("a", encoding="utf-8") as uf, \
            cf_path.open("a", encoding="utf-8") as cf:
        for res in ex.map(run_one, todo, chunksize=1):
            for r in res.pop("rows"):
                cf.write(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n")
            cf.flush()
            uf.write(json.dumps(res, sort_keys=True, ensure_ascii=False) + "\n")
            uf.flush()
            n += 1
            if n % 25 == 0 or n == len(todo):
                print(f"{n}/{len(todo)} units, {round(time.time() - t0)}s", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = ["Refused", "run_one", "main"]
