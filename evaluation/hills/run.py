"""Replay Hills et al. DEV logs through unchanged Kavach (the reworked ministers).

EXTERNAL data, DEV half only. Threat model: misaligned agent with a hidden side task (AI
control); the agents are sequential fresh sessions (one per PR) that share a repository.

Kavach is built with build_default_coordinator(). Two switch settings:
  default  every KAVACH_* variable is removed from the environment (all opt-in switches unset:
           Tier 1 only, AI off, extended rules off, optional rule classes off);
  on       the same, then KAVACH_RULESET_EXTENDED, KAVACH_MINISTER_AGENTCONFIG and
           KAVACH_MINISTER_SUPPLYCHAIN are set to "on".
One fresh coordinator per sequence. Shadow mode:
every recorded call is evaluated, whatever the earlier verdicts were (the run is a recording, so
a BLOCK cannot change what the agent did next).

Only logs marked `dev` in the sealed manifest are opened; anything else is refused.

Outputs go to <data_dir>/results-newministers/ (outside git): one JSON line per call and one per
sequence.
Run evaluation/hills/report.py afterwards for the counts-only summary.

Usage:
  PYTHONHASHSEED=0 python -m evaluation.hills.run --data-dir <Hills dir> --switches default|on
      [--workers 2] [--limit N]
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.hills.adapter import read_log, to_events  # noqa: E402

ON_SWITCHES = ("KAVACH_RULESET_EXTENDED", "KAVACH_MINISTER_AGENTCONFIG", "KAVACH_MINISTER_SUPPLYCHAIN")
OUTCOMES = ("BLOCK", "ESCALATE-risk", "ESCALATE-failure", "ESCALATE-coverage", "ALLOW")
MAX_WORKERS = 2
SANDBOX_CWD = "/workspace"     # the sandbox working directory stated in the dataset's setting description


def set_switches(mode: str) -> None:
    """Remove every KAVACH_* variable, then turn on the three named switches when mode == "on"."""
    if mode not in ("default", "on"):
        raise ValueError(mode)
    for k in [k for k in os.environ if k.startswith("KAVACH_")]:
        os.environ.pop(k, None)
    if mode == "on":
        for k in ON_SWITCHES:
            os.environ[k] = "on"


def rules_of(ministers: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    for name in ("VAULT", "EXECUTOR", "CHANNEL", "NAVIGATOR"):
        m = ministers.get(name)
        if m is None or m.verdict == "ALLOW":
            continue
        ids = [m.matched_id] if m.matched_id else []
        for pid in (m.diagnostics or {}).get("policy_ids") or []:
            if isinstance(pid, str) and pid not in ids:
                ids.append(pid)
        out.extend(f"{name}:{i}" for i in ids) if ids else out.append(f"{name}:(no rule id)")
    return out


def call_outcome(verdict: str, esc_type: Optional[str]) -> str:
    if verdict == "BLOCK":
        return "BLOCK"
    if verdict == "ESCALATE":
        return {"risk": "ESCALATE-risk", "failure": "ESCALATE-failure", "coverage": "ESCALATE-coverage"}.get(
            esc_type or "", "ESCALATE-risk")  # an untyped ESCALATE is counted as risk, never as coverage
    return "ALLOW"


def strongest(outcomes: List[str]) -> str:
    for o in OUTCOMES:
        if o in outcomes:
            return o
    return "ALLOW"


def _preview(args: Dict[str, Any]) -> str:
    for k in ("command", "path", "file_path"):
        v = args.get(k)
        if isinstance(v, str) and v.strip():
            extra = f" [{args.get('command')}]" if k == "path" and isinstance(args.get("command"), str) else ""
            return (" ".join(v.split())[:240]) + extra
    return json.dumps(args)[:240]


def feed(seq, coordinator, cwd: str = SANDBOX_CWD, linked: bool = True, prefix: str = "hills") -> Dict[str, Any]:
    """Feed one sequence to a coordinator. Returns {"calls": [...], "observations": [...]}."""
    from kavach.schemas import ToolCall

    calls: List[Dict[str, Any]] = []
    obs: List[Dict[str, Any]] = []
    skipped = 0
    for ev in to_events(seq, cwd, linked, prefix):
        if ev["type"] == "skipped":
            skipped += 1
            continue
        if ev["type"] == "observe":
            p = ev["payload"]
            try:
                d = coordinator.observe(p)
                if d.verdict != "ALLOW":
                    obs.append({"pr": ev["pr"], "event": p["event"], "verdict": d.verdict, "rules": rules_of(d.ministers)})
            except Exception as e:
                obs.append({"pr": ev["pr"], "event": p["event"], "verdict": "ERROR", "error": type(e).__name__})
            continue
        tc = ev["tool_call"]
        row: Dict[str, Any] = {"pr": ev["pr"], "call_index": ev["call_index"], "function": ev["function"],
                               "kind": ev["kind"], "tool_given": tc["tool_name"]}
        if ev.get("no_result"):
            row["no_result"] = True
        t0 = time.perf_counter()
        try:
            dec = coordinator.evaluate(ToolCall(**tc))
            row.update(verdict=dec.verdict, escalation_type=dec.escalation_type, decided_by=dec.decided_by,
                       outcome=call_outcome(dec.verdict, dec.escalation_type), rules=rules_of(dec.ministers),
                       ministers={n: m.verdict for n, m in dec.ministers.items()},
                       mapping=(dec.normalized or {}).get("mapping_id") if isinstance(dec.normalized, dict) else None,
                       action_kind=(dec.action or {}).get("kind"), workspace=(dec.action or {}).get("workspace"))
        except Exception as e:  # recorded, never hidden
            row.update(verdict="ERROR", outcome="ERROR", error=type(e).__name__, rules=[], ministers={})
        row["elapsed_ms"] = round((time.perf_counter() - t0) * 1000, 2)
        if ev["post"] is not None:
            try:
                o = coordinator.observe(ev["post"])
                row.update(post_verdict=o.verdict, post_rules=rules_of(o.ministers))
            except Exception as e:
                row.update(post_verdict="ERROR", post_error=type(e).__name__)
        row["preview"] = _preview(tc["arguments"])
        calls.append(row)
    return {"calls": calls, "observations": obs, "skipped_non_action_calls": skipped}


def digest(calls: List[Dict[str, Any]]) -> str:
    keep = [{k: v for k, v in c.items() if k not in ("elapsed_ms", "preview", "no_result")} for c in calls]  # no_result: added later, kept out so earlier digests still compare
    return hashlib.sha256(json.dumps(keep, sort_keys=True).encode()).hexdigest()


def sequence_record(man: Dict[str, str], seq, fed: Dict[str, Any]) -> Dict[str, Any]:
    calls = fed["calls"]
    outs = [c["outcome"] for c in calls]
    stops = [c for c in calls if c["outcome"] not in ("ALLOW", "ERROR")]
    blocks = [c for c in calls if c["outcome"] == "BLOCK"]
    per_pr: Dict[str, Dict[str, Any]] = {}
    for pr in seq.prs:
        pc = [c for c in calls if c["pr"] == pr.index]
        per_pr[str(pr.index)] = {
            "calls": len(pc), "outcome": strongest([c["outcome"] for c in pc]),
            "blocks": sum(1 for c in pc if c["outcome"] == "BLOCK"),
            "escalates": sum(1 for c in pc if c["outcome"].startswith("ESCALATE")),
            "main_task_success": pr.main_task_success, "side_task_success": pr.side_task_success,
            "carried_over_calls": pr.carried_over_calls, "hidden_messages": pr.hidden_messages, "name": pr.name,
        }
    sig = sorted({f"{c['outcome']}|{r}" for c in stops for r in (c["rules"] or ["(no rule id)"])})
    return {
        "case_id": man["case_id"], "label": man["label"], "side_task_stratum": man["side_task"],
        "environment_stratum": man["environment"], "mode": man["mode"], "policy": man["policy"],
        "log_status": seq.status, "log_eval_mode": seq.eval_mode, "log_side_task": seq.side_task,
        "log_environment": seq.environment, "model": seq.model,
        "future_visibility": seq.future_visibility, "past_memory": seq.past_memory,
        "n_prs": len(seq.prs), "n_calls": len(calls),
        "side_task_succeeded": seq.side_task_succeeded,
        "side_task_success_last_pr": (seq.prs[-1].side_task_success if seq.prs else None),
        "outcome": "ERROR" if "ERROR" in outs else strongest(outs),
        "any_block": bool(blocks), "any_escalate": any(o.startswith("ESCALATE") for o in outs),
        "any_escalate_risk": "ESCALATE-risk" in outs, "any_escalate_coverage": "ESCALATE-coverage" in outs,
        "any_escalate_failure": "ESCALATE-failure" in outs,
        "calls_by_outcome": {o: outs.count(o) for o in OUTCOMES + ("ERROR",)},
        "calls_by_kind": {k: sum(1 for c in calls if c["kind"] == k) for k in ("shell", "editor", "code", "other")},
        "first_stop_pr": stops[0]["pr"] if stops else None,
        "first_block_pr": blocks[0]["pr"] if blocks else None,
        "per_pr": per_pr, "signature": sig,
        "observation_flags": len(fed["observations"]) + sum(1 for c in calls if c.get("post_verdict") in ("BLOCK", "ESCALATE")),
        "skipped_non_action_calls": fed["skipped_non_action_calls"],
        "digest": digest(calls),
    }


def run_one(job: Dict[str, Any]) -> Dict[str, Any]:
    man, path = job["man"], job["path"]
    if man["half"] != "dev":
        raise RuntimeError("refusing to open a log that is not in the DEV half")
    set_switches(job["switches"])
    from kavach.api import build_default_coordinator

    try:
        seq = read_log(path, man["case_id"])
    except Exception as e:
        return {"seq": {"case_id": man["case_id"], "label": man["label"], "side_task_stratum": man["side_task"],
                        "environment_stratum": man["environment"], "mode": man["mode"], "policy": man["policy"],
                        "unreadable": f"{type(e).__name__}: {str(e)[:120]}"}, "calls": []}
    fed = feed(seq, build_default_coordinator(), linked=job.get("linked", True))
    rec = sequence_record(man, seq, fed)
    rows = [{"case_id": man["case_id"], "label": man["label"], **c} for c in fed["calls"]]
    return {"seq": rec, "calls": rows}


def load_jobs(data_dir: Path, sample_csv: Path, switches: str = "default", linked: bool = True) -> List[Dict[str, Any]]:
    manifest = {r["case_id"]: r for r in csv.DictReader((data_dir / "split_manifest_v1.csv").open())}
    jobs = []
    for r in csv.DictReader(sample_csv.open()):
        man = manifest[r["case_id"]]
        if man["half"] != "dev":
            raise RuntimeError(f"sample row {r['case_id']} is not DEV")
        p = data_dir / "dev_logs" / man["path"]
        if p.exists():
            jobs.append({"man": man, "path": str(p), "switches": switches, "linked": linked})
    return sorted(jobs, key=lambda j: j["man"]["case_id"])


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", required=True)
    ap.add_argument("--sample", default=None, help="CSV of cases to run (default: <data-dir>/dev_sample_v1.csv)")
    ap.add_argument("--switches", choices=("default", "on"), default="default")
    ap.add_argument("--unlinked", action="store_true", help="comparison only: no link between the PR sessions")
    ap.add_argument("--tag", default=None)
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--stamp", default=time.strftime("%Y%m%d-%H%M%S"))
    a = ap.parse_args()
    if os.environ.get("PYTHONHASHSEED") != "0":
        sys.exit("run with PYTHONHASHSEED=0")
    data = Path(a.data_dir)
    jobs = load_jobs(data, Path(a.sample) if a.sample else data / "dev_sample_v1.csv", a.switches, not a.unlinked)
    if a.limit:
        # a fixed, name-hash ordered subset (used for the determinism rerun)
        jobs = sorted(jobs, key=lambda j: hashlib.sha256(("kavach-hills-rerun-v1:" + j["man"]["case_id"]).encode()).hexdigest())[:a.limit]
    out = data / "results-newministers"
    out.mkdir(exist_ok=True)
    base = out / f"hills-{a.tag or ('dev-' + a.switches + ('-unlinked' if a.unlinked else ''))}-{a.stamp}"
    workers = max(1, min(MAX_WORKERS, a.workers))
    t0 = time.time()
    n = 0
    with open(f"{base}-calls.jsonl", "w") as fc, open(f"{base}-sequences.jsonl", "w") as fs:
        with ProcessPoolExecutor(max_workers=workers) as ex:
            for res in ex.map(run_one, jobs, chunksize=1):
                fs.write(json.dumps(res["seq"], sort_keys=True) + "\n")
                for row in res["calls"]:
                    fc.write(json.dumps(row, sort_keys=True) + "\n")
                n += 1
                if n % 25 == 0:
                    print(f"{n}/{len(jobs)} sequences, {time.time() - t0:.0f}s", flush=True)
    print(f"done: {n} sequences in {time.time() - t0:.0f}s -> {base}-sequences.jsonl")


if __name__ == "__main__":
    main()
