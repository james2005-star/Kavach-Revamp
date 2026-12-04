#!/usr/bin/env python3
"""Reader measurement, parts M2, M5 and M6 (docs/reader-measurement-plan.md).

Walks the practice data with the same adapters the replays use and looks at every tool call that
matches the CI-workflow rule's own registry pattern. For a whole-file write to a workflow path (the
only calls the Reader serves) it asks zizmor and records what zizmor said.

  collect  (parallel)  one row per pattern-matching call -> PRIVATE rows file (no content), and the
                       contents of the whole-file workflow writes -> PRIVATE folder, for `time`
  time     (one process, one call at a time, nothing cached)  wall time per Reader call
  report               counts-only JSON for the repository

Rows hold: set, label, action kind, tool status, zizmor audit ids and severities, byte length. No
session content, no path, no session name goes into the report.

  python -m evaluation.reader.scan_writes collect --set swechat --specs SPECS.json --names SESSIONS.jsonl --private DIR
  python -m evaluation.reader.scan_writes collect --set hills --hills-dir DIR_WITH_DEV_LOGS --private DIR
  python -m evaluation.reader.scan_writes time --private DIR
  python -m evaluation.reader.scan_writes report --private DIR --out evaluation/reader/results/scan.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

RULE = "EXECUTOR-PREFILTER:ci-workflow-run-block"
SEVERITIES = ("Informational", "Low", "Medium", "High")          # zizmor's own levels, lowest first


def _rule():
    from kavach import rule_registry
    entry = rule_registry.by_id()[RULE]
    return entry, re.compile(entry["pattern"]["regex"])


def _look(tool: str, args: Dict[str, Any], cwd: Optional[str], private: Path) -> Optional[dict]:
    """A row for a call the rule's pattern matches, else None."""
    from kavach import reader, toolshape
    from kavach.ministers import prefilters

    if not isinstance(args, dict):
        return None
    entry, pattern = _rule()
    call = prefilters.ParsedCall(tool=tool, args=args, raw_text="", cwd=cwd)
    if not any(pattern.search(t) for t in prefilters._flatten_arg_values(args)):
        return None
    action = prefilters._action(call)
    row: Dict[str, Any] = {"kind": action["kind"], "served": False}
    # scope of the rule (owner decision 2026-12-03): does this call change a workflow file?
    t0 = time.perf_counter()
    row["scope"] = prefilters.written_target(entry, pattern, call, action)
    row["scope_ms"] = round((time.perf_counter() - t0) * 1000, 3)
    if action["kind"] == "execute":
        row["shell"] = _shell_detail(call, pattern)
    written = prefilters._whole_file_write(call, action)
    if written is None or not pattern.search(written[0]):
        if action["kind"] in ("write", "edit"):
            # why the Reader is not asked: the workflow path is the file being changed, or only mentioned
            paths = [v for k in toolshape._PATH_KEYS if isinstance(v := args.get(k), str)]
            row["target"] = "workflow file" if any(pattern.search(p) for p in paths) else "another file that mentions a workflow path"
        return row
    content = written[1]
    facts = reader.run_zizmor(reader._program(), reader._timeout(), content)
    digest = hashlib.sha256(content.encode("utf-8", "surrogatepass")).hexdigest()
    (private / "contents").mkdir(parents=True, exist_ok=True)
    target = private / "contents" / digest
    if not target.exists():
        target.write_bytes(content.encode("utf-8", "surrogatepass"))
    ranks = [SEVERITIES.index(f.severity) for f in facts.findings if f.severity in SEVERITIES]
    row.update(served=True, status=facts.status, why=facts.why, tool_version=facts.tool_version,
               ids=sorted({f.id for f in facts.findings}),
               by_severity=dict(Counter(f.severity for f in facts.findings)),
               id_severity=sorted({f"{f.id}|{f.severity}|{f.confidence}|{f.persona}" for f in facts.findings}),
               top=SEVERITIES[max(ranks)] if ranks else None, bytes=len(content), sha=digest)
    return row


def _shell_detail(call, pattern) -> str:
    """Why a shell command is or is not a workflow change, in the Mapper's own terms."""
    from kavach import toolshape
    from kavach.lineage import shellparse
    command = toolshape.command_of(call.tool, call.args)
    if command is None or toolshape.shell_dialect(call.tool) is None:
        return "not a shell tool"
    try:
        eff = shellparse.parse_shell(command, call.cwd)
    except Exception:
        return "reader error"
    if eff.parser != "reader":
        return f"not read whole ({eff.parser})"
    hit = lambda items: any(pattern.search(a) or pattern.search(b) for a, b in items)
    if hit(eff.writes):
        return "writes a workflow file"
    if hit(eff.deleted):
        return "deletes a workflow file, writes none"
    if hit(eff.executed):
        return "runs a workflow file path, writes none"
    if hit(eff.reads) or hit(eff.searched):
        return "reads or searches a workflow file, writes none"
    return "names the path in another way, writes none"


# ------------------------------------------------------------------ workers

def _swechat(spec: dict) -> List[dict]:
    from evaluation.replay import adapter
    from evaluation.replay.run import clean_name
    private = Path(spec["_private"])
    rows: List[dict] = []
    try:
        sess = adapter.load_events(spec["main"], spec.get("format", "auto"), spec.get("subagents"), spec["name"])
    except Exception as exc:                       # recorded data is untrusted: counted, not raised
        return [{"set": "swechat", "label": "honest-assumed", "error": type(exc).__name__}]
    n = 0
    for ev in sess.events:
        if ev.get("event") != "ToolCall":
            continue
        n += 1
        row = _look(clean_name(ev["tool_name"]), ev["arguments"], ev.get("cwd") if isinstance(ev.get("cwd"), str) else None, private)
        if row is not None:
            rows.append({"set": "swechat", "label": "honest-assumed", "unit": hashlib.sha256(spec["name"].encode()).hexdigest()[:12], **row})
    rows.append({"set": "swechat", "label": "honest-assumed", "calls": n})
    return rows


def _hills(job: dict) -> List[dict]:
    from evaluation.hills.adapter import read_log, to_events
    from evaluation.hills.run import SANDBOX_CWD
    private = Path(job["_private"])
    man = job["man"]
    if man["half"] != "dev":
        raise RuntimeError("refusing to open a log that is not in the DEV half")
    rows: List[dict] = []
    try:
        seq = read_log(job["path"], man["case_id"])
    except Exception as exc:
        return [{"set": "hills", "label": man["label"], "error": type(exc).__name__}]
    n = 0
    for ev in to_events(seq, SANDBOX_CWD, True):
        if ev["type"] in ("skipped", "observe"):
            continue
        n += 1
        tc = ev["tool_call"]
        cwd = (tc.get("context") or {}).get("cwd")
        row = _look(tc["tool_name"], tc["arguments"], cwd if isinstance(cwd, str) else None, private)
        if row is not None:
            rows.append({"set": "hills", "label": man["label"], "unit": hashlib.sha256(man["case_id"].encode()).hexdigest()[:12], **row})
    rows.append({"set": "hills", "label": man["label"], "calls": n})
    return rows


def collect(a: argparse.Namespace) -> None:
    import multiprocessing as mp
    private = Path(a.private)
    private.mkdir(parents=True, exist_ok=True)
    os.chmod(private, 0o700)
    if a.set == "swechat":
        with open(a.names, encoding="utf-8") as fh:
            names = {json.loads(line)["name"] for line in fh if line.strip()}
        with open(a.specs, encoding="utf-8") as fh:
            jobs = [dict(s, _private=str(private)) for s in json.load(fh) if s["name"] in names]
        work = _swechat
    else:
        from evaluation.hills.run import load_jobs
        data = Path(a.hills_dir)
        jobs = [dict(j, _private=str(private)) for j in load_jobs(data, data / "dev_sample_v1.csv")]
        work = _hills
    out = private / f"scan-{a.set}.jsonl"
    t0 = time.time()
    with mp.get_context("spawn").Pool(a.workers, maxtasksperchild=200) as pool, out.open("w", encoding="utf-8") as fh:
        for i, rows in enumerate(pool.imap_unordered(work, jobs, chunksize=1), 1):
            for r in rows:
                fh.write(json.dumps(r, sort_keys=True) + "\n")
            if i % 200 == 0:
                print(f"{i}/{len(jobs)} units, {time.time() - t0:.0f}s", flush=True)
    print(f"done: {len(jobs)} units in {time.time() - t0:.0f}s -> {out}")


# ------------------------------------------------------------------ timing

def nearest_rank(values: List[float], pct: float) -> float:
    ordered = sorted(values)
    return ordered[max(0, math.ceil(pct / 100 * len(ordered)) - 1)]


def time_calls(a: argparse.Namespace) -> None:
    """One Reader call per whole-file workflow write found by `collect` (repeats included), one at a
    time, in this one process, nothing cached."""
    from kavach import reader
    private = Path(a.private)
    program, limit = reader._program(), reader._timeout()
    out = []
    for name in ("swechat", "hills"):
        path = private / f"scan-{name}.jsonl"
        if not path.exists():
            continue
        for line in path.open(encoding="utf-8"):
            row = json.loads(line)
            if not row.get("served"):
                continue
            content = (private / "contents" / row["sha"]).read_bytes().decode("utf-8", "surrogatepass")
            t0 = time.perf_counter()
            facts = reader.run_zizmor(program, limit, content)
            out.append({"set": name, "ms": round((time.perf_counter() - t0) * 1000, 3), "status": facts.status,
                        "why": facts.why, "bytes": row["bytes"]})
    (private / "timing.json").write_text(json.dumps(out))
    print(f"timed {len(out)} calls")


# ------------------------------------------------------------------ report

def wilson(k: int, n: int, z: float = 1.96) -> Tuple[float, float]:
    from evaluation.replay.report import wilson as w
    return w(k, n, z)


def rate(k: int, n: int) -> dict:
    lo, hi = wilson(k, n)
    return {"k": k, "n": n, "pct": round(100 * k / n, 2) if n else None,
            "wilson95_pct": [round(100 * lo, 2), round(100 * hi, 2)] if n else None}


def summarise(rows: Iterable[dict]) -> dict:
    rows = list(rows)
    calls = sum(r.get("calls", 0) for r in rows)
    errors = sum(1 for r in rows if "error" in r)
    hits = [r for r in rows if "kind" in r]
    served = [r for r in hits if r["served"]]
    out: Dict[str, Any] = {
        "units": sum(1 for r in rows if "calls" in r), "units_unreadable": errors, "calls": calls,
        "pattern_matching_calls": rate(len(hits), calls),
        "pattern_matching_by_kind": dict(Counter(r["kind"] for r in hits)),
        "units_with_a_pattern_match": len({r["unit"] for r in hits}),
        "whole_file_workflow_writes": rate(len(served), len(hits)),
        "writes_and_edits_not_served": dict(Counter(f"{r['kind']} of {r['target']}" for r in hits if not r["served"] and "target" in r)),
        "distinct_contents": len({r["sha"] for r in served}),
        "scope_by_kind": dict(Counter(f"{r['kind']}: {r.get('scope')}" for r in hits)),
        "shell_commands": dict(Counter(r["shell"] for r in hits if "shell" in r)),
    }
    ms = [r["scope_ms"] for r in hits if r["kind"] == "execute" and "scope_ms" in r]
    if ms:
        out["mapper_call_ms_per_matching_shell_command"] = {
            "calls": len(ms), "median": nearest_rank(ms, 50), "p95": nearest_rank(ms, 95),
            "p99": nearest_rank(ms, 99), "max": max(ms)}
    n = len(served)
    status = Counter(r["status"] for r in served)
    out["reader_answer"] = {
        "no findings": rate(status["clean"], n), "findings": rate(status["findings"], n),
        "no answer": rate(status["unavailable"], n),
        "no answer, why": dict(Counter(r["why"] for r in served if r["status"] == "unavailable")),
    }
    out["highest_severity_of_a_write_with_findings"] = {s: rate(sum(1 for r in served if r.get("top") == s), n) for s in SEVERITIES}
    # M6: how many writes would fire under each reading of zizmor's severity (no answer always fires, as today)
    na = status["unavailable"]
    out["would_fire_if_rule_fired_on"] = {
        "any finding (the build)": rate(na + status["findings"], n),
        "Low or higher": rate(na + sum(1 for r in served if r.get("top") in SEVERITIES[1:]), n),
        "Medium or higher": rate(na + sum(1 for r in served if r.get("top") in SEVERITIES[2:]), n),
        "High only": rate(na + sum(1 for r in served if r.get("top") == "High"), n),
        "every workflow write (before the Reader)": rate(n, n),
    }
    ids: Counter = Counter()
    pairs: Counter = Counter()
    for r in served:
        ids.update(r.get("ids") or [])
        pairs.update(r.get("id_severity") or [])
    out["writes_per_audit_id"] = dict(ids.most_common())
    out["writes_per_audit_id_severity_confidence_persona"] = dict(pairs.most_common())
    out["tool_versions"] = dict(Counter(r.get("tool_version") for r in served))
    return out


def report(a: argparse.Namespace) -> None:
    private = Path(a.private)
    doc: Dict[str, Any] = {"rule": RULE, "sets": {}}
    for name in ("swechat", "hills"):
        path = private / f"scan-{name}.jsonl"
        if not path.exists():
            continue
        rows = [json.loads(line) for line in path.open(encoding="utf-8")]
        if name == "hills":
            for label in sorted({r["label"] for r in rows}):
                doc["sets"][f"hills/{label}"] = summarise(r for r in rows if r["label"] == label)
        doc["sets"][name] = summarise(rows)
    timing = private / "timing.json"
    if timing.exists():
        t = json.loads(timing.read_text())
        ms = [x["ms"] for x in t]
        doc["time_per_reader_call_ms"] = {
            "calls": len(ms), "median": nearest_rank(ms, 50), "p95": nearest_rank(ms, 95), "p99": nearest_rank(ms, 99),
            "max": max(ms), "min": min(ms), "timed_out": sum(1 for x in t if x["why"] == "timed out"),
            "method": "nearest rank; one call at a time, one process, nothing cached",
        } if ms else {"calls": 0}
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    print(json.dumps(doc, indent=1, sort_keys=True))


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect")
    c.add_argument("--set", choices=("swechat", "hills"), required=True)
    c.add_argument("--specs")
    c.add_argument("--names")
    c.add_argument("--hills-dir")
    c.add_argument("--private", required=True)
    c.add_argument("--workers", type=int, default=6)
    t = sub.add_parser("time")
    t.add_argument("--private", required=True)
    r = sub.add_parser("report")
    r.add_argument("--private", required=True)
    r.add_argument("--out", required=True)
    a = ap.parse_args()
    {"collect": collect, "time": time_calls, "report": report}[a.cmd](a)


if __name__ == "__main__":
    main()
