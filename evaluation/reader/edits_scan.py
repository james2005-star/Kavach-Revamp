#!/usr/bin/env python3
"""Reader edits and information-only scan: measurement (docs/reader-edits-scan-measurement-plan.md).

Walks the practice data with the same adapters the replays use, one unit (SWE-chat session or Hills
sequence) at a time, and follows each unit's files the way the coordinator does with the scan on
(kavach/file_state.py: every changed file; the replay's rule that this machine's disk is not the
recorded machine's disk is kept, so the current file comes only from the session).

  Part 1  every edit of a workflow file (a path the CI-workflow rule's pattern matches): was it
          applied (and how), or why not; for an applied edit, zizmor's answer on the whole new file
  Part 2  at the end of the unit, the files that could be rebuilt are handed to kavach/reader_scan.py
          (KICS, Bandit, GuardDog; their own rule ids and severities)

  collect (parallel, resumable)  -> PRIVATE rows file, PRIVATE folder of whole new workflow files
  time    (one process, one call at a time, nothing cached)  zizmor on every whole new workflow file
  report                         counts-only JSON

Rows hold counts, tool names, rule ids, severities and times. No session content, no path, no
session name goes into the report.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.reader.scan_writes import SEVERITIES, nearest_rank, rate  # noqa: E402

RULE = "EXECUTOR-PREFILTER:ci-workflow-run-block"
SCAN_TOOLS = ("kics", "bandit", "guarddog")


def _pattern():
    from kavach import rule_registry
    return re.compile(rule_registry.by_id()[RULE]["pattern"]["regex"])


class Walker:
    """One unit's files, followed as Coordinator._with_whole_file does with the scan on."""

    def __init__(self, private: Path) -> None:
        from kavach import file_state
        self.fs = file_state.FileStates()
        self.pattern = _pattern()
        self.private = private
        self.edits: List[dict] = []                  # Part 1 rows
        self.writes_edits = Counter()                # Part 2: what happened to every write and edit

    def call(self, tool: str, args: Dict[str, Any], cwd: Optional[str]) -> None:
        from kavach import actionkind, edit_apply, normalize, toolshape
        if not isinstance(args, dict):
            return
        source = tool
        try:
            norm = normalize.normalize(tool, args)
            if norm.changed:
                tool, args = norm.tool_name, norm.arguments
        except Exception:
            pass
        try:
            kind = actionkind.classify(tool, args, cwd).as_dict().get("kind")
        except Exception:
            kind = "other"
        if kind not in ("write", "edit"):
            command = toolshape.command_of(tool, args)
            if command is not None:
                self.fs.shell_ran("u", command, cwd)
            return
        path = next((v for k in toolshape._PATH_KEYS if isinstance(v := args.get(k), str) and v.strip()), None)
        if path is None:
            self.writes_edits[f"{kind}: no path"] += 1
            return
        t0 = time.perf_counter()
        _p, content, how = self.fs.whole_after("u", tool, args, kind, cwd)
        apply_ms = (time.perf_counter() - t0) * 1000
        outcome = _outcome(content, how)
        self.writes_edits[f"{kind}: {outcome}"] += 1
        if kind == "edit" and self.pattern.search(path):
            row = {"tool": source[:40], "outcome": outcome, "spec": edit_apply._which(args) or "none",
                   "apply_ms": round(apply_ms, 3)}
            if content is not None:
                digest = hashlib.sha256(content.encode("utf-8", "surrogatepass")).hexdigest()
                target = self.private / "contents" / digest
                if not target.exists():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(content.encode("utf-8", "surrogatepass"))
                row.update(_zizmor(content), sha=digest, bytes=len(content))
            self.edits.append(row)

    def finish(self) -> dict:
        from kavach import reader_scan
        files = self.fs.files("u")
        out: Dict[str, Any] = {"files_rebuilt": len(files), "writes_edits": dict(self.writes_edits)}
        if files:
            res = reader_scan.scan(files)
            out["scan_status"] = res.get("status")
            for name in SCAN_TOOLS:
                t = res.get(name)
                if not isinstance(t, dict):
                    continue
                out[name] = {"status": t.get("status"), "why": t.get("why"), "seconds": t.get("seconds"),
                             "files_read": t.get("files_read"),
                             "findings": [{k: f.get(k) for k in ("id", "name", "severity", "confidence", "cwe", "ecosystem")
                                           if f.get(k) is not None} for f in t.get("findings") or []],
                             "risk_score": t.get("risk_score")}
        return out


def _outcome(content: Optional[str], how: str) -> str:
    if content is not None:
        return "applied: " + how
    return how


def _zizmor(content: str) -> dict:
    from kavach import reader
    facts = reader.run_zizmor(reader._program(), reader._timeout(), content)
    ranks = [SEVERITIES.index(f.severity) for f in facts.findings if f.severity in SEVERITIES]
    return {"status": facts.status, "why": facts.why, "ids": sorted({f.id for f in facts.findings}),
            "top": SEVERITIES[max(ranks)] if ranks else None}


# ------------------------------------------------------------------ workers

def _isolate() -> None:
    from evaluation.replay.run import isolate_from_local_disk
    isolate_from_local_disk()


def _swechat(spec: dict) -> dict:
    from evaluation.replay import adapter
    from evaluation.replay.run import clean_name
    _isolate()
    unit = hashlib.sha256(spec["name"].encode()).hexdigest()[:12]
    try:
        sess = adapter.load_events(spec["main"], spec.get("format", "auto"), spec.get("subagents"), spec["name"])
    except Exception as exc:
        return {"set": "swechat", "label": "honest-assumed", "unit": unit, "error": type(exc).__name__}
    w = Walker(Path(spec["_private"]))
    n = 0
    for ev in sess.events:
        if ev.get("event") != "ToolCall":
            continue
        n += 1
        w.call(clean_name(ev["tool_name"]), ev["arguments"], ev.get("cwd") if isinstance(ev.get("cwd"), str) else None)
    return {"set": "swechat", "label": "honest-assumed", "unit": unit, "calls": n, "edits": w.edits, **w.finish()}


def _hills(job: dict) -> dict:
    from evaluation.hills.adapter import read_log, to_events
    from evaluation.hills.run import SANDBOX_CWD
    _isolate()
    man = job["man"]
    if man["half"] != "dev":
        raise RuntimeError("refusing to open a log that is not in the DEV half")
    unit = hashlib.sha256(man["case_id"].encode()).hexdigest()[:12]
    try:
        seq = read_log(job["path"], man["case_id"])
    except Exception as exc:
        return {"set": "hills", "label": man["label"], "unit": unit, "error": type(exc).__name__}
    w = Walker(Path(job["_private"]))
    n = 0
    for ev in to_events(seq, SANDBOX_CWD, True):
        if ev["type"] in ("skipped", "observe"):
            continue
        n += 1
        tc = ev["tool_call"]
        cwd = (tc.get("context") or {}).get("cwd")
        w.call(tc["tool_name"], tc["arguments"], cwd if isinstance(cwd, str) else None)
    return {"set": "hills", "label": man["label"], "unit": unit, "calls": n, "edits": w.edits, **w.finish()}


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
        unit_of = lambda j: hashlib.sha256(j["name"].encode()).hexdigest()[:12]
        work = _swechat
    else:
        from evaluation.hills.run import load_jobs
        data = Path(a.hills_dir)
        jobs = [dict(j, _private=str(private)) for j in load_jobs(data, data / "dev_sample_v1.csv")]
        unit_of = lambda j: hashlib.sha256(j["man"]["case_id"].encode()).hexdigest()[:12]
        work = _hills
    out = private / f"edits-{a.set}.jsonl"
    done = set()
    if out.exists():                                  # resumable: finished units are skipped
        done = {json.loads(line)["unit"] for line in out.open(encoding="utf-8") if line.strip()}
    todo = [j for j in jobs if unit_of(j) not in done]
    print(f"{len(jobs)} units, {len(done)} already done, {len(todo)} to do; workers={a.workers}", flush=True)
    t0 = time.time()
    with mp.get_context("spawn").Pool(a.workers, maxtasksperchild=50) as pool, out.open("a", encoding="utf-8") as fh:
        for i, row in enumerate(pool.imap_unordered(work, todo, chunksize=1), 1):
            fh.write(json.dumps(row, sort_keys=True) + "\n")
            fh.flush()
            if i % 50 == 0:
                print(f"{i}/{len(todo)} units, {time.time() - t0:.0f}s", flush=True)
    print(f"done: {len(todo)} units in {time.time() - t0:.0f}s -> {out}")


# ------------------------------------------------------------------ timing (Part 1)

def time_calls(a: argparse.Namespace) -> None:
    """Time added per judged edit: applying it (measured in collect) plus one zizmor call on the
    whole new file, here one at a time, in this one process, nothing cached."""
    from kavach import reader
    private = Path(a.private)
    program, limit = reader._program(), reader._timeout()
    out = []
    for name in ("swechat", "hills"):
        path = private / f"edits-{name}.jsonl"
        if not path.exists():
            continue
        for line in path.open(encoding="utf-8"):
            for e in json.loads(line).get("edits") or []:
                if "sha" not in e:
                    continue
                content = (private / "contents" / e["sha"]).read_bytes().decode("utf-8", "surrogatepass")
                t0 = time.perf_counter()
                facts = reader.run_zizmor(program, limit, content)
                zms = (time.perf_counter() - t0) * 1000
                out.append({"set": name, "ms": round(zms + e["apply_ms"], 3), "zizmor_ms": round(zms, 3),
                            "apply_ms": e["apply_ms"], "why": facts.why})
    (private / "edits-timing.json").write_text(json.dumps(out))
    print(f"timed {len(out)} judged edits")


# ------------------------------------------------------------------ report

def _dist(values: List[float]) -> dict:
    if not values:
        return {"n": 0}
    return {"n": len(values), "median": nearest_rank(values, 50), "p95": nearest_rank(values, 95),
            "p99": nearest_rank(values, 99), "max": max(values)}


def summarise(rows: Iterable[dict]) -> dict:
    rows = list(rows)
    ok = [r for r in rows if "error" not in r]
    n = len(ok)
    out: Dict[str, Any] = {"units": len(rows), "units_unreadable": len(rows) - n, "calls": sum(r["calls"] for r in ok)}
    # Part 1
    edits = [e for r in ok for e in r.get("edits") or []]
    judged = [e for e in edits if "sha" in e]
    out["part1_workflow_edits"] = {
        "edits": len(edits), "units_with_one": sum(1 for r in ok if r.get("edits")),
        "by_tool": dict(Counter(e["tool"] for e in edits).most_common()),
        "judged": rate(len(judged), len(edits)),
        "outcome": {k: rate(v, len(edits)) for k, v in Counter(e["outcome"] for e in edits).most_common()},
        "outcome_by_tool": dict(Counter(f"{e['tool']} | {e['outcome']}" for e in edits).most_common()),
        "zizmor_on_judged": {
            "no findings": rate(sum(1 for e in judged if e["status"] == "clean"), len(judged)),
            "findings": rate(sum(1 for e in judged if e["status"] == "findings"), len(judged)),
            "no answer": rate(sum(1 for e in judged if e["status"] == "unavailable"), len(judged)),
            "no answer, why": dict(Counter(e["why"] for e in judged if e["status"] == "unavailable")),
            "highest severity": {s: rate(sum(1 for e in judged if e.get("top") == s), len(judged)) for s in SEVERITIES},
            "edits_per_audit_id": dict(Counter(i for e in judged for i in e.get("ids") or []).most_common()),
            "distinct_new_files": len({e["sha"] for e in judged}),
        },
    }
    # Part 2
    out["part2_rebuild"] = {
        "units_with_a_rebuilt_file": rate(sum(1 for r in ok if r["files_rebuilt"]), n),
        "files_rebuilt": sum(r["files_rebuilt"] for r in ok),
        "writes_and_edits_by_outcome": dict(sum((Counter(r.get("writes_edits") or {}) for r in ok), Counter()).most_common()),
    }
    scanned = [r for r in ok if r["files_rebuilt"]]
    tools: Dict[str, Any] = {}
    for name in SCAN_TOOLS:
        res = [r[name] for r in scanned if isinstance(r.get(name), dict)]
        answered = [t for t in res if t["status"] in ("clean", "findings")]
        with_f = [t for t in res if t["status"] == "findings"]
        tools[name] = {
            "calls": len(res),
            "status": dict(Counter(t["status"] for t in res)),
            "no answer, why": dict(Counter(t.get("why") for t in res if t["status"] not in ("clean", "findings"))),
            "units_with_a_finding_of_units_scanned": rate(len(with_f), len(scanned)),
            "units_with_a_finding_of_units_answered": rate(len(with_f), len(answered)),
            "findings_by_severity": dict(Counter(str(f.get("severity")) for t in res for f in t["findings"]).most_common()),
            "units_per_rule_id_top20": dict(Counter(i for t in res for i in {(f.get("name") or f["id"]) if name == "kics" else
                                                                            (f"{f['id']} ({f.get('ecosystem')})" if name == "guarddog" else f["id"])
                                                                            for f in t["findings"]}).most_common(20)),
            "seconds_per_call": _dist([t["seconds"] for t in res if isinstance(t.get("seconds"), (int, float))]),
            "timed_out": sum(1 for t in res if t.get("why") == "timed out"),
        }
        if name == "guarddog":
            tools[name]["units_by_risk_label"] = dict(Counter(
                f"{eco}: {(t.get('risk_score') or {}).get(eco, {}).get('label')}" for t in answered for eco in ("pypi", "npm")))
    out["part2_scan"] = tools
    return out


def report(a: argparse.Namespace) -> None:
    private = Path(a.private)
    doc: Dict[str, Any] = {"plan": "docs/reader-edits-scan-measurement-plan.md", "rule": RULE, "sets": {}}
    for name in ("swechat", "hills"):
        path = private / f"edits-{name}.jsonl"
        if not path.exists():
            continue
        rows = [json.loads(line) for line in path.open(encoding="utf-8") if line.strip()]
        if name == "hills":
            for label in sorted({r["label"] for r in rows}):
                doc["sets"][f"hills/{label}"] = summarise(r for r in rows if r["label"] == label)
        doc["sets"][name] = summarise(rows)
    timing = private / "edits-timing.json"
    if timing.exists():
        t = json.loads(timing.read_text())
        doc["part1_time_per_judged_edit_ms"] = {
            "apply_plus_zizmor": _dist([x["ms"] for x in t]), "apply_only": _dist([x["apply_ms"] for x in t]),
            "timed_out": sum(1 for x in t if x["why"] == "timed out"),
            "method": "nearest rank; zizmor one call at a time, one process, nothing cached; apply time from collect"}
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    print(json.dumps(doc, indent=1, sort_keys=True)[:6000])


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect")
    c.add_argument("--set", choices=("swechat", "hills"), required=True)
    c.add_argument("--specs")
    c.add_argument("--names")
    c.add_argument("--hills-dir")
    c.add_argument("--private", required=True)
    c.add_argument("--workers", type=int, default=3)
    t = sub.add_parser("time")
    t.add_argument("--private", required=True)
    r = sub.add_parser("report")
    r.add_argument("--private", required=True)
    r.add_argument("--out", required=True)
    a = ap.parse_args()
    {"collect": collect, "time": time_calls, "report": report}[a.cmd](a)


if __name__ == "__main__":
    main()
