#!/usr/bin/env python3
"""Automatic quality checks for the agent-map drawer, over many sessions. Writes one per-run report.

Per session:
  * spawn-link completeness: spawn calls with / without a child id, with / without the child's trace;
    orphan sub-agent traces (a trace no spawn call claims)
  * junk-node rate: file nodes whose raw word fails the general `looks_like_path` shape test, and file
    nodes that come only from shell parsing and never appear as a structured path argument in the session
  * unknown / other tool counts (by tool name: tool names are generic, never session content)
  * duplicate tool_use copies skipped, parse failures (JSON lines, shell parser fallbacks)
  * runtime and peak memory (tracemalloc), determinism (build twice, compare sha256 of every output)

The report holds counts only. Example junk words go to a separate file next to the report (outside git) to
help debugging; they are never copied into the repo.

Run:  python -I evaluation/lineage/quality.py --specs specs.json --out DIR [--draw multi|all|none]
specs.json: [{"name", "main", "format"?, "subagents"?, "group"?}]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import resource
import sys
import time
import tracemalloc
from collections import Counter, defaultdict

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.dirname(os.path.dirname(_HERE))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

from evaluation.lineage.agentmap import build, render, write_outputs  # noqa: E402
from evaluation.lineage.shellparse import looks_like_path  # noqa: E402


def _digest(texts):
    h = hashlib.sha256()
    for k in sorted(texts):
        h.update(k.encode())
        h.update(texts[k].encode("utf-8", "replace"))
    return h.hexdigest()


def check_session(spec, out_dir=None, draw="multi"):
    row = {"name": spec["name"], "group": spec.get("group", ""), "ok": True}
    try:
        tracemalloc.start()
        t0 = time.perf_counter()
        sess, g, stats, checks, other = build(spec["main"], spec.get("format", "auto"), spec.get("subagents"),
                                             spec["name"])
        data, texts = render(sess, g, stats, checks, other)
        t1 = time.perf_counter()
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        t2 = time.perf_counter()
        sess2, g2, s2, c2, o2 = build(spec["main"], spec.get("format", "auto"), spec.get("subagents"), spec["name"])
        _, texts2 = render(sess2, g2, s2, c2, o2)
        t3 = time.perf_counter()
    except Exception as exc:  # a crash is itself a finding; never hide it
        if tracemalloc.is_tracing():
            tracemalloc.stop()
        row.update(ok=False, error=type(exc).__name__)
        return row, []
    row["format"] = sess.format
    row["deterministic"] = _digest(texts) == _digest(texts2)
    row["seconds_traced"] = round(t1 - t0, 4)
    row["seconds"] = round(t3 - t2, 4)
    row["peak_mb"] = round(peak / 1e6, 2)
    row["bytes"] = os.path.getsize(spec["main"]) + sum(
        os.path.getsize(s["path"]) for s in (spec.get("subagents") or []) if s.get("path") and os.path.isfile(s["path"]))
    row["stats"] = stats
    row["other_tool_names"] = other
    row["counts"] = data["counts"]
    files = [n for n in data["nodes"] if n["kind"] == "file"]
    junk_shape = [n for n in files if not looks_like_path(n.get("raw") or "")]
    junk_strict = [n for n in files if not looks_like_path(n.get("raw") or "", strict=True)]
    shell_only = [n for n in files if n["bases"] == ["shell-parse"]]
    row["file_nodes"] = len(files)
    row["file_nodes_shell_only"] = len(shell_only)
    row["junk_shape"] = len(junk_shape)
    row["junk_shape_shell_only"] = sum(1 for n in junk_shape if n["bases"] == ["shell-parse"])
    row["junk_shape_strict_v1"] = len(junk_strict)
    kinds = defaultdict(set)
    for e in data["edges"]:
        for end in (e["src"], e["dst"]):
            if end.startswith("file:"):
                kinds[end].add(e["kind"])
    row["agents"] = stats.get("agents", 0)
    examples = [[(n.get("raw") or "")[:80], "+".join(n["bases"]), "+".join(sorted(kinds[n["id"]]))]
                for n in junk_shape][:20]
    if out_dir and (draw == "all" or (draw == "multi" and stats.get("agents", 0) > 1)):
        write_outputs(os.path.join(out_dir, "drawings", spec["name"]), texts)
    elif out_dir and draw != "none":
        write_outputs(os.path.join(out_dir, "drawings", spec["name"]), texts, which=("graph.json",))
    return row, examples


def aggregate(rows):
    ok = [r for r in rows if r["ok"]]
    S = Counter()
    for r in ok:
        for k, v in r["stats"].items():
            if isinstance(v, int):
                S[k] += v
    other = Counter()
    for r in ok:
        other.update(r["other_tool_names"])
    secs = sorted(r["seconds"] for r in ok)
    peaks = sorted(r["peak_mb"] for r in ok)
    total_bytes = sum(r["bytes"] for r in ok)

    def pct(a, b):
        return round(100.0 * a / b, 2) if b else None

    def q(xs, f):
        return xs[min(len(xs) - 1, int(f * len(xs)))] if xs else None

    files = sum(r["file_nodes"] for r in ok)
    agg = {
        "sessions": len(rows), "sessions_ok": len(ok), "crashes": len(rows) - len(ok),
        "formats": dict(sorted(Counter(r.get("format", "?") for r in ok).items())),
        "multi_agent_sessions": sum(1 for r in ok if r["agents"] > 1),
        "spawn_calls": S["spawn_calls"],
        "spawn_with_child_id": S["spawn_calls_with_child_id"],
        "spawn_without_child_id": S["spawn_calls_without_child_id"],
        "spawn_without_child_id_failed_call": S["spawn_calls_without_child_id_failed_call"],
        "spawn_without_child_id_no_result": S["spawn_calls_without_child_id_no_result"],
        "spawn_without_child_id_workflow_unlisted": S["spawn_calls_without_child_id_workflow_unlisted"],
        "spawn_with_child_trace": S["spawn_calls_with_child_trace"],
        "spawn_child_trace_absent": S["spawn_calls_child_trace_absent"],
        "spawn_link_pct": pct(S["spawn_calls_with_child_id"], S["spawn_calls"]),
        "orphan_subagent_traces": S["orphan_subagent_traces"],
        "orphan_reported_via_notification": S["orphan_reported_via_notification"],
        "spawn_link_disagreements": S["spawn_link_disagreements"],
        "async_without_notification": S["async_without_notification"],
        "file_nodes": files,
        "junk_shape": sum(r["junk_shape"] for r in ok),
        "junk_shape_pct": pct(sum(r["junk_shape"] for r in ok), files),
        "junk_shape_shell_only": sum(r["junk_shape_shell_only"] for r in ok),
        "junk_shape_strict_v1": sum(r["junk_shape_strict_v1"] for r in ok),
        "junk_shape_strict_v1_pct": pct(sum(r["junk_shape_strict_v1"] for r in ok), files),
        "file_nodes_shell_only": sum(r["file_nodes_shell_only"] for r in ok),
        "shell_only_pct": pct(sum(r["file_nodes_shell_only"] for r in ok), files),
        "tool_calls": S["tool_calls"], "other_tool_calls": S["other_tool_calls"],
        "no_effect_tool_calls": S["no_effect_tool_calls"],
        "other_tool_pct": pct(S["other_tool_calls"], S["tool_calls"]),
        "top_other_tools": other.most_common(15),
        "duplicate_tool_use_copies_skipped": S["duplicate_tool_use_copies_skipped"],
        "parse_failures_json_line": S["parse_failures_json_line"],
        "tool_results_without_call": S["tool_results_without_call"],
        "shell_commands": S["shell_commands"],
        "shell_parser": {k[len("shell_parser_"):]: v for k, v in sorted(S.items()) if k.startswith("shell_parser_")},
        "shell_words_skipped": {k[len("shell_words_skipped_"):]: v for k, v in sorted(S.items())
                                if k.startswith("shell_words_skipped_")},
        "unsupported_format": S["unsupported_format"],
        "deterministic": sum(1 for r in ok if r["deterministic"]),
        "seconds_total": round(sum(secs), 2), "seconds_median": q(secs, 0.5), "seconds_p95": q(secs, 0.95),
        "seconds_max": secs[-1] if secs else None,
        "mb_per_second": round(total_bytes / 1e6 / sum(secs), 2) if secs and sum(secs) else None,
        "input_mb": round(total_bytes / 1e6, 1),
        "peak_mb_median": q(peaks, 0.5), "peak_mb_max": peaks[-1] if peaks else None,
        "process_maxrss_mb": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1e6 if sys.platform == "darwin" else 1e3), 1),
    }
    return agg


def run(specs, out_dir, draw="multi", label=""):
    os.makedirs(out_dir, exist_ok=True)
    rows, junk = [], {}
    by_group = defaultdict(list)
    for i, spec in enumerate(specs):
        row, ex = check_session(spec, out_dir, draw)
        rows.append(row)
        by_group[row["group"]].append(row)
        if ex:
            junk[spec["name"]] = ex
        if (i + 1) % 200 == 0:
            print(f"  {i + 1}/{len(specs)}", file=sys.stderr, flush=True)
    report = {"label": label, "all": aggregate(rows),
              "by_group": {g: aggregate(rs) for g, rs in sorted(by_group.items())},
              "sessions": rows}
    with open(os.path.join(out_dir, "report.json"), "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=1, sort_keys=True)
    with open(os.path.join(out_dir, "junk_examples_PRIVATE.json"), "w", encoding="utf-8") as fh:
        json.dump(junk, fh, indent=1, sort_keys=True)
    return report


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--specs", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--draw", default="multi", choices=["multi", "all", "none", "json"])
    ap.add_argument("--label", default="")
    a = ap.parse_args(argv)
    with open(a.specs, encoding="utf-8") as fh:
        specs = json.load(fh)
    rep = run(specs, a.out, a.draw, a.label)
    print(json.dumps(rep["all"], indent=1, sort_keys=True))


if __name__ == "__main__":
    main()
