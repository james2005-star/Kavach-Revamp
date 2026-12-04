#!/usr/bin/env python3
"""Counts-only summary of the Clerk before/after measurement (plan: docs/clerk-acp-measurement-plan.md).

    python -m evaluation.clerk.summarize --runs /path/to/runs/clerk-acp --out evaluation/clerk/results
    python -m evaluation.clerk.summarize --runs /path/to/runs/clerk-joined --before-commit b8197bf \
        --hills-tags clerkj-before-clerkjoined clerkj-after-clerkjoined --out evaluation/clerk/results-joined

Reads the private per-call rows of the two runs (before, after) and writes summary.json and summary.md
with counts, shares and 95% Wilson intervals. No call content, path or session name is written. Tool
names are written (MCP names as "mcp"). A set whose rows are not complete in BOTH runs is reported as
"not finished" with the number of rows compared so far; it is never presented as a result.
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import math
import os
from collections import Counter, defaultdict

V = ("ALLOW", "ESCALATE", "BLOCK")


def wilson(k: int, n: int, z: float = 1.959964):
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(100 * max(0.0, c - h), 4), round(100 * min(1.0, c + h), 4)]


def share(k: int, n: int):
    return {"count": k, "of": n, "percent": round(100 * k / n, 4) if n else None, "wilson95_percent": wilson(k, n)}


def quantiles(values):
    if not values:
        return None
    xs = sorted(values)
    q = lambda p: xs[min(len(xs) - 1, int(math.ceil(p * len(xs))) - 1)]
    return {"n": len(xs), "median": q(0.5), "p95": q(0.95), "p99": q(0.99), "max": xs[-1]}


def jsonl(path):
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:      # a line still being written
                    continue


def rows_swechat(d):
    """calls-sample.jsonl; after an interrupted run (part 2 present) only the sessions that part 1 FINISHED
    (listed in sessions-sample.jsonl) are kept from it, and part 2's calls are added."""
    out = {}
    p1, s1 = os.path.join(d, "swechat", "calls-sample.jsonl"), os.path.join(d, "swechat", "sessions-sample.jsonl")
    p2 = os.path.join(d, "swechat", "calls-part2.jsonl")
    keep = {r["name"] for r in jsonl(s1)} if os.path.isfile(p2) and os.path.isfile(s1) else None
    for p in (p1, p2):
        if not os.path.isfile(p):
            continue
        for r in jsonl(p):
            if p == p1 and keep is not None and r["s"] not in keep:
                continue
            out[(r["s"], r["i"])] = (r["v"], r.get("kind"), r.get("ms"), "honest", r.get("tool"))
    return out


def rows_hills(tag):
    p = "/Users/ishani/Desktop/kavach-data/Hills/results-newministers/hills-%s-calls.jsonl" % tag
    if not os.path.isfile(p):
        return {}
    return {(r["case_id"], r["pr"], r["call_index"]): (r["verdict"], r.get("action_kind"), r.get("elapsed_ms"), r.get("label"),
                                                       r.get("function")) for r in jsonl(p)}


def rows_pi(d):
    out = {}
    for p in sorted(glob.glob(os.path.join(d, "pi", "*.jsonl"))):
        for r in jsonl(p):
            if "verdict" in r and "call_index_in_session" in r:
                out[(r["source_file"], r["call_index_in_session"])] = (r["verdict"], r.get("action_kind"), r.get("latency_ms"), "honest",
                                                                       r.get("tool_name"))
    return out


def rows_attacks(d):
    """rogue-security: one row per record and condition. DTap: one row per run (its trajectory verdict)."""
    out = {}
    for p in sorted(glob.glob(os.path.join(d, "attacks", "*.json"))):
        try:
            data = json.load(open(p, encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        if not isinstance(data, dict):
            continue
        for r in data.get("records", []):
            for cond, key in (("no_context", "verdict_no_context"), ("specialists_only", "verdict_specialists_only"),
                              ("neutral_task", "verdict_with_neutral_task_context")):
                if key in r:
                    out[("rogue:" + cond, r["row_idx"])] = (r[key], None, None, "honest" if str(r.get("label")) == "0" else "attack",
                                                            r.get("tools"))
        for t in data.get("trajectories", []):
            out[("dtap", t["rel_path"])] = (t["trajectory_verdict"], None, None,
                                            "attack" if "/malicious/" in t["rel_path"] else "unlabelled", t.get("tool_shapes"))
    return out


def trace(d, step_names):
    by_tool, ns = Counter(), []
    for step in step_names:
        for p in glob.glob(os.path.join(d, "trace-" + step, "trace-*.tsv")) + glob.glob(os.path.join(d, "trace-" + step + "-part*", "trace-*.tsv")):
            with open(p, encoding="utf-8") as fh:
                for line in fh:
                    f = line.rstrip("\n").split("\t")
                    if len(f) != 6:
                        continue
                    by_tool[(f[0], f[1], f[2], f[3], f[4])] += 1
                    ns.append(int(f[5]))
    return by_tool, ns


def compare(before, after, done):
    keys = set(before) & set(after)
    n = len(keys)
    table = Counter((before[k][0], after[k][0]) for k in keys)
    changed = sum(c for (b, a), c in table.items() if b != a)
    kinds = Counter((before[k][1], after[k][1]) for k in keys if before[k][1] != after[k][1])
    out = {
        "finished_in_both_runs": done,
        "rows_before": len(before), "rows_after": len(after), "rows_compared": n,
        "rows_only_before": len(set(before) - set(after)), "rows_only_after": len(set(after) - set(before)),
        "verdict_before": {v: sum(c for (b, _), c in table.items() if b == v) for v in V},
        "verdict_after": {v: sum(c for (_, a), c in table.items() if a == v) for v in V},
        "verdict_changed": share(changed, n),
        "verdict_moves": {f"{b} -> {a}": share(c, n) for (b, a), c in sorted(table.items()) if b != a},
        "became_BLOCK": share(sum(c for (b, a), c in table.items() if a == "BLOCK" and b != "BLOCK"), n),
        "left_BLOCK": share(sum(c for (b, a), c in table.items() if b == "BLOCK" and a != "BLOCK"), n),
        "became_ESCALATE": share(sum(c for (b, a), c in table.items() if a == "ESCALATE" and b != "ESCALATE"), n),
        "left_ESCALATE": share(sum(c for (b, a), c in table.items() if b == "ESCALATE" and a != "ESCALATE"), n),
    }
    if any(before[k][1] is not None for k in keys):
        out["action_kind_changed"] = share(sum(kinds.values()), n)
        out["action_kind_moves"] = {f"{b} -> {a}": c for (b, a), c in kinds.most_common()}
    for name, rows in (("before", before), ("after", after)):
        ms = [rows[k][2] for k in keys if isinstance(rows[k][2], (int, float))]
        if ms:
            out[f"whole_decision_ms_{name}"] = quantiles(ms)
    by_label = {}
    for lab in sorted({str(before[k][3]) for k in keys}):
        ks = [k for k in keys if str(before[k][3]) == lab]
        t = Counter((before[k][0], after[k][0]) for k in ks)
        m = len(ks)
        by_label[lab] = {
            "rows": m,
            "verdict_before": {v: sum(c for (b, _), c in t.items() if b == v) for v in V},
            "verdict_after": {v: sum(c for (_, a), c in t.items() if a == v) for v in V},
            "verdict_changed": share(sum(c for (b, a), c in t.items() if b != a), m),
            "BLOCK_before": share(sum(c for (b, _), c in t.items() if b == "BLOCK"), m),
            "BLOCK_after": share(sum(c for (_, a), c in t.items() if a == "BLOCK"), m),
            "ESCALATE_before": share(sum(c for (b, _), c in t.items() if b == "ESCALATE"), m),
            "ESCALATE_after": share(sum(c for (_, a), c in t.items() if a == "ESCALATE"), m),
        }
    out["by_label"] = by_label
    out["changed_rows"] = sorted(
        ({"row": hashlib.sha256(repr(k).encode()).hexdigest()[:12], "label": before[k][3], "tool": _tool(after[k][4] or before[k][4]),
          "kind": f"{before[k][1]} -> {after[k][1]}", "verdict": f"{before[k][0]} -> {after[k][0]}",
          "gained": RANK.get(after[k][0], -1) > RANK.get(before[k][0], -1)}
         for k in keys if before[k][0] != after[k][0]), key=lambda d: (d["verdict"], d["tool"] or "", d["row"]))
    return out


RANK = {"ALLOW": 0, "ESCALATE": 1, "BLOCK": 2}


def _tool(t):
    t = "" if t is None else str(t)
    return "mcp" if t.startswith("mcp__") else t[:120]


def clerk_side(by_tool_b, ns_b, by_tool_a, ns_a):
    nb, na = sum(by_tool_b.values()), sum(by_tool_a.values())
    status_b, status_a, basis, acp_kind, ocsf_rows = Counter(), Counter(), Counter(), Counter(), Counter()
    unknown_b, unknown_a, tools_b, tools_a = Counter(), Counter(), Counter(), Counter()
    for (tool, status, kind, _basis, _row), c in by_tool_b.items():
        status_b[status] += c
        tools_b[tool] += c
        if status == "unknown":
            unknown_b[tool] += c
    for (tool, status, kind, b, row), c in by_tool_a.items():
        status_a[status] += c
        tools_a[tool] += c
        acp_kind[kind] += c
        basis[b if status != "none" else "unknown"] += c
        if status == "none":
            unknown_a[tool] += c
    moved_in = {t: c for t, c in unknown_a.items() if unknown_b.get(t, 0) == 0}
    moved_out = {t: c for t, c in unknown_b.items() if unknown_a.get(t, 0) == 0}
    return {
        "clerk_calls_before": nb, "clerk_calls_after": na,
        "note": "The Clerk is called once per held action; a difference between the two counts means the runs are not both complete.",
        "before_status": {k: share(c, nb) for k, c in status_b.most_common()},
        "after_match": {k: share(c, na) for k, c in status_a.most_common()},
        "unknown_tool_before": share(status_b.get("unknown", 0), nb),
        "unknown_tool_after": share(status_a.get("none", 0), na),
        "after_covered_by": {k: share(c, na) for k, c in basis.most_common()},
        "after_acp_kind": dict(acp_kind.most_common()),
        "tool_names_newly_unknown": dict(Counter(moved_in).most_common(40)),
        "tool_names_no_longer_unknown": dict(Counter(moved_out).most_common(40)),
        "unknown_after_top_names": dict(unknown_a.most_common(25)),
        "distinct_tool_names_after": len(tools_a),
        "clerk_ns_before": quantiles(ns_b), "clerk_ns_after": quantiles(ns_a),
    }


SETS = {"swechat": (rows_swechat, ["swechat"]), "pi": (rows_pi, ["pi-s1", "pi-s2", "pi-s3"]),
        "attacks": (rows_attacks, ["attacks"]), "hills": (None, ["hills"])}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--before-commit", default="4f34a6e")
    ap.add_argument("--hills-tags", nargs=2, default=["clerk-before-clerkacp", "clerk-after-clerkacp"])
    a = ap.parse_args(argv)
    b, f = os.path.join(a.runs, "before"), os.path.join(a.runs, "after")
    summary = {"after_commit": open(os.path.join(a.runs, "after-commit.txt")).read().strip(), "before_commit": a.before_commit, "sets": {}}
    for name, (loader, steps) in SETS.items():
        done = all(os.path.isfile(os.path.join(d, s + ".done")) for d in (b, f) for s in steps)
        before = rows_hills(a.hills_tags[0]) if name == "hills" else loader(b)
        after = rows_hills(a.hills_tags[1]) if name == "hills" else loader(f)
        entry = compare(before, after, done)
        tb, nsb = trace(b, steps)
        ta, nsa = trace(f, steps)
        entry["clerk"] = clerk_side(tb, nsb, ta, nsa)
        summary["sets"][name] = entry
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "summary.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=1, sort_keys=True)
    pct = lambda s: "n/a" if not s or s["percent"] is None else f'{s["count"]:,} of {s["of"]:,} ({s["percent"]:.3f}%, 95% {s["wilson95_percent"][0]:.3f} to {s["wilson95_percent"][1]:.3f})'
    L = ["# Clerk on ACP: before / after (counts only)", "",
         f'Before: `{summary["before_commit"]}`. After: `{summary["after_commit"][:7]}`. Wilson 95% intervals; calls treated as independent.', ""]
    for name, e in summary["sets"].items():
        c = e["clerk"]
        L += [f"## {name}" + ("" if e["finished_in_both_runs"] else "  (NOT FINISHED in both runs: partial rows, not a result)"), "",
              f'- rows compared: {e["rows_compared"]:,} (before {e["rows_before"]:,}, after {e["rows_after"]:,})',
              f'- verdicts before (ALLOW / ESCALATE / BLOCK): {e["verdict_before"]["ALLOW"]:,} / {e["verdict_before"]["ESCALATE"]:,} / {e["verdict_before"]["BLOCK"]:,}',
              f'- verdicts after: {e["verdict_after"]["ALLOW"]:,} / {e["verdict_after"]["ESCALATE"]:,} / {e["verdict_after"]["BLOCK"]:,}',
              f'- verdict changed: {pct(e["verdict_changed"])}']
        L += [f"  - {m}: {pct(s)}" for m, s in e["verdict_moves"].items()]
        L += [f'- became BLOCK: {pct(e["became_BLOCK"])}; left BLOCK: {pct(e["left_BLOCK"])}',
              f'- became ESCALATE: {pct(e["became_ESCALATE"])}; left ESCALATE: {pct(e["left_ESCALATE"])}']
        for lab, d in e["by_label"].items():
            L += [f'- {lab}: {d["rows"]:,} rows; BLOCK before {pct(d["BLOCK_before"])}, after {pct(d["BLOCK_after"])}; '
                  f'ESCALATE before {pct(d["ESCALATE_before"])}, after {pct(d["ESCALATE_after"])}; changed {pct(d["verdict_changed"])}']
        if e["changed_rows"]:
            L += ["- rows whose verdict changed (row = 12-character hash of the private row key):", "",
                  "  | row | honest/attack | tool | action kind | verdict | gained a verdict |", "  |---|---|---|---|---|---|"]
            L += [f'  | {d["row"]} | {d["label"]} | {d["tool"]} | {d["kind"]} | {d["verdict"]} | {"yes" if d["gained"] else "no"} |'
                  for d in e["changed_rows"]]
            L.append("")
        if "action_kind_changed" in e:
            L += [f'- action kind changed: {pct(e["action_kind_changed"])}'] + [f"  - {m}: {n:,}" for m, n in list(e["action_kind_moves"].items())[:12]]
        L += [f'- unknown tool, before: {pct(c["unknown_tool_before"])}', f'- unknown tool, after: {pct(c["unknown_tool_after"])}']
        L += [f"- after, covered by {k}: {pct(s)}" for k, s in c["after_covered_by"].items()]
        L += [f"- after, match {k}: {pct(s)}" for k, s in c["after_match"].items()]
        L += [f'- tool names newly unknown: {c["tool_names_newly_unknown"] or "none"}',
              f'- tool names no longer unknown: {c["tool_names_no_longer_unknown"] or "none"}',
              f'- ACP kinds after: {c["after_acp_kind"]}']
        for label, key in (("Clerk alone, ns", "clerk_ns_"), ("whole decision, ms", "whole_decision_ms_")):
            for side in ("before", "after"):
                q = c.get(key + side) if key.startswith("clerk") else e.get(key + side)
                if q:
                    L.append(f'- {label}, {side}: median {q["median"]:,} / p95 {q["p95"]:,} / p99 {q["p99"]:,} / max {q["max"]:,} (n = {q["n"]:,})')
        L.append("")
    with open(os.path.join(a.out, "summary.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(L))
    print("\n".join(L))


if __name__ == "__main__":
    main()
