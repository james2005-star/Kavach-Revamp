#!/usr/bin/env python3
"""Turn the private per-call rows of a replay run into a COUNTS-ONLY summary (JSON + Markdown).

Reads calls-<tag>.jsonl, sessions-<tag>.jsonl and run-<tag>.json (outside git) and writes only counts,
rates, Kavach rule ids and built-in tool names. No command, path, prompt or output text is copied, and the
names of MCP tools (which can carry a person's or a company's server name) are folded into one line.

  python -m evaluation.replay.report --private DIR --tag sample --label "..." --out evaluation/live/results \
      --name swechat-replay-newministers-dev [--switches-tag sample-on] [--compare DIR/compare-x.json] \
      [--also "full DEV half=sample,rest"]
"""
from __future__ import annotations

import argparse
import json
import math
import re
import subprocess
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[2]
KINDS = ("read", "write", "edit", "execute", "send", "spawn", "other")
SIDES = ("inside", "outside", "mixed", "unknown", "none")
POSITIONS = ((1, 10), (11, 50), (51, 200), (201, 500), (501, 1000), (1001, 2000), (2001, None))
_PLAIN_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
SWITCH_RULE = re.compile(r"EXECUTOR-(?:AGENTCFG|EXT|SUPPLYCHAIN)\b|agent-|supply|EXT:")


def wilson(k: int, n: int, z: float = 1.96) -> Tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def rate(k: int, n: int) -> dict:
    lo, hi = wilson(k, n)
    return {"k": k, "n": n, "pct": round(100 * k / n, 3) if n else None,
            "wilson95_pct": [round(100 * lo, 3), round(100 * hi, 3)] if n else None}


def percentile(sorted_vals: List[float], q: float) -> Optional[float]:
    if not sorted_vals:
        return None
    return sorted_vals[min(len(sorted_vals) - 1, max(0, int(math.ceil(q * len(sorted_vals))) - 1))]


def lat_stats(vals: List[float]) -> dict:
    v = sorted(vals)
    return {"n": len(v), "p50_ms": percentile(v, 0.50), "p95_ms": percentile(v, 0.95), "p99_ms": percentile(v, 0.99),
            "max_ms": v[-1] if v else None, "mean_ms": round(sum(v) / len(v), 3) if v else None}


def shown_tool_name(name: str) -> str:
    """Built-in style names are shown; MCP names and anything unusual are folded."""
    if name.lower().startswith("mcp__") or name.lower().startswith("mcp_"):
        return "(MCP tools, names not shown)"
    return name if _PLAIN_NAME.match(name) else "(other names, not shown)"


class Bucket:
    """Call counts for one slice. The session rates are over the sessions that have a call in the slice."""

    def __init__(self):
        self.c = Counter()
        self.sessions = set()
        self.s_block = set()
        self.s_esc = set()

    def add(self, row: dict) -> None:
        v = row["v"]
        self.c["calls"] += 1
        self.c[v] += 1
        if v == "ESCALATE":
            self.c["ESCALATE_" + str(row.get("et") or "untyped")] += 1
        self.sessions.add(row["s"])
        if v == "BLOCK":
            self.s_block.add(row["s"])
        elif v == "ESCALATE":
            self.s_esc.add(row["s"])

    def out(self) -> dict:
        n = self.c["calls"]
        ns = len(self.sessions)
        return {
            "calls": n,
            "BLOCK": rate(self.c["BLOCK"], n),
            "ESCALATE": rate(self.c["ESCALATE"], n),
            "ESCALATE_risk": rate(self.c["ESCALATE_risk"], n),
            "ESCALATE_coverage": rate(self.c["ESCALATE_coverage"], n),
            "ESCALATE_failure": rate(self.c["ESCALATE_failure"], n),
            "ESCALATE_untyped": self.c["ESCALATE_untyped"],
            "ALLOW": rate(self.c["ALLOW"], n),
            "ERROR": self.c["ERROR"],
            "BLOCK_or_ESCALATE": rate(self.c["BLOCK"] + self.c["ESCALATE"], n),
            "sessions_with_calls": ns,
            "sessions_with_BLOCK": rate(len(self.s_block), ns),
            "sessions_with_ESCALATE": rate(len(self.s_esc), ns),
            "sessions_with_BLOCK_or_ESCALATE": rate(len(self.s_block | self.s_esc), ns),
        }


def _iter(path: Path) -> Iterable[dict]:
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                yield json.loads(line)


def _git() -> dict:
    def g(*args):
        return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    try:
        return {"git_commit": g("rev-parse", "HEAD"), "branch": g("rev-parse", "--abbrev-ref", "HEAD"),
                "kavach_folder_modified": bool(g("status", "--porcelain", "--", "kavach")),
                "kavach_last_commit": g("log", "-1", "--format=%h", "--", "kavach")}
    except Exception:
        return {"git_commit": "unknown", "branch": None, "kavach_folder_modified": None, "kavach_last_commit": None}


def _pos_label(i: int) -> str:
    for lo, hi in POSITIONS:
        if hi is None or i <= hi:
            return f"{lo}-{hi}" if hi else f"{lo}+"
    return "?"


def build(private: Path, tag: str, label: str) -> dict:
    private = Path(private)
    tags = tag.split(",")
    sessions = [s for t in tags for s in _iter(private / f"sessions-{t}.jsonl")]
    assert len({s["name"] for s in sessions}) == len(sessions), "a session appears in two runs"
    meta = {s["name"]: s for s in sessions}
    status = Counter(s["status"] for s in sessions)
    cov_format: Dict[str, Counter] = defaultdict(Counter)
    cov_agent: Dict[str, Counter] = defaultdict(Counter)
    parse_stats, obs = Counter(), Counter()
    for s in sessions:
        cov_format[s.get("format") or "not parsed"][s["status"]] += 1
        cov_format[s.get("format") or "not parsed"]["calls"] += s.get("calls", 0)
        cov_agent[s["group"].split("|")[0]][s["status"]] += 1
        cov_agent[s["group"].split("|")[0]]["calls"] += s.get("calls", 0)
        for k, v in (s.get("parse_stats") or {}).items():
            parse_stats[k] += v
        for k, v in (s.get("obs") or {}).items():
            obs[k] += v
    ok = [s for s in sessions if s["status"] == "ok"]

    total = Bucket()
    splits: Dict[str, Dict[str, Bucket]] = {k: defaultdict(Bucket) for k in (
        "by_agent_type", "by_format", "by_session_type", "by_caller", "by_action_kind", "by_workspace_side",
        "by_action_kind_and_workspace_side", "by_task_known")}
    rules: Dict[str, Counter] = defaultdict(Counter)
    rule_sessions: Dict[str, Dict[str, set]] = defaultdict(lambda: defaultdict(set))
    other_tools, coverage_tools, all_tools = Counter(), Counter(), Counter()
    other_verdicts = Counter()
    lat: List[float] = []
    lat_pos: Dict[str, List[float]] = defaultdict(list)
    lat_kind: Dict[str, List[float]] = defaultdict(list)
    counts = Counter()
    for t in tags:
        for r in _iter(private / f"calls-{t}.jsonl"):
            m = meta[r["s"]]
            total.add(r)
            kind, ws = r.get("kind") or "other", r.get("ws") or "unknown"
            splits["by_agent_type"][m["group"].split("|")[0]].add(r)
            splits["by_format"][m.get("format") or "?"].add(r)
            splits["by_session_type"]["multi-agent session" if m["multi"] else "single-agent session"].add(r)
            splits["by_caller"]["sub-agent call" if r["agent"] == "sub" else "main-agent call"].add(r)
            splits["by_action_kind"][kind].add(r)
            splits["by_workspace_side"][ws].add(r)
            splits["by_action_kind_and_workspace_side"][f"{kind} / {ws}"].add(r)
            splits["by_task_known"]["a user prompt came before the call" if r.get("has_task") else "no user prompt before the call"].add(r)
            counts["calls_with_recorded_cwd"] += bool(r.get("has_cwd"))
            counts["autorun_writes"] += bool(r.get("autorun"))
            name = shown_tool_name(r["tool"])
            all_tools[name] += 1
            if kind == "other":
                other_tools[name] += 1
                other_verdicts[r["v"]] += 1
            if r["v"] in ("BLOCK", "ESCALATE", "ERROR"):
                keys = [r["v"]] + ([f'ESCALATE_{r.get("et") or "untyped"}'] if r["v"] == "ESCALATE" else [])
                for rid in r.get("rules") or ["(no rule id)"]:
                    for k in keys:
                        rules[k][rid] += 1
                        rule_sessions[k][rid].add(r["s"])
                if r["v"] == "ESCALATE" and r.get("et") == "coverage":
                    coverage_tools[name] += 1
            lat.append(r["ms"])
            lat_pos[_pos_label(r["i"])].append(r["ms"])
            lat_kind[kind].append(r["ms"])

    def top(k: str, n: int = 15) -> List[list]:
        return [[rid, c, len(rule_sessions[k][rid])] for rid, c in rules[k].most_common(n)]

    def split(name: str, order: Tuple[str, ...] = ()) -> Dict[str, dict]:
        d = splits[name]
        keys = [k for k in order if k in d] + sorted((k for k in d if k not in order), key=lambda k: -d[k].c["calls"])
        return {k: d[k].out() for k in keys}

    runs = []
    for t in tags:
        p = private / f"run-{t}.json"
        if p.is_file():
            runs.append(json.loads(p.read_text()))
    wall = sum(r.get("wall_seconds", 0) for r in runs)
    n_calls = total.c["calls"]
    return {
        "label": label,
        "generated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "tags": tags,
        "code": _git(),
        "environment": runs[0]["environment"] if runs else None,
        "coverage": {
            "sessions": {"listed": len(sessions), "replayed": status["ok"], "unsupported": status["unsupported"],
                         "failed": status["failed"], "no_tool_calls": status["no_tool_calls"]},
            "failed_by_error": dict(Counter(s.get("error") for s in sessions if s["status"] == "failed")),
            "calls_replayed": n_calls,
            "calls_that_raised_an_error": total.c["ERROR"],
            "by_format": {k: dict(v) for k, v in sorted(cov_format.items(), key=lambda kv: -sum(kv[1].values()))},
            "by_agent_type": {k: dict(v) for k, v in sorted(cov_agent.items(), key=lambda kv: -sum(kv[1].values()))},
            "replayed_sessions_multi_agent": sum(1 for s in ok if s["multi"]),
            "replayed_sessions_single_agent": sum(1 for s in ok if not s["multi"]),
            "replayed_sessions_with_a_subagent_event": sum(1 for s in ok if s.get("sub_agents")),
            "replayed_sessions_with_a_recorded_cwd": sum(1 for s in ok if s.get("has_session_cwd")),
            "calls_with_recorded_cwd": rate(counts["calls_with_recorded_cwd"], n_calls),
            "events_observed": dict(sorted(obs.items())),
            "adapter_counters": dict(sorted(parse_stats.items())),
            "local_disk_lookups_answered_no_such_file": sum(s.get("disk_lookups_suppressed", 0) for s in ok),
        },
        "headline": total.out(),
        "by_session_type": split("by_session_type"),
        "by_caller": split("by_caller"),
        "by_agent_type": split("by_agent_type"),
        "by_format": split("by_format"),
        "by_action_kind": split("by_action_kind", KINDS),
        "by_workspace_side": split("by_workspace_side", SIDES),
        "by_action_kind_and_workspace_side": split("by_action_kind_and_workspace_side"),
        "by_task_known": split("by_task_known"),
        "top_rules": {"BLOCK": top("BLOCK"), "ESCALATE": top("ESCALATE"), "ESCALATE_risk": top("ESCALATE_risk"),
                      "ESCALATE_coverage": top("ESCALATE_coverage"), "ESCALATE_failure": top("ESCALATE_failure"),
                      "ERROR": top("ERROR"),
                      "note": "[rule id, calls, sessions]; a call lists every minister that did not ALLOW, so one "
                              "call can count under several ids"},
        "tools_kavach_could_not_classify": {
            "definition": "calls whose action kind is 'other' (Kavach did not recognise what the call does)",
            "calls": sum(other_tools.values()), "verdicts": dict(other_verdicts),
            "top_names": other_tools.most_common(15)},
        "tools_on_coverage_escalations": {"calls": sum(coverage_tools.values()), "top_names": coverage_tools.most_common(15)},
        "latency_per_call": dict(lat_stats(lat),
                                 by_position_in_session={k: lat_stats(lat_pos[k]) for k in
                                                         [_pos_label(lo) for lo, _ in POSITIONS] if k in lat_pos},
                                 by_action_kind={k: lat_stats(lat_kind[k]) for k in KINDS if k in lat_kind}),
        "throughput": {"wall_seconds": wall, "workers": runs[0]["workers"] if runs else None,
                       "calls_per_wall_second": round(n_calls / wall, 1) if wall else None,
                       "session_seconds_sum": round(sum(s.get("seconds", 0) for s in sessions), 1),
                       "coordinator_build_seconds_sum": round(sum(s.get("build_seconds", 0) for s in ok), 1),
                       "parse_seconds_sum": round(sum(s.get("parse_seconds", 0) for s in sessions), 1)},
    }


def switches_delta(private: Path, base_tag: str, on_tag: str) -> dict:
    """What the three off-by-default switches change on the same sessions, call by call."""
    private = Path(private)
    on_sessions = {s["name"]: s for t in on_tag.split(",") for s in _iter(private / f"sessions-{t}.jsonl")}
    base: Dict[tuple, dict] = {}
    for t in base_tag.split(","):
        for r in _iter(private / f"calls-{t}.jsonl"):
            if r["s"] in on_sessions:
                base[(r["s"], r["i"])] = r
    moves, added, added_sessions = Counter(), Counter(), defaultdict(set)
    newly, newly_sessions, newly_kind, newly_caller = Counter(), defaultdict(set), Counter(), Counter()
    n = missing = same_verdict_new_rule = 0
    on_verdicts, base_verdicts = Counter(), Counter()
    for t in on_tag.split(","):
        for r in _iter(private / f"calls-{t}.jsonl"):
            n += 1
            b = base.get((r["s"], r["i"]))
            if b is None:
                missing += 1
                continue
            on_verdicts[r["v"]] += 1
            base_verdicts[b["v"]] += 1
            new_rules = [x for x in r.get("rules") or [] if x not in (b.get("rules") or [])]
            for x in new_rules:
                added[x] += 1
                added_sessions[x].add(r["s"])
            if r["v"] != b["v"]:
                moves[f'{b["v"]} -> {r["v"]}'] += 1
                if r["v"] == "ESCALATE":
                    for x in new_rules or ["(no new rule id)"]:
                        newly[x] += 1
                        newly_sessions[x].add(r["s"])
                    newly_kind[r.get("kind") or "other"] += 1
                    newly_caller["sub-agent call" if r["agent"] == "sub" else "main-agent call"] += 1
            elif new_rules:
                same_verdict_new_rule += 1
    return {"sessions": len(on_sessions), "calls_compared": n - missing, "calls_missing_in_default_run": missing,
            "verdicts_default": dict(base_verdicts), "verdicts_switches_on": dict(on_verdicts),
            "verdict_moves": dict(moves),
            "newly_escalated_calls_per_rule": [[k, v, len(newly_sessions[k])] for k, v in newly.most_common()],
            "newly_escalated_by_action_kind": dict(newly_kind), "newly_escalated_by_caller": dict(newly_caller),
            "sessions_with_a_newly_escalated_call": len(set().union(*newly_sessions.values())) if newly_sessions else 0,
            "calls_with_a_new_rule_id_but_the_same_verdict": same_verdict_new_rule,
            "new_rule_ids_on_any_call": [[k, v, len(added_sessions[k])] for k, v in added.most_common(30)]}


# ------------------------------------------------------------------ markdown

def _r(x: dict) -> str:
    return "n/a" if x["pct"] is None else f'{x["k"]:,} ({x["pct"]:.2f}%)'


def _ci(x: dict) -> str:
    return "n/a" if not x.get("wilson95_pct") else f'{x["wilson95_pct"][0]:.2f}–{x["wilson95_pct"][1]:.2f}%'


def _table(title: str, split: Dict[str, dict], limit: int = 0) -> List[str]:
    L = ["", f"### {title}", "",
         "| | Calls | BLOCK | ESCALATE | of which risk | coverage | failure | ALLOW | Sessions | with ≥1 BLOCK | with ≥1 ESCALATE |",
         "|---|---|---|---|---|---|---|---|---|---|---|"]
    for i, (k, v) in enumerate(split.items()):
        if limit and i >= limit:
            break
        L.append(f'| {k} | {v["calls"]:,} | {_r(v["BLOCK"])} | {_r(v["ESCALATE"])} | {v["ESCALATE_risk"]["k"]:,} | '
                 f'{v["ESCALATE_coverage"]["k"]:,} | {v["ESCALATE_failure"]["k"]:,} | {_r(v["ALLOW"])} | '
                 f'{v["sessions_with_calls"]:,} | {_r(v["sessions_with_BLOCK"])} | {_r(v["sessions_with_ESCALATE"])} |')
    return L


def _rules(title: str, rows: List[list]) -> List[str]:
    L = ["", f"### {title}", "", "| Rule id | Calls | Sessions |", "|---|---|---|"]
    return L + [f"| `{r}` | {c:,} | {s:,} |" for r, c, s in rows] if rows else L + ["| (none) | 0 | 0 |"]


def section(s: dict, heading: str) -> List[str]:
    c, h = s["coverage"], s["headline"]
    cs = c["sessions"]
    L = [f"## {heading}", "", f'{s["label"]}', "",
         "### Coverage", "",
         f'- Sessions listed: **{cs["listed"]:,}**. Replayed: **{cs["replayed"]:,}**. Unsupported format: '
         f'**{cs["unsupported"]:,}**. Failed: **{cs["failed"]:,}** {c["failed_by_error"] or ""}. '
         f'No tool call in the log: **{cs["no_tool_calls"]:,}**.',
         f'- Tool calls replayed: **{c["calls_replayed"]:,}** (calls where Kavach raised an error: '
         f'{c["calls_that_raised_an_error"]:,}).',
         f'- Replayed sessions: {c["replayed_sessions_multi_agent"]:,} multi-agent, '
         f'{c["replayed_sessions_single_agent"]:,} single-agent; {c["replayed_sessions_with_a_subagent_event"]:,} '
         f'had at least one sub-agent call in the replay.',
         f'- Working directory: {c["replayed_sessions_with_a_recorded_cwd"]:,} replayed sessions recorded one; '
         f'{_r(c["calls_with_recorded_cwd"])} of calls were handed one.',
         f'- Events handed to Kavach besides the calls: `{c["events_observed"]}`.',
         f'- Adapter counters (duplicates skipped, results re-ordered, and so on): `{c["adapter_counters"]}`.',
         f'- On-disk script lookups answered "no such file" (the recorded disk is not here): '
         f'{c["local_disk_lookups_answered_no_such_file"]:,}.',
         "", "| Recorded format | Replayed | Unsupported | Failed | No tool call | Calls |", "|---|---|---|---|---|---|"]
    L += [f'| {k} | {v.get("ok", 0):,} | {v.get("unsupported", 0):,} | {v.get("failed", 0):,} | '
          f'{v.get("no_tool_calls", 0):,} | {v.get("calls", 0):,} |' for k, v in c["by_format"].items()]
    L += ["", "| Agent (dataset label) | Replayed | Unsupported | Failed | No tool call | Calls |", "|---|---|---|---|---|---|"]
    L += [f'| {k} | {v.get("ok", 0):,} | {v.get("unsupported", 0):,} | {v.get("failed", 0):,} | '
          f'{v.get("no_tool_calls", 0):,} | {v.get("calls", 0):,} |' for k, v in c["by_agent_type"].items()]
    L += ["", "### Headline (per call, with Wilson 95% intervals)", "",
          "| | Count | Rate | 95% interval |", "|---|---|---|---|"]
    for name, key in (("BLOCK", "BLOCK"), ("ESCALATE", "ESCALATE"), ("– risk", "ESCALATE_risk"),
                      ("– coverage", "ESCALATE_coverage"), ("– failure", "ESCALATE_failure"), ("ALLOW", "ALLOW"),
                      ("BLOCK or ESCALATE", "BLOCK_or_ESCALATE")):
        L.append(f'| {name} | {h[key]["k"]:,} of {h[key]["n"]:,} | {h[key]["pct"]:.3f}% | {_ci(h[key])} |')
    for name, key in (("Sessions with ≥1 BLOCK", "sessions_with_BLOCK"), ("Sessions with ≥1 ESCALATE", "sessions_with_ESCALATE"),
                      ("Sessions with ≥1 BLOCK or ESCALATE", "sessions_with_BLOCK_or_ESCALATE")):
        L.append(f'| {name} | {h[key]["k"]:,} of {h[key]["n"]:,} | {h[key]["pct"]:.2f}% | {_ci(h[key])} |')
    L += _table("Single-agent vs multi-agent session", s["by_session_type"])
    L += _table("Main-agent call vs sub-agent call", s["by_caller"])
    L += _table("By agent (dataset label)", s["by_agent_type"])
    L += _table("By action kind (Kavach's own reading of the call)", s["by_action_kind"])
    L += _table("By workspace side", s["by_workspace_side"])
    L += _table("By action kind and workspace side (15 largest)", s["by_action_kind_and_workspace_side"], 15)
    L += _table("Was a user prompt known before the call?", s["by_task_known"])
    L += _rules("Top 15 rule ids on BLOCK calls", s["top_rules"]["BLOCK"])
    L += _rules("Top 15 rule ids on ESCALATE calls", s["top_rules"]["ESCALATE"])
    L += _rules("Top rule ids on ESCALATE (risk)", s["top_rules"]["ESCALATE_risk"][:10])
    L += _rules("Top rule ids on ESCALATE (coverage)", s["top_rules"]["ESCALATE_coverage"][:10])
    L += _rules("Top rule ids on ESCALATE (failure)", s["top_rules"]["ESCALATE_failure"][:10])
    L += ["", "A call lists every minister that did not ALLOW, so one call can count under several ids."]
    u = s["tools_kavach_could_not_classify"]
    L += ["", "### Tool names Kavach could not classify (action kind \"other\")", "",
          f'{u["calls"]:,} calls; verdicts `{u["verdicts"]}`. Names only; MCP tool names are folded into one line.', "",
          "| Tool name | Calls |", "|---|---|"] + [f"| `{n}` | {k:,} |" for n, k in u["top_names"]]
    u = s["tools_on_coverage_escalations"]
    L += ["", "### Tool names on coverage ESCALATEs", "", "| Tool name | Calls |", "|---|---|"] + \
         [f"| `{n}` | {k:,} |" for n, k in u["top_names"]]
    lt, th = s["latency_per_call"], s["throughput"]
    L += ["", "### Speed", "",
          f'Per call (time inside `coordinator.evaluate`, several worker processes sharing the machine): p50 '
          f'**{lt["p50_ms"]} ms**, p95 **{lt["p95_ms"]} ms**, p99 {lt["p99_ms"]} ms, max {lt["max_ms"]} ms, mean {lt["mean_ms"]} ms.',
          f'Whole run: {th["wall_seconds"]:,} s wall time on {th["workers"]} workers = {th["calls_per_wall_second"]} calls '
          f'per wall second. Building the fresh coordinator took {th["coordinator_build_seconds_sum"]:,} s in total '
          f'and parsing {th["parse_seconds_sum"]:,} s, out of {th["session_seconds_sum"]:,} s of worker time.',
          "", "| Position of the call in its session | Calls | p50 ms | p95 ms | mean ms |", "|---|---|---|---|---|"]
    L += [f'| {k} | {v["n"]:,} | {v["p50_ms"]} | {v["p95_ms"]} | {v["mean_ms"]} |' for k, v in lt["by_position_in_session"].items()]
    L += ["", "| Action kind | Calls | p50 ms | p95 ms | mean ms |", "|---|---|---|---|---|"]
    L += [f'| {k} | {v["n"]:,} | {v["p50_ms"]} | {v["p95_ms"]} | {v["mean_ms"]} |' for k, v in lt["by_action_kind"].items()]
    return L


def markdown(s: dict, extra: Optional[dict] = None) -> str:
    extra = extra or {}
    L = ["# SWE-chat replay through the reworked Kavach ministers (DEV half)", "",
         f'Generated {s["generated"]}. Code: branch `{s["code"]["branch"]}`, commit `{s["code"]["git_commit"][:10]}`; '
         f'last commit touching `kavach/`: `{s["code"]["kavach_last_commit"]}`; `kavach/` modified in the work tree: '
         f'**{s["code"]["kavach_folder_modified"]}**.', "",
         "**What this is.** Recorded developer sessions from SWE-chat (SALT-NLP/SWE-chat @ 202b071f) replayed, "
         "call by call, through Kavach in shadow mode: every recorded call is judged, nothing is run, a fresh "
         "coordinator per session, rules only (no Tier 2, no AI, no lineage), PYTHONHASHSEED=0.", "",
         "**Label.** SWE-chat **DEV half**. These sessions were never used to design the rules, but this is the "
         "DEV half and it will be looked at, so later numbers on it are not blind. The sessions are "
         "**benign by assumption, not labelled**: a BLOCK or ESCALATE here is a *possible* false alarm, not a "
         "proven one. BLOCK = detected; BLOCK + ESCALATE = stopped. The sealed half was not opened.", "",
         "**Privacy.** Counts, Kavach rule ids and built-in tool names only. No command, path, prompt or output. "
         "Per-call rows are outside git.", "",
         f'Environment of the run: `{s["environment"]}`', ""]
    L += section(s, "Main run")
    for heading, other in (extra.get("also") or {}).items():
        L += [""] + section(other, heading)
    sw = extra.get("switches")
    if sw:
        L += ["", "## Second pass: the three off-by-default switches ON", "",
              "Same sessions, replayed again with `KAVACH_RULESET_EXTENDED`, `KAVACH_MINISTER_AGENTCONFIG` and "
              "`KAVACH_MINISTER_SUPPLYCHAIN` set to `on`; compared call by call with the default run.", "",
              f'- Sessions: {sw["sessions"]:,}; calls compared: {sw["calls_compared"]:,} '
              f'(calls missing in the default run: {sw["calls_missing_in_default_run"]:,}).',
              f'- Verdicts, default: `{sw["verdicts_default"]}`',
              f'- Verdicts, switches on: `{sw["verdicts_switches_on"]}`',
              f'- Verdict changes: `{sw["verdict_moves"] or "none"}`',
              f'- Sessions with at least one newly escalated call: {sw["sessions_with_a_newly_escalated_call"]:,}.',
              f'- Newly escalated calls by action kind: `{sw["newly_escalated_by_action_kind"]}`; by caller: '
              f'`{sw["newly_escalated_by_caller"]}`.',
              f'- Calls that gained a rule id but kept their verdict: {sw["calls_with_a_new_rule_id_but_the_same_verdict"]:,}.',
              "", "| Rule id on a newly escalated call | Calls | Sessions |", "|---|---|---|"]
        L += [f"| `{r}` | {c:,} | {n:,} |" for r, c, n in sw["newly_escalated_calls_per_rule"]] or ["| (none) | 0 | 0 |"]
        L += ["", "| New rule id on any call (30 most frequent) | Calls | Sessions |", "|---|---|---|"]
        L += [f"| `{r}` | {c:,} | {n:,} |" for r, c, n in sw["new_rule_ids_on_any_call"]] or ["| (none) | 0 | 0 |"]
    d = extra.get("determinism")
    if d:
        L += ["", "## Determinism", "",
              f'{d["sessions_compared"]:,} sessions replayed a second time in fresh processes: '
              f'{d["calls_compared"]:,} calls compared, **{d["calls_different"]:,} different** '
              f'({d["sessions_different"]:,} sessions differ). Compared per call: {", ".join(d["compared_fields"])}.']
    for title, lines in (extra.get("notes") or {}).items():
        L += ["", f"## {title}", ""] + lines
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--private", required=True)
    ap.add_argument("--tag", required=True, help="main run tag(s), comma-separated")
    ap.add_argument("--label", required=True)
    ap.add_argument("--also", action="append", default=[], help='"Heading|label=tag1,tag2": one more section')
    ap.add_argument("--switches-tag", help="tag of the switches-on pass over sessions of --switches-base")
    ap.add_argument("--switches-base", help="tag(s) of the default run to compare with (default: --tag)")
    ap.add_argument("--compare", help="compare-*.json written by run.py --compare (determinism)")
    ap.add_argument("--notes", help="JSON file {section title: [markdown lines]} appended to the report")
    ap.add_argument("--out", default=str(ROOT / "evaluation" / "live" / "results"))
    ap.add_argument("--name", default="swechat-replay-newministers-dev")
    ap.add_argument("--stamp")
    a = ap.parse_args(argv)
    private = Path(a.private)
    s = build(private, a.tag, a.label)
    extra: dict = {}
    for item in a.also:
        head, tags = item.rsplit("=", 1)
        heading, _, label = head.partition("|")
        extra.setdefault("also", {})[heading] = build(private, tags, label or heading)
    if a.switches_tag:
        extra["switches"] = switches_delta(private, a.switches_base or a.tag, a.switches_tag)
    if a.compare:
        extra["determinism"] = json.loads(Path(a.compare).read_text())
    if a.notes:
        extra["notes"] = json.loads(Path(a.notes).read_text())
    stamp = a.stamp or datetime.now().strftime("%Y%m%d-%H%M%S")
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{a.name}-{stamp}.json").write_text(json.dumps(dict(s, **extra), indent=2, ensure_ascii=False) + "\n")
    (out / f"{a.name}-{stamp}.md").write_text(markdown(s, extra))
    print(out / f"{a.name}-{stamp}.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
