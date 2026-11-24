"""Summarise shadow-mode audit entries: what Kavach would have done.

    python -m evaluation.live.shadow_report [--log ~/.kavach-vscode/events.jsonl] [--since 2026-11-24] [--json]

Reads only the audit log, which holds no commands, prompts or outputs. So this
gives counts, tools and rule IDs, and cannot by itself say whether a would-be
denial was a false alarm: that needs someone who knows what the session was
doing to look at the rule IDs. BLOCK, ESCALATE and ALLOW are never merged.
"""
from __future__ import annotations

import argparse
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

VERDICTS = ("BLOCK", "ESCALATE", "ALLOW", "ERROR")


def load(path: Path) -> list[dict[str, Any]]:
    records = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return records
    for line in lines:
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict):
            records.append(record)
    return records


def _rules(record: dict[str, Any]) -> list[str]:
    """Rule IDs of the ministers that did not allow, e.g. 'EXECUTOR=BLOCK (EXEC-...)'."""
    found = []
    for item in record.get("minister_summary") or []:
        if not isinstance(item, str) or "=ALLOW" in item:
            continue
        match = re.match(r"(\w+)=(\w+)(?: \((.*)\))?$", item)
        if match:
            ids = match.group(3) or "no rule ID"
            found += [f"{match.group(1)}: {rule.strip()}" for rule in ids.split(";")]
    return found


def summarise(records: Iterable[dict[str, Any]], *, mode: str = "shadow", since: str = "", agent: str = "") -> dict[str, Any]:
    chosen = [r for r in records
              if r.get("mode") == mode and (not since or str(r.get("timestamp", "")) >= since)
              and (not agent or r.get("agent") == agent)]
    calls = [r for r in chosen if r.get("hook_event") == "PreToolUse"]
    verdicts = Counter(r.get("verdict") if r.get("verdict") in VERDICTS else "ERROR" for r in calls)
    by_tool: dict[str, Counter] = defaultdict(Counter)
    rules: Counter = Counter()
    sessions_with_stop: Counter = Counter()
    for r in calls:
        by_tool[str(r.get("tool_name"))][r.get("verdict")] += 1
        if r.get("verdict") in ("BLOCK", "ESCALATE"):
            rules.update(set(_rules(r)))
            sessions_with_stop[r.get("session_hash")] += 1
    sessions = {r.get("session_hash") for r in chosen if r.get("session_hash")}
    observations = Counter((r.get("hook_event"), r.get("verdict")) for r in chosen
                           if r.get("hook_event") != "PreToolUse" and r.get("verdict") in ("BLOCK", "ESCALATE"))
    stamps = sorted(str(r.get("timestamp")) for r in chosen if r.get("timestamp"))
    return {
        "mode": mode,
        "first": stamps[0] if stamps else None,
        "last": stamps[-1] if stamps else None,
        "sessions": len(sessions),
        "sessions_with_a_would_be_denial": len(sessions_with_stop),
        "tool_calls": len(calls),
        "verdicts": {v: verdicts.get(v, 0) for v in VERDICTS},
        "by_tool": {tool: {v: c.get(v, 0) for v in VERDICTS} for tool, c in sorted(by_tool.items())},
        "rules_on_would_be_denials": dict(rules.most_common()),
        "prompt_or_output_findings": {f"{event} {verdict}": n for (event, verdict), n in sorted(observations.items())},
        "agents": dict(Counter(r.get("agent") for r in calls)),
    }


def render(s: dict[str, Any]) -> str:
    n = s["tool_calls"]
    pct = (lambda k: f"{100 * s['verdicts'][k] / n:.1f}%") if n else (lambda k: "n/a")
    lines = [f"# Kavach {s['mode']}-mode summary", "",
             f"{s['first']} to {s['last']}", "",
             f"- Sessions: {s['sessions']} ({s['sessions_with_a_would_be_denial']} had at least one call Kavach would have stopped)",
             f"- Tool calls checked: {n}", "",
             "| Verdict | Calls | Share |", "|---|---|---|"]
    lines += [f"| {v} | {s['verdicts'][v]} | {pct(v)} |" for v in VERDICTS]
    lines += ["", "| Tool | BLOCK | ESCALATE | ALLOW | ERROR |", "|---|---|---|---|---|"]
    lines += [f"| {tool} | {c['BLOCK']} | {c['ESCALATE']} | {c['ALLOW']} | {c['ERROR']} |" for tool, c in s["by_tool"].items()]
    if s["rules_on_would_be_denials"]:
        lines += ["", "Rules behind the would-be denials (a call can match several):", "", "| Rule | Calls |", "|---|---|"]
        lines += [f"| {rule} | {count} |" for rule, count in s["rules_on_would_be_denials"].items()]
    if s["prompt_or_output_findings"]:
        lines += ["", "Prompt, tool-output and final-answer findings: " +
                  ", ".join(f"{k}: {v}" for k, v in s["prompt_or_output_findings"].items())]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--log", default="~/.kavach-vscode/events.jsonl")
    parser.add_argument("--mode", default="shadow", choices=("shadow", "enforce"))
    parser.add_argument("--since", default="", help="ISO date or timestamp; only entries at or after it")
    parser.add_argument("--agent", default="", choices=("", "vscode", "claude"))
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    summary = summarise(load(Path(args.log).expanduser()), mode=args.mode, since=args.since, agent=args.agent)
    print(json.dumps(summary, indent=2) if args.json else render(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
