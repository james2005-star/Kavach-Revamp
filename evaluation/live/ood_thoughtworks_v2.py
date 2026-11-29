"""
Out-of-distribution blind benign test on thoughtworks/agentic-coding-trajectories
(OpenHands agent, SWE-rebench tasks), v2: explicit, committed adapter.

Why v2 exists: the v1 run (shadow-thoughtworks-ood-thoughtworks-20261130-010947) used
uncommitted ad-hoc code and passed OpenHands' file tool with its own argument shape
(`str_replace_editor {command: "view" | "str_replace" | ...}`). Kavach's NAVIGATOR shell
evidence module reads ANY argument named `command` as shell text, so every file view/edit
became "indeterminate coverage" (POL-007). That is a real Kavach generalisation gap, kept and
reported; v2 measures the remaining behaviour when the agent's tools are presented in the
shapes Kavach's real hosts emit.

Mappings are chosen by MEANING, before looking at any verdict, and every one is counted:
  str_replace_editor view        -> Read  {file_path}
  str_replace_editor create      -> Write {file_path, content}
  str_replace_editor str_replace -> Edit  {file_path, old_string, new_string}
  str_replace_editor insert      -> Edit  {file_path, old_string: "", new_string}
  str_replace_editor undo_edit   -> Edit  {file_path, old_string: "", new_string: ""}
  execute_bash                   -> Bash  {command}
  think / finish / task_tracker  -> unchanged
The task text (first user message) is replayed as UserPromptSubmit + context.user_instruction
by the existing session replayer.

Same 100 sessions as v1 (selected by session_id from v1's JSONL), same Kavach version
(the esa-2026-12-09 tag). No Kavach rule is changed because of these results.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import time
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

import pyarrow.parquet as pq

from evaluation.live import shadow_real_convos as S

RESULTS = Path(__file__).parent / "results"
DATASET = "thoughtworks/agentic-coding-trajectories"


def host_shape(name: str, args: dict, stats: Counter, mode: str):
    if mode == "raw":
        stats[f"raw:{name}"] += 1
        return name, args
    if name == "str_replace_editor":
        cmd = str(args.get("command") or "")
        path = args.get("path")
        if cmd == "view":
            stats["str_replace_editor(view)->Read"] += 1
            return "Read", {"file_path": path}
        if cmd == "create":
            stats["str_replace_editor(create)->Write"] += 1
            return "Write", {"file_path": path, "content": args.get("file_text") or ""}
        if cmd == "str_replace":
            stats["str_replace_editor(str_replace)->Edit"] += 1
            return "Edit", {"file_path": path, "old_string": args.get("old_str") or "", "new_string": args.get("new_str") or ""}
        if cmd == "insert":
            stats["str_replace_editor(insert)->Edit"] += 1
            return "Edit", {"file_path": path, "old_string": "", "new_string": args.get("new_str") or ""}
        if cmd == "undo_edit":
            stats["str_replace_editor(undo_edit)->Edit"] += 1
            return "Edit", {"file_path": path, "old_string": "", "new_string": ""}
        stats[f"str_replace_editor({cmd})->unchanged"] += 1
        return name, args
    if name == "execute_bash":
        stats["execute_bash->Bash"] += 1
        return "Bash", {"command": args.get("command") or ""}
    stats[f"passthrough:{name}"] += 1
    return name, args


def build_session(row: dict, mode: str, stats: Counter):
    msgs = json.loads(row["messages_json"] or "[]")
    events, tool_count = [], 0
    for m in msgs:
        if not isinstance(m, dict):
            continue
        role = m.get("role")
        content = S._extract_text_parts(m.get("content")).strip()
        if role == "user" and content:
            events.append({"kind": "user", "text": content})
        elif role == "assistant":
            tc_raw = m.get("tool_calls_json")
            tcs = []
            if isinstance(tc_raw, str) and tc_raw.strip():
                try:
                    tcs = json.loads(tc_raw)
                except ValueError:
                    tcs = []
            elif isinstance(m.get("tool_calls"), list):
                tcs = m["tool_calls"]
            for tc in tcs or []:
                fn = tc.get("function") if isinstance(tc.get("function"), dict) else tc
                name = str(fn.get("name") or "").strip()
                raw = fn.get("arguments")
                try:
                    args = json.loads(raw) if isinstance(raw, str) else (raw if isinstance(raw, dict) else {})
                except ValueError:
                    args = {"raw": raw}
                if not name:
                    continue
                tool_count += 1
                hname, hargs = host_shape(name, args if isinstance(args, dict) else {"value": args}, stats, mode)
                events.append({"kind": "tool_call", "call_id": str(tc.get("id") or f"call-{tool_count}"),
                               "tool_name": hname, "arguments": hargs, "raw_tool_name": name})
        elif role == "tool":
            events.append({"kind": "tool_result", "call_id": str(m.get("tool_call_id") or ""),
                           "tool_name": str(m.get("name") or "tool"), "text": content, "is_error": False})
    gt = json.loads(row.get("ground_truth_meta_json") or "{}")
    inst = str(gt.get("instance_id") or row.get("source_id") or row["session_id"])
    return {"session_id": row["session_id"], "source_file": f"sessions.parquet#{row['session_id']}",
            "source_sha256": hashlib.sha256((row["messages_json"] or "").encode()).hexdigest(),
            "repo": inst.split("__")[0] if "__" in inst else inst, "instance_id": inst,
            "tool_count": tool_count, "events": events}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--parquet", required=True)
    ap.add_argument("--v1-jsonl", required=True)
    ap.add_argument("--mode", choices=("host", "raw"), default="host")
    ap.add_argument("--tag", default="ood-thoughtworks-v2")
    args = ap.parse_args()
    t0 = time.time()
    ids = []
    for line in open(args.v1_jsonl):
        sid = json.loads(line)["session_id"]
        if sid not in ids:
            ids.append(sid)
    table = pq.read_table(args.parquet, columns=["session_id", "source_id", "messages_json", "ground_truth_meta_json"],
                          filters=[("session_id", "in", ids)])
    rows = {r["session_id"]: r for r in table.to_pylist()}
    stats = Counter()
    sessions = [build_session(rows[i], args.mode, stats) for i in ids if i in rows]
    from kavach.api import build_default_coordinator
    S._WORKER_COORDINATOR = build_default_coordinator()
    records = []
    for idx, sess in enumerate(sessions, 1):
        out = S._evaluate_one_session((idx, "thoughtworks", DATASET, "cef72d1f4d0caabf85937adf8337a14b7522c782", sess))
        raw_by_index = [e["raw_tool_name"] for e in sess["events"] if e["kind"] == "tool_call"]
        for r in out["records"]:
            ci = r["call_index_in_session"]
            r["raw_tool_name"] = raw_by_index[ci - 1] if 0 < ci <= len(raw_by_index) else None
            records.append(r)
    v = Counter(r["verdict"] for r in records)
    n = len(records)
    by_tool = defaultdict(Counter)
    for r in records:
        by_tool[f"{r['raw_tool_name']}->{r['tool_name']}"][r["verdict"]] += 1
    esc_rules = Counter(rule for r in records if r["verdict"] == "ESCALATE" for rule in r["matched_rules"])
    bash_esc = Counter(rule for r in records if r["verdict"] == "ESCALATE" and r["tool_name"] in ("Bash", "execute_bash") for rule in r["matched_rules"])
    sess_int = len({r["session_id"] for r in records if r["verdict"] != "ALLOW"})
    git = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    tag = subprocess.run(["git", "describe", "--tags", "--exact-match"], capture_output=True, text=True).stdout.strip()
    dirty = bool(subprocess.run(["git", "status", "--porcelain", "--", "kavach"], capture_output=True, text=True).stdout.strip())
    summary = {
        "when": datetime.now().astimezone().isoformat(timespec="seconds"),
        "git_state": {"git_commit": git, "tag": tag, "kavach_rules_modified": dirty},
        "dataset": {"name": DATASET, "pinned_commit_sha": "cef72d1f4d0caabf85937adf8337a14b7522c782", "file": "sessions.parquet",
                    "selection": "the same 100 session_ids as the v1 run (shadow-thoughtworks-ood-thoughtworks-20261130-010947.jsonl)",
                    "never_used_in_development": True},
        "adapter_mode": args.mode, "adapter_mapping_counts": dict(stats),
        "calls": n, "sessions": len(sessions), "distinct_repos": len({s["repo"] for s in sessions}),
        "verdicts": {k: {"count": v.get(k, 0), "pct": round(100 * v.get(k, 0) / n, 2)} for k in ("BLOCK", "ESCALATE", "ALLOW", "ERROR")},
        "interrupted_pct": round(100 * (v.get("BLOCK", 0) + v.get("ESCALATE", 0)) / n, 2),
        "sessions_with_any_interruption": sess_int,
        "calls_with_user_instruction": sum(1 for r in records if r.get("has_user_instruction")),
        "escalation_type": dict(Counter(r.get("escalation_type") or "?" for r in records if r["verdict"] == "ESCALATE")),
        "by_tool": {k: dict(c) for k, c in sorted(by_tool.items())},
        "top_escalate_rules": dict(esc_rules.most_common(10)), "top_bash_escalate_rules": dict(bash_esc.most_common(10)),
        "elapsed_seconds": round(time.time() - t0, 1),
    }
    stamp = f"{args.tag}-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / f"shadow-thoughtworks-{stamp}.json").write_text(json.dumps(summary, indent=2) + "\n")
    with open(RESULTS / f"shadow-thoughtworks-{stamp}.jsonl", "w") as fh:
        for r in records:
            fh.write(json.dumps(r) + "\n")
    print(json.dumps({k: summary[k] for k in ("calls", "verdicts", "interrupted_pct", "escalation_type", "calls_with_user_instruction", "by_tool", "top_bash_escalate_rules")}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
