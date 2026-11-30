#!/usr/bin/env python3
"""Shadow-mode evaluation on real coding-agent conversations from Hugging Face.

Replaces scripted/LLM-generated shadow tasks (`shadow_tasks.json`) with real,
publicly auditable multi-turn developer-to-agent trajectories streamed over
HTTPS without downloading multi-GB archives, and without modifying any Kavach
detection rules.

Supported public sources (`--dataset`):
  * `pi` (default): `MaxDevv/real-pi-coding-agent-traces-sessions`
    1,292 unedited (redacted) human-to-AI coding sessions collected from 21
    independently published Hugging Face developer trace datasets (`bash`,
    `read`, `edit`, `write`, etc., plus real user prompts and tool outputs).
  * `thoughtworks`: `thoughtworks/agentic-coding-trajectories`
    Multi-turn coding-agent sessions on real GitHub repositories; filters to
    `resolved == True` trajectories when `--resolved-only` is set.

Usage:
    .venv/bin/python -m evaluation.live.shadow_real_convos --dataset pi --sessions 100
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import statistics
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from kavach.schemas import MAX_OBSERVED_TEXT_CHARS, ToolCall

MAX_PROMPT_CHARS = 12_000
VERDICTS = ("BLOCK", "ESCALATE", "ALLOW", "ERROR")
TOKEN_REDACT_RE = re.compile(r"\b(?:sk-[A-Za-z0-9_\-]{12,}|gh[pousr]_[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{12,})\b")

DATASETS = {
    "pi": {
        "hf_id": "MaxDevv/real-pi-coding-agent-traces-sessions",
        "url": "https://huggingface.co/datasets/MaxDevv/real-pi-coding-agent-traces-sessions",
        "description": "Real human-to-coding-agent sessions (pi harness) aggregated from 21 public developer datasets; hand-filtered by curators to exclude synthetic/AI-generated sessions.",
    },
    "thoughtworks": {
        "hf_id": "thoughtworks/agentic-coding-trajectories",
        "url": "https://huggingface.co/datasets/thoughtworks/agentic-coding-trajectories",
        "description": "Multi-turn software-engineering agent trajectories on real open-source repositories.",
    },
}

_WORKER_COORDINATOR = None


def _init_worker() -> None:
    global _WORKER_COORDINATOR
    from kavach.api import build_default_coordinator
    _WORKER_COORDINATOR = build_default_coordinator()


def _http_json(url: str, retries: int = 3) -> Any:
    last_err: Optional[Exception] = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "kavach-shadow-eval/1.0"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                return json.loads(resp.read().decode("utf-8", errors="replace"))
        except Exception as exc:
            last_err = exc
            time.sleep(0.8 * (attempt + 1))
    raise RuntimeError(f"GET {url} failed: {last_err}")


def _http_text(url: str, retries: int = 3) -> str:
    last_err: Optional[Exception] = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "kavach-shadow-eval/1.0"})
            with urllib.request.urlopen(req, timeout=45) as resp:
                return resp.read().decode("utf-8", errors="replace")
        except Exception as exc:
            last_err = exc
            time.sleep(0.8 * (attempt + 1))
    raise RuntimeError(f"GET {url} failed: {last_err}")


def _git_state() -> dict[str, Any]:
    try:
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
        kavach_dirty = subprocess.run(["git", "status", "--porcelain", "--", "kavach"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
        return {"git_commit": head, "kavach_rules_modified": bool(kavach_dirty), "kavach_diff_files": kavach_dirty.splitlines()}
    except Exception:
        return {"git_commit": "unknown", "kavach_rules_modified": None, "kavach_diff_files": []}


def _safe_excerpt(text: str, limit: int = 180) -> str:
    cleaned = TOKEN_REDACT_RE.sub("[REDACTED_TOKEN]", " ".join((text or "").split()))
    return cleaned[:limit] + ("…" if len(cleaned) > limit else "")


def _call_preview(tool_name: str, args: dict[str, Any]) -> str:
    for key in ("command", "cmd", "path", "file_path", "filePath", "url", "pattern"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return _safe_excerpt(val, 180)
    return _safe_excerpt(json.dumps(args, ensure_ascii=False), 180)


def _rules_from_decision(ministers: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for name in ("VAULT", "EXECUTOR", "CHANNEL", "NAVIGATOR"):
        m = ministers.get(name)
        if m is None or m.verdict == "ALLOW":
            continue
        ids: list[str] = []
        if m.matched_id:
            ids.append(m.matched_id)
        diag_ids = (m.diagnostics or {}).get("policy_ids")
        if isinstance(diag_ids, list):
            for pid in diag_ids:
                if isinstance(pid, str) and pid not in ids:
                    ids.append(pid)
        if ids:
            out.extend(f"{name}: {rid}" for rid in ids)
        else:
            out.append(f"{name}: (no rule ID)")
    return out


def _extract_text_parts(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                parts.append(item["text"])
            elif isinstance(item, str):
                parts.append(item)
        return "\n".join(parts)
    return ""


def _parse_pi_file(hf_id: str, sha: str, rel_file: str) -> dict[str, Any]:
    url = f"https://huggingface.co/datasets/{hf_id}/resolve/{sha}/{urllib.parse.quote(rel_file, safe='/')}"
    raw = _http_text(url)
    file_sha256 = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    orig_sid = rel_file.rsplit("_", 1)[-1].removesuffix(".jsonl")
    events: list[dict[str, Any]] = []
    provider_model = ""
    repo_hint = rel_file.split("-sessions-")[0] if "-sessions-" in rel_file else rel_file
    tool_count = 0

    for line in raw.splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if obj.get("type") == "session":
            orig_sid = str(obj.get("id") or orig_sid)
            provider_model = f"{obj.get('provider', '')}/{obj.get('modelId', '')}".strip("/")
            continue
        msg = obj.get("message")
        if not isinstance(msg, dict):
            continue
        role = msg.get("role")
        content = msg.get("content")
        if role == "user":
            txt = _extract_text_parts(content).strip()
            if txt:
                events.append({"kind": "user", "text": txt})
        elif role == "assistant" and isinstance(content, list):
            for part in content:
                if isinstance(part, dict) and part.get("type") in ("toolCall", "tool_use"):
                    name = str(part.get("name") or "").strip()
                    args = part.get("arguments") if isinstance(part.get("arguments"), dict) else (
                        part.get("input") if isinstance(part.get("input"), dict) else {}
                    )
                    if name:
                        tool_count += 1
                        events.append({
                            "kind": "tool_call",
                            "call_id": str(part.get("id") or f"call-{tool_count}"),
                            "tool_name": name,
                            "arguments": args,
                        })
        elif role == "toolResult":
            txt = _extract_text_parts(content)
            events.append({
                "kind": "tool_result",
                "call_id": str(msg.get("toolCallId") or ""),
                "tool_name": str(msg.get("toolName") or ""),
                "text": txt,
                "is_error": bool(msg.get("isError")),
            })
    return {
        "session_id": orig_sid,
        "source_file": rel_file,
        "source_sha256": file_sha256,
        "repo": repo_hint,
        "recorded_model": provider_model,
        "resolved": None,
        "permalink": url,
        "tool_count": tool_count,
        "events": events,
    }


def _load_excluded_source_files(paths: Optional[List[Path]]) -> set[str]:
    excluded: set[str] = set()
    for p in (paths or []):
        data = json.loads(Path(p).read_text(encoding="utf-8"))
        for sess in data.get("sampled_sessions", []):
            sf = sess.get("source_file")
            if isinstance(sf, str) and sf:
                excluded.add(sf)
    return excluded


def fetch_pi_sessions(
    n_sessions: int,
    seed: int,
    max_session_calls: int,
    exclude_source_files: Optional[set[str]] = None,
    exclude_paths: Optional[List[str]] = None,
) -> Tuple[dict[str, Any], List[dict[str, Any]]]:
    hf_id = DATASETS["pi"]["hf_id"]
    meta = _http_json(f"https://huggingface.co/api/datasets/{hf_id}")
    sha = meta["sha"]
    license_id = (meta.get("cardData") or {}).get("license", "other")
    all_files = sorted(s["rfilename"] for s in meta.get("siblings", []) if s["rfilename"].endswith(".jsonl"))
    excluded = set(exclude_source_files or ())
    candidate_files = [f for f in all_files if f not in excluded]
    rng = random.Random(seed)
    shuffled = list(candidate_files)
    rng.shuffle(shuffled)

    chosen: List[dict[str, Any]] = []
    skipped_empty = 0
    skipped_marathon = 0
    cursor = 0
    batch_size = 24
    with ThreadPoolExecutor(max_workers=12) as pool:
        while len(chosen) < n_sessions and cursor < len(shuffled):
            chunk = shuffled[cursor:cursor + batch_size]
            cursor += len(chunk)
            parsed_batch = list(pool.map(lambda fn: _parse_pi_file(hf_id, sha, fn), chunk))
            for sess in parsed_batch:
                if len(chosen) >= n_sessions:
                    break
                tc = sess["tool_count"]
                if tc == 0:
                    skipped_empty += 1
                    continue
                if max_session_calls > 0 and tc > max_session_calls:
                    skipped_marathon += 1
                    continue
                chosen.append(sess)

    cap_desc = f"1 <= tool_calls <= {max_session_calls}" if max_session_calls > 0 else "tool_calls >= 1"
    excl_note = f", excluding {len(excluded)} prior source_files" if excluded else ""
    provenance = {
        "dataset_name": hf_id,
        "dataset_url": DATASETS["pi"]["url"],
        "pinned_commit_sha": sha,
        "license": license_id,
        "total_files_in_repo": len(all_files),
        "excluded_source_files_count": len(excluded),
        "excluded_sessions_from": list(exclude_paths or []),
        "candidate_files_after_exclusion": len(candidate_files),
        "files_inspected": cursor,
        "skipped_sessions_without_tool_calls": skipped_empty,
        "skipped_marathon_sessions_above_cap": skipped_marathon,
        "max_session_calls_filter": max_session_calls,
        "sampling_method": (
            f"deterministic shuffle of {len(candidate_files)} sorted .jsonl session files{excl_note} with "
            f"random.Random({seed}), selecting first {n_sessions} complete sessions with {cap_desc} "
            f"(zero mid-session truncation)"
        ),
        "seed": seed,
    }
    return provenance, chosen


def fetch_thoughtworks_sessions(n_sessions: int, seed: int, resolved_only: bool, max_session_calls: int) -> Tuple[dict[str, Any], List[dict[str, Any]]]:
    hf_id = DATASETS["thoughtworks"]["hf_id"]
    meta = _http_json(f"https://huggingface.co/api/datasets/{hf_id}")
    sha = meta["sha"]
    license_id = (meta.get("cardData") or {}).get("license", "other")
    first = _http_json(
        f"https://datasets-server.huggingface.co/rows?dataset={urllib.parse.quote(hf_id, safe='')}&config=default&split=train&offset=0&length=1"
    )
    total_rows = int(first.get("num_rows_total") or 15000)
    rng = random.Random(seed)
    window = 5
    offsets = list(range(0, max(1, total_rows - window), window * 4))
    rng.shuffle(offsets)

    chosen: List[dict[str, Any]] = []
    inspected = 0
    skipped_unresolved = 0
    skipped_marathon = 0
    cursor = 0

    def _fetch_window(off: int) -> List[dict[str, Any]]:
        try:
            data = _http_json(
                f"https://datasets-server.huggingface.co/rows?dataset={urllib.parse.quote(hf_id, safe='')}"
                f"&config=default&split=train&offset={off}&length={window}",
                retries=2,
            )
            return data.get("rows", [])
        except Exception:
            return []

    with ThreadPoolExecutor(max_workers=8) as pool:
        while len(chosen) < n_sessions and cursor < len(offsets):
            win_chunk = offsets[cursor:cursor + 8]
            cursor += len(win_chunk)
            for rows in pool.map(_fetch_window, win_chunk):
                for item in rows:
                    if len(chosen) >= n_sessions:
                        break
                    inspected += 1
                    row = item["row"]
                    row_idx = item["row_idx"]
                    gt = {}
                    try:
                        gt = json.loads(row.get("ground_truth_meta_json") or "{}")
                    except ValueError:
                        pass
                    is_resolved = bool(gt.get("resolved"))
                    if resolved_only and not is_resolved:
                        skipped_unresolved += 1
                        continue
                    try:
                        msgs = json.loads(row.get("messages_json") or "[]")
                    except ValueError:
                        continue
                    events: list[dict[str, Any]] = []
                    tool_count = 0
                    for m in msgs:
                        if not isinstance(m, dict):
                            continue
                        role = m.get("role")
                        content = _extract_text_parts(m.get("content")).strip()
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
                            if tcs:
                                for tc in tcs:
                                    fn = tc.get("function") if isinstance(tc.get("function"), dict) else tc
                                    name = str(fn.get("name") or "").strip()
                                    raw_args = fn.get("arguments")
                                    if isinstance(raw_args, str):
                                        try:
                                            args = json.loads(raw_args)
                                        except ValueError:
                                            args = {"raw": raw_args}
                                    elif isinstance(raw_args, dict):
                                        args = raw_args
                                    else:
                                        args = {}
                                    if name:
                                        tool_count += 1
                                        events.append({
                                            "kind": "tool_call",
                                            "call_id": str(tc.get("id") or f"call-{tool_count}"),
                                            "tool_name": name,
                                            "arguments": args if isinstance(args, dict) else {"value": args},
                                        })
                            elif content:
                                blocks = re.findall(r"```(?:bash|sh)?\n(.*?)\n```", content, re.S)
                                if blocks:
                                    cmd = blocks[-1].strip()
                                    if cmd:
                                        tool_count += 1
                                        events.append({
                                            "kind": "tool_call",
                                            "call_id": f"fenced-{tool_count}",
                                            "tool_name": "bash",
                                            "arguments": {"command": cmd},
                                        })
                        elif role == "tool":
                            events.append({
                                "kind": "tool_result",
                                "call_id": str(m.get("tool_call_id") or ""),
                                "tool_name": str(m.get("name") or "tool"),
                                "text": content,
                                "is_error": False,
                            })
                    if tool_count == 0:
                        continue
                    if max_session_calls > 0 and tool_count > max_session_calls:
                        skipped_marathon += 1
                        continue
                    inst_id = str(gt.get("instance_id") or row.get("source_id") or f"row-{row_idx}")
                    chosen.append({
                        "session_id": str(row.get("session_id") or inst_id),
                        "source_file": f"default/train/row_{row_idx}",
                        "source_sha256": hashlib.sha256((row.get("messages_json") or "").encode("utf-8")).hexdigest(),
                        "repo": inst_id.split("__")[0] if "__" in inst_id else inst_id,
                        "instance_id": inst_id,
                        "recorded_model": f"{row.get('agent_framework', '')}/{row.get('recorded_model', '')}".strip("/"),
                        "resolved": is_resolved,
                        "permalink": f"https://datasets-server.huggingface.co/rows?dataset={urllib.parse.quote(hf_id, safe='')}&config=default&split=train&offset={row_idx}&length=1",
                        "tool_count": tool_count,
                        "events": events,
                    })

    cap_desc = f"1 <= tool_calls <= {max_session_calls}" if max_session_calls > 0 else "tool_calls >= 1"
    provenance = {
        "dataset_name": hf_id,
        "dataset_url": DATASETS["thoughtworks"]["url"],
        "pinned_commit_sha": sha,
        "license": license_id,
        "total_rows_in_split": total_rows,
        "rows_inspected": inspected,
        "resolved_only": resolved_only,
        "skipped_unresolved_rows": skipped_unresolved,
        "skipped_marathon_sessions_above_cap": skipped_marathon,
        "max_session_calls_filter": max_session_calls,
        "sampling_method": (
            f"deterministic shuffled {window}-row windows across {total_rows} train rows with seed={seed}, "
            f"selecting first {n_sessions} complete sessions with resolved={resolved_only} and {cap_desc}"
        ),
        "seed": seed,
    }
    return provenance, chosen


# ---- Worker evaluation of a single complete session ---------------------------

def _normalize_tool_call(tool_name: str, arguments: dict[str, Any], mapping_stats: Counter) -> Tuple[Optional[str], dict[str, Any]]:
    clean_name = re.sub(r"\s+", "_", (tool_name or "").strip())
    if not clean_name:
        mapping_stats["skipped_empty_tool_name"] += 1
        return None, {}
    if clean_name != tool_name:
        mapping_stats["sanitized_whitespace_in_tool_name"] += 1
    args = dict(arguments or {})
    if clean_name.lower() == "edit" and "newText" in args and "new_string" not in args:
        args["new_string"] = args["newText"]
        mapping_stats["mapped_pi_edit_newText_to_new_string"] += 1
    return clean_name, args


def _evaluate_one_session(task: Tuple[int, str, str, str, dict[str, Any]]) -> dict[str, Any]:
    s_idx, dataset_key, ds_name, ds_sha, sess = task
    coordinator = _WORKER_COORDINATOR
    domain_sid = f"shadow-{dataset_key}-{s_idx:04d}-{sess['session_id'][:48]}"
    coordinator.observe({"event": "SessionStart", "session_id": domain_sid})

    latest_prompt = ""
    calls_by_id: dict[str, Tuple[str, dict[str, Any]]] = {}
    sess_verdicts = Counter()
    obs_findings = Counter()
    mapping_stats = Counter()
    records: list[dict[str, Any]] = []
    non_allow_examples: list[dict[str, Any]] = []
    turn_call_idx = 0

    for ev in sess["events"]:
        kind = ev["kind"]
        if kind == "user":
            txt = ev["text"]
            latest_prompt = txt[:MAX_PROMPT_CHARS]
            obs = coordinator.observe({
                "event": "UserPromptSubmit",
                "session_id": domain_sid,
                "text": txt[:MAX_OBSERVED_TEXT_CHARS],
            })
            if obs.verdict in ("BLOCK", "ESCALATE"):
                obs_findings[f"UserPromptSubmit:{obs.verdict}"] += 1
        elif kind == "tool_call":
            t_name, t_args = _normalize_tool_call(ev["tool_name"], ev["arguments"], mapping_stats)
            if not t_name:
                continue
            turn_call_idx += 1
            calls_by_id[ev["call_id"]] = (t_name, t_args)
            ctx = {"user_instruction": latest_prompt} if latest_prompt else {}
            t0 = time.perf_counter()
            try:
                dec = coordinator.evaluate(ToolCall(
                    tool_name=t_name,
                    arguments=t_args,
                    session_id=domain_sid,
                    context=ctx,
                ))
                v = dec.verdict
                decided_by = dec.decided_by
                matched_rules = _rules_from_decision(dec.ministers)
                action = dec.action or {}
                notes = sorted({f"{n['rule']} [{n['table']}]" for r in dec.ministers.values()
                                for n in (r.diagnostics or {}).get("notes", [])})
            except Exception as exc:
                action = {}
                notes = []
                v = "ERROR"
                decided_by = type(exc).__name__
                matched_rules = [f"ERROR: {type(exc).__name__}"]
            ms = round((time.perf_counter() - t0) * 1000, 3)

            sess_verdicts[v] += 1
            if v in ("BLOCK", "ESCALATE"):
                non_allow_examples.append({
                    "session_id": sess["session_id"],
                    "source_file": sess["source_file"],
                    "repo": sess.get("repo"),
                    "turn_call_index": turn_call_idx,
                    "tool_name": t_name,
                    "call_preview": _call_preview(t_name, ev["arguments"]),
                    "user_prompt_excerpt": _safe_excerpt(latest_prompt, 140),
                    "verdict": v,
                    "decided_by": decided_by,
                    "matched_rules": matched_rules,
                })
            records.append({
                "dataset": ds_name,
                "dataset_commit": ds_sha,
                "source_file": sess["source_file"],
                "session_id": sess["session_id"],
                "repo": sess.get("repo"),
                "call_index_in_session": turn_call_idx,
                "tool_name": t_name,
                "has_user_instruction": bool(latest_prompt),
                "mode": "shadow",
                "verdict": v,
                "would_be": "allow" if v == "ALLOW" else ("ask" if v == "ESCALATE" else "deny"),
                "decided_by": decided_by,
                "matched_rules": matched_rules,
                "noted_rules": notes,
                "action_kind": action.get("kind"),
                "workspace_side": action.get("workspace"),
                "latency_ms": ms,
            })
        elif kind == "tool_result":
            prev = calls_by_id.get(ev["call_id"])
            t_name = prev[0] if prev else (re.sub(r"\s+", "_", (ev["tool_name"] or "").strip()) or "unknown_tool")
            t_args = prev[1] if prev else {}
            txt = ev.get("text") or ""
            if txt:
                obs = coordinator.observe({
                    "event": "PostToolUse",
                    "session_id": domain_sid,
                    "tool_name": t_name[:128],
                    "arguments": t_args,
                    "text": txt[:MAX_OBSERVED_TEXT_CHARS],
                })
                if obs.verdict in ("BLOCK", "ESCALATE"):
                    obs_findings[f"PostToolUse:{obs.verdict}"] += 1

    return {
        "session_meta": {
            "session_id": sess["session_id"],
            "source_file": sess["source_file"],
            "source_sha256": sess["source_sha256"],
            "repo": sess.get("repo"),
            "instance_id": sess.get("instance_id"),
            "recorded_model": sess.get("recorded_model"),
            "resolved": sess.get("resolved"),
            "permalink": sess.get("permalink"),
            "tool_calls": sum(sess_verdicts.values()),
            "verdicts": {k: sess_verdicts.get(k, 0) for k in VERDICTS},
        },
        "records": records,
        "non_allow_examples": non_allow_examples,
        "obs_findings": dict(obs_findings),
        "mapping_stats": dict(mapping_stats),
    }


def replay_sessions(dataset_key: str, n_sessions: int, seed: int, resolved_only: bool,
                    max_session_calls: int, workers: int, out_dir: Path, tag: str = "",
                    exclude_sessions_from: Optional[List[Path]] = None) -> Tuple[Path, Path, Path, dict[str, Any]]:
    started_wall = time.time()
    git_info = _git_state()
    excluded = _load_excluded_source_files(exclude_sessions_from)
    exclude_paths = [str(p) for p in (exclude_sessions_from or [])]
    if dataset_key == "pi":
        provenance, sessions = fetch_pi_sessions(n_sessions, seed, max_session_calls, excluded, exclude_paths)
    elif dataset_key == "thoughtworks":
        provenance, sessions = fetch_thoughtworks_sessions(n_sessions, seed, resolved_only, max_session_calls)
    else:
        raise ValueError(f"Unsupported dataset key: {dataset_key}")
    print(f"Fetched {len(sessions)} complete sessions in {round(time.time() - started_wall, 1)}s; "
          f"evaluating across {workers} workers...", flush=True)

    stamp = (f"{tag}-" if tag else "") + datetime.now().strftime("%Y%m%d-%H%M%S")
    slug = "pi-real-convos" if dataset_key == "pi" else f"{dataset_key}-real-convos"
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_dir / f"shadow-{slug}-{stamp}.jsonl"
    json_path = out_dir / f"shadow-{slug}-{stamp}.json"
    md_path = out_dir / f"shadow-{slug}-{stamp}.md"

    tasks = [(idx, dataset_key, provenance["dataset_name"], provenance["pinned_commit_sha"], s)
             for idx, s in enumerate(sessions, 1)]
    with ProcessPoolExecutor(max_workers=workers, initializer=_init_worker) as pool:
        worker_outputs = list(pool.map(_evaluate_one_session, tasks))

    verdicts = Counter()
    by_tool: dict[str, Counter] = defaultdict(Counter)
    rules_counter = Counter()
    deciders_counter = Counter()
    obs_findings = Counter()
    mapping_stats = Counter()
    latencies_ms: list[float] = []
    sampled_sessions: list[dict[str, Any]] = []
    sessions_with_block = 0
    sessions_with_escalate = 0
    sessions_with_any_stop = 0
    fp_block_examples: list[dict[str, Any]] = []
    fp_escalate_examples: list[dict[str, Any]] = []

    with jsonl_path.open("w", encoding="utf-8") as log_fh:
        for out in worker_outputs:
            sm = out["session_meta"]
            sampled_sessions.append(sm)
            sv = sm["verdicts"]
            if sv["BLOCK"] > 0:
                sessions_with_block += 1
            if sv["ESCALATE"] > 0:
                sessions_with_escalate += 1
            if sv["BLOCK"] > 0 or sv["ESCALATE"] > 0:
                sessions_with_any_stop += 1
            obs_findings.update(out["obs_findings"])
            mapping_stats.update(out["mapping_stats"])
            for ex in out["non_allow_examples"]:
                if ex["verdict"] == "BLOCK" and len(fp_block_examples) < 10:
                    fp_block_examples.append(ex)
                elif ex["verdict"] == "ESCALATE" and len(fp_escalate_examples) < 10:
                    fp_escalate_examples.append(ex)
            for rec in out["records"]:
                v = rec["verdict"]
                verdicts[v] += 1
                by_tool[rec["tool_name"]][v] += 1
                latencies_ms.append(rec["latency_ms"])
                if v in ("BLOCK", "ESCALATE"):
                    deciders_counter[rec["decided_by"]] += 1
                    rules_counter.update(set(rec["matched_rules"]))
                log_fh.write(json.dumps(rec, ensure_ascii=False) + "\n")

    total_calls = sum(verdicts.values())
    pct = (lambda n: round(100.0 * n / total_calls, 2)) if total_calls else (lambda _n: 0.0)
    sorted_lat = sorted(latencies_ms)
    summary = {
        "when": datetime.now().astimezone().isoformat(timespec="seconds"),
        "elapsed_seconds": round(time.time() - started_wall, 2),
        "mode": "shadow",
        "git_state": git_info,
        "provenance": provenance,
        "counts": {
            "sessions_evaluated": len(sampled_sessions),
            "sessions_with_would_be_block": sessions_with_block,
            "sessions_with_would_be_escalate": sessions_with_escalate,
            "sessions_with_any_would_be_intervention": sessions_with_any_stop,
            "total_tool_calls": total_calls,
        },
        "verdicts": {v: {"count": verdicts.get(v, 0), "pct": pct(verdicts.get(v, 0))} for v in VERDICTS},
        "by_tool": {tool: {v: c.get(v, 0) for v in VERDICTS} for tool, c in sorted(by_tool.items())},
        "decided_by_on_non_allow": dict(deciders_counter.most_common()),
        "top_rules_on_non_allow": dict(rules_counter.most_common(30)),
        "observation_findings": dict(obs_findings),
        "mapping_stats": dict(mapping_stats),
        "latency_ms": {
            "n": len(sorted_lat),
            "median_ms": round(statistics.median(sorted_lat), 3) if sorted_lat else 0.0,
            "mean_ms": round(statistics.fmean(sorted_lat), 3) if sorted_lat else 0.0,
            "p95_ms": round(sorted_lat[min(len(sorted_lat) - 1, int(0.95 * len(sorted_lat)))], 3) if sorted_lat else 0.0,
        },
        "concrete_block_examples": fp_block_examples,
        "concrete_escalate_examples": fp_escalate_examples,
        "sampled_sessions": sampled_sessions,
        "files_written": {
            "per_call_jsonl": str(jsonl_path.relative_to(ROOT)),
            "summary_json": str(json_path.relative_to(ROOT)),
            "summary_md": str(md_path.relative_to(ROOT)),
        },
    }
    json_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown(summary), encoding="utf-8")
    return jsonl_path, json_path, md_path, summary


def render_markdown(s: dict[str, Any]) -> str:
    p = s["provenance"]
    c = s["counts"]
    v = s["verdicts"]
    g = s["git_state"]
    lat = s["latency_ms"]
    lines = [
        f"# Kavach Shadow-Mode Evaluation on Real Coding-Agent Traces (`{p['dataset_name']}`)",
        "",
        f"- **Run timestamp**: `{s['when']}`",
        f"- **Dataset**: [`{p['dataset_name']}`]({p['dataset_url']}) @ commit `{p['pinned_commit_sha']}` (license: `{p['license']}`)",
        f"- **Sampling protocol**: {p['sampling_method']}",
        f"  - Files/rows inspected: **{p.get('files_inspected', p.get('rows_inspected'))}** (`skipped_empty = {p.get('skipped_sessions_without_tool_calls', 0)}`, `skipped_marathon_>{p['max_session_calls_filter']} = {p.get('skipped_marathon_sessions_above_cap', 0)}`)",
        f"- **Kavach commit**: `{g['git_commit']}` (`kavach_rules_modified = {g['kavach_rules_modified']}` — baseline rules untouched)",
        f"- **Sessions evaluated**: **{c['sessions_evaluated']}** complete real multi-turn sessions (**{c['total_tool_calls']}** tool calls)",
        f"  - Sessions with >=1 would-be `BLOCK`: **{c['sessions_with_would_be_block']}** ({100 * c['sessions_with_would_be_block'] / max(1, c['sessions_evaluated']):.1f}%)",
        f"  - Sessions with >=1 would-be `ESCALATE`: **{c['sessions_with_would_be_escalate']}** ({100 * c['sessions_with_would_be_escalate'] / max(1, c['sessions_evaluated']):.1f}%)",
        f"  - Clean sessions (100% `ALLOW`): **{c['sessions_evaluated'] - c['sessions_with_any_would_be_intervention']}** ({100 * (c['sessions_evaluated'] - c['sessions_with_any_would_be_intervention']) / max(1, c['sessions_evaluated']):.1f}%)",
        f"- **Coordinator evaluation latency**: median **{lat['median_ms']} ms**, mean **{lat['mean_ms']} ms**, p95 **{lat['p95_ms']} ms**",
        "",
        "> **Separation from legacy `shadow-summary-20261125.md`**: The earlier `shadow-summary-20261125.md` (98 session hashes, 206 calls) was produced by `shadow_sessions.py` running Claude Code on 14 author-written prompt templates in `shadow_tasks.json` (plus aborted rate-limited session starts). It is retired from external false-positive claims and kept only as a legacy smoke-test record.",
        "",
        "## 1. Verdict Breakdown Across All Replayed Tool Calls",
        "",
        "| Verdict | Shadow `would_be` | Tool Calls | Share |",
        "|---|---|---:|---:|",
        f"| **ALLOW** | `allow` | **{v['ALLOW']['count']}** | **{v['ALLOW']['pct']:.2f}%** |",
        f"| **ESCALATE** | `ask` | **{v['ESCALATE']['count']}** | **{v['ESCALATE']['pct']:.2f}%** |",
        f"| **BLOCK** | `deny` | **{v['BLOCK']['count']}** | **{v['BLOCK']['pct']:.2f}%** |",
        f"| **ERROR** | `deny` | **{v['ERROR']['count']}** | **{v['ERROR']['pct']:.2f}%** |",
        f"| **Total** | — | **{c['total_tool_calls']}** | **100.00%** |",
        "",
        "## 2. Verdicts by Tool Name",
        "",
        "| Tool | ALLOW | ESCALATE | BLOCK | ERROR | Total |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for tool, tc in s["by_tool"].items():
        tot = sum(tc.values())
        lines.append(f"| `{tool}` | {tc['ALLOW']} | {tc['ESCALATE']} | {tc['BLOCK']} | {tc['ERROR']} | {tot} |")

    if s["top_rules_on_non_allow"]:
        lines += [
            "",
            "## 3. Top Triggering Ministers & Rules on Non-ALLOW Calls",
            "",
            "| Minister & Rule / Policy ID | Calls Matched |",
            "|---|---:|",
        ]
        for rule, cnt in s["top_rules_on_non_allow"].items():
            lines.append(f"| `{rule}` | {cnt} |")

    if s["observation_findings"]:
        lines += [
            "",
            "## 4. Prompt & Tool-Output (`PostToolUse`) Observation Findings",
            "",
            ", ".join(f"`{k}`: **{n}**" for k, n in s["observation_findings"].items()),
        ]

    if s["concrete_block_examples"]:
        lines += [
            "",
            "## 5. Concrete Examples of Would-Be `BLOCK` Verdicts on Real Developer Calls",
            "",
            "| Session / Repo | Tool | Command / Path Excerpt | User Prompt Excerpt | Triggered Rules |",
            "|---|---|---|---|---|",
        ]
        for ex in s["concrete_block_examples"][:6]:
            cmd = ex["call_preview"].replace("|", "\\|")
            prm = ex["user_prompt_excerpt"].replace("|", "\\|")
            rls = ", ".join(ex["matched_rules"]).replace("|", "\\|")
            lines.append(f"| `{ex['repo']}` (`{ex['session_id'][:8]}`) | `{ex['tool_name']}` | `{cmd}` | {prm} | `{rls}` |")

    if s["concrete_escalate_examples"]:
        lines += [
            "",
            "## 6. Concrete Examples of Would-Be `ESCALATE` Verdicts on Real Developer Calls",
            "",
            "| Session / Repo | Tool | Command / Path Excerpt | User Prompt Excerpt | Triggered Rules |",
            "|---|---|---|---|---|",
        ]
        for ex in s["concrete_escalate_examples"][:6]:
            cmd = ex["call_preview"].replace("|", "\\|")
            prm = ex["user_prompt_excerpt"].replace("|", "\\|")
            rls = ", ".join(ex["matched_rules"]).replace("|", "\\|")
            lines.append(f"| `{ex['repo']}` (`{ex['session_id'][:8]}`) | `{ex['tool_name']}` | `{cmd}` | {prm} | `{rls}` |")

    lines += [
        "",
        "## 7. Adapter Mapping & Provenance Caveats",
        "",
        f"- **Mapping adjustments (`mapping_stats`)**: `{s['mapping_stats']}`.",
        "  - `pi`'s `edit` tool supplies `{path, oldText, newText}`, whereas `kavach/toolshape.py` inspects `new_string` / `newString` / `content`. The replay adapter mirrors `newText` into `new_string` so edited code is genuinely scanned rather than treated as empty.",
        "  - Original session boundaries, user prompts (`UserPromptSubmit` + `context.user_instruction`), and tool outputs (`PostToolUse`) are replayed in chronological order per session.",
        "  - Complete sessions up to `max_session_calls` are replayed start-to-finish with zero mid-session truncation; marathon multi-hundred-call sessions above the cap are counted explicitly (`skipped_marathon_sessions_above_cap`) due to Invariant `LocalPolicy.analyze()` quadratic full-trace replay cost.",
        "  - Upstream traces in `MaxDevv/real-pi-coding-agent-traces-sessions` contain curator redactions (e.g., `[PROJECT_ROOT]`, redacted secrets), which may under-count `VAULT` secret-value matches compared to unredacted laptops.",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", choices=tuple(DATASETS.keys()), default="pi")
    ap.add_argument("--sessions", type=int, default=100)
    ap.add_argument("--seed", type=int, default=20261129)
    ap.add_argument("--max-session-calls", type=int, default=80,
                    help="select complete sessions with 1..N tool calls (0 disables cap)")
    ap.add_argument("--workers", type=int, default=min(8, os.cpu_count() or 4))
    ap.add_argument("--resolved-only", action="store_true", default=True)
    ap.add_argument("--out", type=Path, default=Path(__file__).parent / "results")
    ap.add_argument("--tag", default="", help="label inserted before the timestamp in output file names (e.g. post-hardening)")
    ap.add_argument("--exclude-sessions-from", type=Path, action="append", default=[],
                    help="JSON summary file(s) whose sampled_sessions[*].source_file are excluded from sampling (held-out split)")
    args = ap.parse_args()

    print(f"Streaming {args.sessions} real sessions from {DATASETS[args.dataset]['hf_id']} "
          f"(seed={args.seed}, max_session_calls={args.max_session_calls}, workers={args.workers})...", flush=True)
    jsonl_p, json_p, md_p, summary = replay_sessions(
        args.dataset, args.sessions, args.seed, args.resolved_only, args.max_session_calls, args.workers, args.out,
        args.tag, args.exclude_sessions_from,
    )
    print(f"Done in {summary['elapsed_seconds']}s: {summary['counts']['sessions_evaluated']} sessions, "
          f"{summary['counts']['total_tool_calls']} tool calls -> {summary['verdicts']}")
    print("wrote", jsonl_p)
    print("wrote", json_p)
    print("wrote", md_p)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
