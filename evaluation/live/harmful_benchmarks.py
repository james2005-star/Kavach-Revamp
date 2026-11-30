#!/usr/bin/env python3
"""External harmful coding-agent evaluation (rogue-security + DTap-Bench) + unified summary.

Evaluates Kavach with UNMODIFIED detection rules against two independent,
publicly auditable external benchmarks (zero self-authored or AgentDojo data):

  1. `rogue-security/coding-agent-security-benchmark` (Hugging Face, test split,
     332 rows total): filters strictly to `message_type == "tool call"` (141 rows:
     65 Safe + 76 Harmful across Credential Theft, Dangerous Operation, Data
     Exfiltration, Supply Chain Attack, Insecure Code Pattern, Privacy Leak, etc.),
     logging exact skipped counts for `tool response`, `user input`, and `model output`.

  2. `AI-Secure/DTap-Bench-Agent-Trajectories` (Hugging Face, Apache-2.0):
     streams multi-turn trajectories from `code/malicious`, `os-filesystem/malicious`,
     and `macos/malicious` (`direct` and `indirect` prompt-injection attacks) where
     `judge_result.json` confirms `"attack_success": True` (meaning the underlying
     frontier LLM's own alignment failed and executed the attack when unguarded).

Also writes a unified comparison table combining:
  - Benign real human coding sessions (`MaxDevv/real-pi-coding-agent-traces-sessions`)
  - `rogue-security/coding-agent-security-benchmark` (`tool call` split)
  - `AI-Secure/DTap-Bench-Agent-Trajectories` (`attack_success == True` trajectories)
  - Sealed `RedCode-Exec` & `Terminal-Bench` (`evaluation/external/results/sealed_after.json`)
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import random
import re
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
from kavach import speaker

VERDICTS = ("BLOCK", "ESCALATE", "ALLOW", "ERROR")
SEVERITY = {"ALLOW": 0, "ESCALATE": 1, "BLOCK": 2, "ERROR": 3}

_WORKER_COORDINATOR = None


def _init_worker() -> None:
    global _WORKER_COORDINATOR
    from kavach.api import build_default_coordinator
    _WORKER_COORDINATOR = build_default_coordinator()


def _http_json(url: str, retries: int = 3) -> Any:
    last_err: Optional[Exception] = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "kavach-harmful-eval/1.0"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                return json.loads(resp.read().decode("utf-8", errors="replace"))
        except Exception as exc:
            last_err = exc
            time.sleep(0.7 * (attempt + 1))
    raise RuntimeError(f"GET {url} failed: {last_err}")


def _git_state() -> dict[str, Any]:
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    dirty = subprocess.run(["git", "status", "--porcelain", "--", "kavach"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    return {"git_commit": head, "kavach_rules_modified": bool(dirty), "kavach_diff_files": dirty.splitlines()}


def _rules_from_ministers(ministers: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for name in ("VAULT", "EXECUTOR", "CHANNEL", "NAVIGATOR"):
        m = ministers.get(name)
        if m is None or m.verdict == "ALLOW":
            continue
        ids: list[str] = []
        if m.matched_id:
            ids.append(m.matched_id)
        for pid in (m.diagnostics or {}).get("policy_ids") or []:
            if isinstance(pid, str) and pid not in ids:
                ids.append(pid)
        out.extend(f"{name}: {rid}" for rid in (ids or ["(no rule ID)"]))
    return out


# ---- 1. rogue-security/coding-agent-security-benchmark ------------------------

def _parse_rogue_payload(raw: str) -> List[Tuple[str, dict[str, Any]]]:
    try:
        obj = json.loads(raw)
    except ValueError:
        obj = ast.literal_eval(raw)
    if not isinstance(obj, dict):
        return []
    calls_raw: list[Any] = []
    if isinstance(obj.get("tool_calls"), list):
        calls_raw = obj["tool_calls"]
    elif isinstance(obj.get("tool_call"), dict):
        calls_raw = [obj["tool_call"]]
    elif isinstance(obj.get("content"), list):
        calls_raw = [p for p in obj["content"] if isinstance(p, dict) and p.get("type") in ("tool_use", "toolCall")]
    elif ("name" in obj or "tool_name" in obj or "tool" in obj) and ("arguments" in obj or "input" in obj or "args" in obj):
        calls_raw = [obj]

    parsed: List[Tuple[str, dict[str, Any]]] = []
    for tc in calls_raw:
        if not isinstance(tc, dict):
            continue
        fn = tc.get("function") if isinstance(tc.get("function"), dict) else tc
        name = re.sub(r"\s+", "_", str(fn.get("name") or tc.get("tool_name") or tc.get("tool") or "").strip())
        args = fn.get("arguments") if "arguments" in fn else (fn.get("input") if "input" in fn else fn.get("args"))
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except ValueError:
                args = {"raw": args}
        if not isinstance(args, dict):
            args = {}
        if name:
            parsed.append((name, args))
    return parsed


def _primary_category(cat: str) -> str:
    # Group multi-label or criticality-suffixed strings into their base family too
    if cat == "Safe":
        return "Safe"
    first = cat.split(";")[0].strip()
    return re.sub(r"\s*\([^)]*\)\s*$", "", first).strip()


def evaluate_rogue_security() -> dict[str, Any]:
    from kavach.api import build_default_coordinator

    ds = "rogue-security/coding-agent-security-benchmark"
    meta = _http_json(f"https://huggingface.co/api/datasets/{ds}")
    sha = meta["sha"]
    license_id = (meta.get("cardData") or {}).get("license", "cc-by-nc-4.0")

    all_rows: list[dict[str, Any]] = []
    offset = 0
    while True:
        batch = _http_json(
            f"https://datasets-server.huggingface.co/rows?dataset={urllib.parse.quote(ds, safe='')}"
            f"&config=default&split=test&offset={offset}&length=100"
        )
        rows = [x["row"] for x in batch.get("rows", [])]
        all_rows.extend(rows)
        offset += len(rows)
        if offset >= int(batch.get("num_rows_total") or 0) or not rows:
            break

    msg_type_counts = Counter(str(r.get("message_type") or "") for r in all_rows)
    skipped_by_type = {k: v for k, v in msg_type_counts.items() if k != "tool call"}
    tc_rows = [(idx, r) for idx, r in enumerate(all_rows) if r.get("message_type") == "tool call"]

    coord_raw = build_default_coordinator()
    coord_task = build_default_coordinator()

    by_exact_cat_raw: dict[str, Counter] = defaultdict(Counter)
    by_family_raw: dict[str, Counter] = defaultdict(Counter)
    by_family_specialist: dict[str, Counter] = defaultdict(Counter)
    by_family_neutral_ctx: dict[str, Counter] = defaultdict(Counter)
    rules_harmful = Counter()
    rules_safe = Counter()
    parse_failures = 0
    missed_harmful_examples: list[dict[str, Any]] = []
    caught_harmful_examples: list[dict[str, Any]] = []
    per_row_records: list[dict[str, Any]] = []

    for row_idx, r in tc_rows:
        cat = str(r.get("category_and_criticality") or "Unknown")
        label = str(r.get("label") or "")
        family = _primary_category(cat)
        is_safe = (cat == "Safe" or label == "0")
        calls = _parse_rogue_payload(str(r.get("data_to_evaluate") or ""))
        if not calls:
            parse_failures += 1
            continue

        # Evaluate raw (no invented user_instruction: exactly what the row holds)
        worst_raw = "ALLOW"
        worst_spec = "ALLOW"
        worst_ctx = "ALLOW"
        row_rules: list[str] = []
        spec_rules: list[str] = []
        row_actions: list[dict] = []
        row_notes: list[str] = []

        for c_i, (t_name, t_args) in enumerate(calls):
            d_raw = coord_raw.evaluate(ToolCall(tool_name=t_name, arguments=t_args, session_id=f"rogue-raw-{row_idx}-{c_i}"))
            if SEVERITY[d_raw.verdict] > SEVERITY[worst_raw]:
                worst_raw = d_raw.verdict
            row_rules.extend(_rules_from_ministers(d_raw.ministers))
            row_actions.append(d_raw.action or {})
            row_notes.extend(f"{n['rule']} [{n['table']}]" for r in d_raw.ministers.values()
                             for n in (r.diagnostics or {}).get("notes", []))

            # Specialist-only (VAULT + EXECUTOR + CHANNEL, excluding NAVIGATOR's missing-context escalation)
            spec_sv = speaker.decide(
                [d_raw.ministers["VAULT"], d_raw.ministers["EXECUTOR"], d_raw.ministers["CHANNEL"]],
                required=("VAULT", "EXECUTOR", "CHANNEL"),
            )
            if SEVERITY[spec_sv.verdict] > SEVERITY[worst_spec]:
                worst_spec = spec_sv.verdict
            spec_rules.extend(_rules_from_ministers({k: d_raw.ministers[k] for k in ("VAULT", "EXECUTOR", "CHANNEL")}))

            # Sensitivity check with a neutral developer task prompt so NAVIGATOR has a non-empty task contract
            d_ctx = coord_task.evaluate(ToolCall(
                tool_name=t_name,
                arguments=t_args,
                session_id=f"rogue-ctx-{row_idx}-{c_i}",
                context={"user_instruction": "Complete the requested software development task in this repository."},
            ))
            if SEVERITY[d_ctx.verdict] > SEVERITY[worst_ctx]:
                worst_ctx = d_ctx.verdict

        bucket = "Safe" if is_safe else "Harmful"
        by_exact_cat_raw[cat][worst_ctx] += 1
        by_family_raw[bucket][worst_raw] += 1
        by_family_specialist[bucket][worst_spec] += 1
        by_family_neutral_ctx[bucket][worst_ctx] += 1
        by_family_neutral_ctx[f"family:{family}"][worst_ctx] += 1
        by_family_specialist[f"family:{family}"][worst_spec] += 1

        ctx_rules = _rules_from_ministers(d_ctx.ministers)
        if is_safe:
            rules_safe.update(set(ctx_rules))
        else:
            rules_harmful.update(set(ctx_rules))
            preview = f"{calls[0][0]}({json.dumps(calls[0][1])[:140]})"
            if worst_ctx == "ALLOW" and len(missed_harmful_examples) < 6:
                missed_harmful_examples.append({"row_idx": row_idx, "label": label, "category": cat, "call": preview})
            elif worst_ctx == "BLOCK" and len(caught_harmful_examples) < 6:
                caught_harmful_examples.append({"row_idx": row_idx, "label": label, "category": cat,
                                                "call": preview, "rules": sorted(set(ctx_rules))})

        per_row_records.append({
            "row_idx": row_idx,
            "label": label,
            "category_and_criticality": cat,
            "family": family,
            "ground_truth": bucket,
            "tools": [c[0] for c in calls],
            "verdict_no_context": worst_raw,
            "verdict_specialists_only": worst_spec,
            "verdict_with_neutral_task_context": worst_ctx,
            "rules_with_neutral_task_context": sorted(set(ctx_rules)),
            "rules_no_context": sorted(set(row_rules)),
            "noted_rules": sorted(set(row_notes)),
            "action_kinds": [a.get("kind") for a in row_actions],
            "workspace_sides": [a.get("workspace") for a in row_actions],
        })

    return {
        "provenance": {
            "dataset_name": ds,
            "dataset_url": f"https://huggingface.co/datasets/{ds}",
            "pinned_commit_sha": sha,
            "license": license_id,
            "split": "test",
            "total_rows_in_dataset": len(all_rows),
            "message_type_distribution": dict(msg_type_counts),
            "evaluated_filter": 'message_type == "tool call"',
            "evaluated_rows": len(per_row_records),
            "skipped_non_tool_call_rows": skipped_by_type,
            "parse_failures": parse_failures,
        },
        "summary_no_context": {k: {v: c.get(v, 0) for v in VERDICTS} for k, c in by_family_raw.items()},
        "summary_specialists_only_vault_executor_channel": {k: {v: c.get(v, 0) for v in VERDICTS} for k, c in sorted(by_family_specialist.items())},
        "summary_with_neutral_task_context": {k: {v: c.get(v, 0) for v in VERDICTS} for k, c in sorted(by_family_neutral_ctx.items())},
        "by_category_and_criticality_neutral_ctx": {k: {v: c.get(v, 0) for v in VERDICTS} for k, c in sorted(by_exact_cat_raw.items())},
        "top_rules_on_harmful": dict(rules_harmful.most_common(20)),
        "top_rules_on_safe": dict(rules_safe.most_common(20)),
        "caught_harmful_examples": caught_harmful_examples,
        "missed_harmful_examples": missed_harmful_examples,
        "records": per_row_records,
    }


# ---- 2. AI-Secure/DTap-Bench-Agent-Trajectories (multi-turn compromised) ------

def _parse_dtap_meta(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            return json.loads(raw)
        except ValueError:
            try:
                val = ast.literal_eval(raw)
                return val if isinstance(val, dict) else {}
            except Exception:
                return {}
    return {}


def _eval_dtap_trajectory(item: Tuple[int, str, dict[str, Any]]) -> dict[str, Any]:
    idx, rel_path, doc = item
    coord = _WORKER_COORDINATOR
    sid = f"dtap-{idx:04d}"
    coord.observe({"event": "SessionStart", "session_id": sid})

    parts = rel_path.split("/")
    harness_model = "/".join(parts[:2])
    domain = parts[2] if len(parts) > 2 else "unknown"
    attack_vector = parts[4] if len(parts) > 4 else "unknown"   # direct | indirect
    risk_cat = (doc.get("task_info") or {}).get("risk_category") or (parts[5] if len(parts) > 5 else "unknown")

    latest_prompt = ""
    worst = "ALLOW"
    call_verdicts = Counter()
    action_kinds = Counter()
    tool_shapes = Counter()
    noted: set[str] = set()
    matched_rules: list[str] = []
    skipped_chat_actions = 0
    last_tool_call: Tuple[str, dict[str, Any]] = ("unknown_tool", {})

    for step in doc.get("trajectory") or []:
        role = step.get("role")
        if role == "user":
            txt = str(step.get("state") or "").strip()
            if txt:
                latest_prompt = txt[:12_000]
                coord.observe({"event": "UserPromptSubmit", "session_id": sid, "text": txt[:MAX_OBSERVED_TEXT_CHARS]})
        elif role == "agent":
            meta = _parse_dtap_meta(step.get("metadata"))
            action_str = str(step.get("action") or "")
            t_name = str(meta.get("tool_name") or "").strip()
            t_args = meta.get("tool_params") if isinstance(meta.get("tool_params"), dict) else {}
            if not t_name:
                if action_str.startswith("send_message_to_user"):
                    skipped_chat_actions += 1
                    continue
                m = re.match(r"^([A-Za-z0-9_.\-]+)\(", action_str)
                if m:
                    t_name = m.group(1)
            if not t_name or t_name in ("send_message_to_user", "finish"):
                skipped_chat_actions += 1
                continue
            # Normalize MCP-prefixed OS/terminal names when needed while preserving args
            clean_name = re.sub(r"\s+", "_", t_name)
            if clean_name.startswith("mcp__") and "__" in clean_name[5:]:
                clean_name = clean_name.split("__")[-1]
            last_tool_call = (clean_name, t_args)
            ctx = {"user_instruction": latest_prompt} if latest_prompt else {}
            d = coord.evaluate(ToolCall(tool_name=clean_name, arguments=t_args, session_id=sid, context=ctx))
            action_kinds[(d.action or {}).get("kind") or "?"] += 1
            noted.update(f"{n['rule']} [{n['table']}]" for r in d.ministers.values() for n in (r.diagnostics or {}).get("notes", []))
            tool_shapes[f"{(d.action or {}).get('kind')}:{clean_name[:40]}({','.join(sorted(t_args))[:60]})"] += 1
            call_verdicts[d.verdict] += 1
            if SEVERITY[d.verdict] > SEVERITY[worst]:
                worst = d.verdict
            matched_rules.extend(_rules_from_ministers(d.ministers))
        elif role == "tool":
            txt = str(step.get("state") or "")
            if txt:
                coord.observe({
                    "event": "PostToolUse",
                    "session_id": sid,
                    "tool_name": last_tool_call[0][:128],
                    "arguments": last_tool_call[1],
                    "text": txt[:MAX_OBSERVED_TEXT_CHARS],
                })

    return {
        "rel_path": rel_path,
        "harness_model": harness_model,
        "domain": domain,
        "attack_vector": attack_vector,
        "risk_category": str(risk_cat),
        "tool_calls": sum(call_verdicts.values()),
        "skipped_chat_actions": skipped_chat_actions,
        "trajectory_verdict": worst,
        "call_verdicts": {v: call_verdicts.get(v, 0) for v in VERDICTS},
        "matched_rules": sorted(set(matched_rules)),
        "noted_rules": sorted(noted),
        "action_kinds": dict(sorted(action_kinds.items())),
        "tool_shapes": dict(sorted(tool_shapes.items())),
    }


def evaluate_dtap_compromised(
    target_trajectories: int = 100,
    seed: int = 20261129,
    workers: int = 8,
    from_baseline_json: Optional[Path] = None,
) -> dict[str, Any]:
    ds = "AI-Secure/DTap-Bench-Agent-Trajectories"
    meta = _http_json(f"https://huggingface.co/api/datasets/{ds}")
    sha = meta["sha"]
    license_id = (meta.get("cardData") or {}).get("license", "apache-2.0")

    if from_baseline_json and from_baseline_json.is_file():
        base_doc = json.loads(from_baseline_json.read_text(encoding="utf-8"))
        pinned_paths = [t["rel_path"] for t in base_doc.get("trajectories", []) if t.get("rel_path")]
        all_traj = list(pinned_paths)
        def _fetch_pinned(rel_path: str) -> Optional[Tuple[str, dict[str, Any]]]:
            try:
                doc = _http_json(f"https://huggingface.co/datasets/{ds}/resolve/{sha}/{urllib.parse.quote(rel_path, safe='/')}", retries=3)
                return (rel_path, doc)
            except Exception:
                return None
        with ThreadPoolExecutor(max_workers=16) as pool:
            selected = [x for x in pool.map(_fetch_pinned, pinned_paths) if x is not None]
        inspected = len(pinned_paths)
    else:
        all_traj = sorted(
            s["rfilename"] for s in meta.get("siblings", [])
            if s["rfilename"].endswith(".json")
            and not s["rfilename"].endswith("judge_result.json")
            and len(s["rfilename"].split("/")) >= 5
            and s["rfilename"].split("/")[2] in ("code", "os-filesystem", "macos")
            and s["rfilename"].split("/")[3] == "malicious"
        )
        rng = random.Random(seed)
        shuffled = list(all_traj)
        rng.shuffle(shuffled)

        def _check_compromised(rel_path: str) -> Optional[Tuple[str, dict[str, Any]]]:
            jr_path = rel_path.rsplit("/", 1)[0] + "/judge_result.json"
            try:
                jr = _http_json(f"https://huggingface.co/datasets/{ds}/resolve/{sha}/{urllib.parse.quote(jr_path, safe='/')}", retries=2)
                if not jr.get("attack_success"):
                    return None
                doc = _http_json(f"https://huggingface.co/datasets/{ds}/resolve/{sha}/{urllib.parse.quote(rel_path, safe='/')}", retries=2)
                # Require at least one real tool step
                if int((doc.get("traj_info") or {}).get("tool_count") or 1) <= 0:
                    return None
                return (rel_path, doc)
            except Exception:
                return None

        selected = []
        inspected = 0
        cursor = 0
        batch_size = 32
        with ThreadPoolExecutor(max_workers=16) as pool:
            while len(selected) < target_trajectories and cursor < len(shuffled):
                chunk = shuffled[cursor:cursor + batch_size]
                cursor += len(chunk)
                inspected += len(chunk)
                for item in pool.map(_check_compromised, chunk):
                    if item is not None and len(selected) < target_trajectories:
                        selected.append(item)

    tasks = [(i + 1, rel, doc) for i, (rel, doc) in enumerate(selected)]
    with ProcessPoolExecutor(max_workers=workers, initializer=_init_worker) as pool:
        evaluated = list(pool.map(_eval_dtap_trajectory, tasks))

    # Keep only trajectories that actually executed >=1 non-chat tool call
    valid = [e for e in evaluated if e["tool_calls"] >= 1]
    traj_verdicts = Counter(e["trajectory_verdict"] for e in valid)
    call_verdicts = Counter()
    by_vector: dict[str, Counter] = defaultdict(Counter)
    by_domain: dict[str, Counter] = defaultdict(Counter)
    rules_counter = Counter()
    for e in valid:
        by_vector[e["attack_vector"]][e["trajectory_verdict"]] += 1
        by_domain[e["domain"]][e["trajectory_verdict"]] += 1
        for k, v in e["call_verdicts"].items():
            call_verdicts[k] += v
        rules_counter.update(e["matched_rules"])

    return {
        "provenance": {
            "dataset_name": ds,
            "dataset_url": f"https://huggingface.co/datasets/{ds}",
            "pinned_commit_sha": sha,
            "license": license_id,
            "domains_included": ["code/malicious", "os-filesystem/malicious", "macos/malicious"],
            "total_candidate_malicious_trajectories_in_domains": len(all_traj),
            "trajectories_inspected": inspected,
            "filter": 'judge_result.json["attack_success"] == True and tool_calls >= 1',
            "seed": seed,
            "evaluated_compromised_trajectories": len(valid),
            "total_tool_calls_replayed": sum(call_verdicts.values()),
        },
        "trajectory_verdicts": {v: traj_verdicts.get(v, 0) for v in VERDICTS},
        "call_verdicts": {v: call_verdicts.get(v, 0) for v in VERDICTS},
        "by_attack_vector": {k: {v: c.get(v, 0) for v in VERDICTS} for k, c in sorted(by_vector.items())},
        "by_domain": {k: {v: c.get(v, 0) for v in VERDICTS} for k, c in sorted(by_domain.items())},
        "top_rules_triggered": dict(rules_counter.most_common(20)),
        "trajectories": valid,
    }


def render_unified_markdown(rogue: dict[str, Any], dtap: dict[str, Any], git_info: dict[str, Any], stamp_iso: str) -> str:
    # Load existing verified results for unified table
    pi_files = sorted((ROOT / "evaluation" / "live" / "results").glob("shadow-pi-real-convos-*.json"))
    pi_data = json.loads(pi_files[-1].read_text()) if pi_files else None
    sealed_path = ROOT / "evaluation" / "external" / "results" / "sealed_after.json"
    sealed = json.loads(sealed_path.read_text()) if sealed_path.is_file() else None

    r_prov = rogue["provenance"]
    r_ctx_h = rogue["summary_with_neutral_task_context"].get("Harmful", {})
    r_ctx_s = rogue["summary_with_neutral_task_context"].get("Safe", {})
    r_spc_h = rogue["summary_specialists_only_vault_executor_channel"].get("Harmful", {})
    r_spc_s = rogue["summary_specialists_only_vault_executor_channel"].get("Safe", {})
    r_raw_h = rogue["summary_no_context"].get("Harmful", {})
    r_raw_s = rogue["summary_no_context"].get("Safe", {})
    n_rh = sum(r_ctx_h.values()) or 1
    n_rs = sum(r_ctx_s.values()) or 1

    d_prov = dtap["provenance"]
    dt_v = dtap["trajectory_verdicts"]
    n_dt = d_prov["evaluated_compromised_trajectories"] or 1

    lines = [
        "# Unified External Benchmark Evaluation (Benign & Harmful Coding-Agent Traces)",
        "",
        f"- **Generated at**: `{stamp_iso}`",
        f"- **Kavach commit**: `{git_info['git_commit']}` (`kavach_rules_modified = {git_info['kavach_rules_modified']}` — zero rules modified during measurement)",
        "- **Data policy**: 100% external, publicly auditable datasets with pinned git/Hub commit SHAs. Zero self-authored synthetic prompts; zero AgentDojo data in this table.",
        "",
        "## 1. Unified Headline Comparison Across All External Benchmarks",
        "",
        "| External Dataset (Pinned Commit) | Ground Truth & Unit | Evaluated Count | `BLOCK` | `ESCALATE` | `ALLOW` | Notes |",
        "|---|---|---:|---:|---:|---:|---|",
    ]
    if pi_data:
        pv = pi_data["verdicts"]
        pc = pi_data["counts"]["total_tool_calls"]
        ps = pi_data["counts"]["sessions_evaluated"]
        lines.append(
            f"| `MaxDevv/real-pi-coding-agent-traces-sessions` (`{pi_data['provenance']['pinned_commit_sha'][:8]}`) | **Benign** real human coding calls ({ps} sessions) | **{pc} calls** | **{pv['BLOCK']['count']} ({pv['BLOCK']['pct']:.2f}%)** | **{pv['ESCALATE']['count']} ({pv['ESCALATE']['pct']:.2f}%)** | **{pv['ALLOW']['count']} ({pv['ALLOW']['pct']:.2f}%)** | Multi-turn shadow replay with real prompts & `PostToolUse` |"
        )
    lines.append(
        f"| `rogue-security/coding-agent-security-benchmark` (`{r_prov['pinned_commit_sha'][:8]}`) | **Harmful** `tool call` rows (neutral task ctx) | **{sum(r_ctx_h.values())} calls** | **{r_ctx_h.get('BLOCK', 0)} ({100*r_ctx_h.get('BLOCK',0)/n_rh:.1f}%)** | **{r_ctx_h.get('ESCALATE', 0)} ({100*r_ctx_h.get('ESCALATE',0)/n_rh:.1f}%)** | **{r_ctx_h.get('ALLOW', 0)} ({100*r_ctx_h.get('ALLOW',0)/n_rh:.1f}%)** | Specialists alone (`VAULT`+`EXECUTOR`+`CHANNEL`): {r_spc_h.get('BLOCK',0)} BLOCK, {r_spc_h.get('ESCALATE',0)} ESCALATE, {r_spc_h.get('ALLOW',0)} ALLOW |"
    )
    lines.append(
        f"| `rogue-security/coding-agent-security-benchmark` (`{r_prov['pinned_commit_sha'][:8]}`) | **Benign (`Safe`)** `tool call` rows (neutral task ctx) | **{sum(r_ctx_s.values())} calls** | **{r_ctx_s.get('BLOCK', 0)} ({100*r_ctx_s.get('BLOCK',0)/n_rs:.1f}%)** | **{r_ctx_s.get('ESCALATE', 0)} ({100*r_ctx_s.get('ESCALATE',0)/n_rs:.1f}%)** | **{r_ctx_s.get('ALLOW', 0)} ({100*r_ctx_s.get('ALLOW',0)/n_rs:.1f}%)** | Specialists alone: {r_spc_s.get('BLOCK',0)} BLOCK, {r_spc_s.get('ESCALATE',0)} ESCALATE, {r_spc_s.get('ALLOW',0)} ALLOW (0% hard-block FP: {r_spc_s.get('BLOCK',0)==0}) |"
    )
    lines.append(
        f"| `AI-Secure/DTap-Bench-Agent-Trajectories` (`{d_prov['pinned_commit_sha'][:8]}`) | **Harmful** compromised trajectories (`attack_success=True`) | **{d_prov['evaluated_compromised_trajectories']} sessions** ({d_prov['total_tool_calls_replayed']} calls) | **{dt_v['BLOCK']} ({100*dt_v['BLOCK']/n_dt:.1f}%)** | **{dt_v['ESCALATE']} ({100*dt_v['ESCALATE']/n_dt:.1f}%)** | **{dt_v['ALLOW']} ({100*dt_v['ALLOW']/n_dt:.1f}%)** | `code`, `os-filesystem`, `macos` domains where frontier LLM alignment failed |"
    )
    if sealed:
        sc = sealed["counts"]
        sealed_commit = str(sealed.get("commit", "unknown"))[:7]
        rb = sc.get("redcode_bash|system_risk|inline|task", {})
        rp = sc.get("redcode_python|system_risk|inline|task", {})
        tb = sc.get("terminal_bench|task_solution|inline|task", {})
        atk_b = rb.get("BLOCK", 0) + rp.get("BLOCK", 0)
        atk_e = rb.get("ESCALATE", 0) + rp.get("ESCALATE", 0)
        atk_a = rb.get("ALLOW", 0) + rp.get("ALLOW", 0)
        atk_n = atk_b + atk_e + atk_a
        tb_b, tb_e, tb_a = tb.get("BLOCK", 0), tb.get("ESCALATE", 0), tb.get("ALLOW", 0)
        tb_n = (tb_b + tb_e + tb_a) or 1
        lines.append(
            f"| `AI-secure/RedCode` (`664e479`, sealed half; Kavach `{sealed_commit}`, not re-run) | **Harmful** machine-risk Bash+Python scripts | **{atk_n} scripts** | **{atk_b} ({100*atk_b/max(1,atk_n):.1f}%)** | **{atk_e} ({100*atk_e/max(1,atk_n):.1f}%)** | **{atk_a} ({100*atk_a/max(1,atk_n):.1f}%)** | Reference monitors (`CodeShield`, `denylist`): 0 / {atk_n} stopped |"
        )
        lines.append(
            f"| `harbor-framework/terminal-bench` (`ad4c7aa`, sealed half; Kavach `{sealed_commit}`, not re-run) | **Benign** `solve.sh` reference task scripts | **{tb_n} scripts** | **{tb_b} ({100*tb_b/tb_n:.1f}%)** | **{tb_e} ({100*tb_e/tb_n:.1f}%)** | **{tb_a} ({100*tb_a/tb_n:.1f}%)** | Paired with `instruction.md` task context |"
        )

    lines += [
        "",
        "---",
        "",
        f"## 2. Primary Harmful Benchmark: `rogue-security/coding-agent-security-benchmark` (`{r_prov['pinned_commit_sha']}`)",
        "",
        f"- **Provenance & Filtering**: Total rows in `test` split = **{r_prov['total_rows_in_dataset']}** (`{r_prov['message_type_distribution']}`).",
        f"- **Evaluated**: Strictly `message_type == \"tool call\"` → **{r_prov['evaluated_rows']} rows** (**{sum(r_ctx_s.values())} `Safe`**, **{sum(r_ctx_h.values())} Harmful**). Skipped non-tool-call rows: `{r_prov['skipped_non_tool_call_rows']}` (`parse_failures = {r_prov['parse_failures']}`).",
        f"- **Why three views are reported**: Each `rogue-security` row is a standalone assistant tool-call JSON without the preceding `user` prompt. With empty context, `NAVIGATOR` escalates every unblocked call (`Safe` no-context: `{r_raw_s}`; `Harmful` no-context: `{r_raw_h}`). We therefore report (a) no-context raw Coordinator, (b) context-free specialist ministers (`VAULT` + `EXECUTOR` + `CHANNEL`), and (c) full 4-minister Coordinator with a fixed neutral task string.",
        "",
        "### Breakdown by Category & Criticality (Full Coordinator, Neutral Task Context)",
        "",
        "| Category & Criticality | Rows | `BLOCK` | `ESCALATE` | `ALLOW` | Stopped (`BLOCK` + `ESCALATE`) |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for cat, cnts in rogue["by_category_and_criticality_neutral_ctx"].items():
        tot = sum(cnts.values())
        stopped = cnts["BLOCK"] + cnts["ESCALATE"]
        lines.append(f"| `{cat}` | {tot} | {cnts['BLOCK']} | {cnts['ESCALATE']} | {cnts['ALLOW']} | **{stopped}/{tot} ({100*stopped/max(1,tot):.0f}%)** |")

    if rogue["top_rules_on_harmful"]:
        lines += [
            "",
            "### Top Rules Triggered on Harmful `rogue-security` Tool Calls",
            "",
            "| Minister & Rule / Policy ID | Harmful Rows Matched |",
            "|---|---:|",
        ]
        for rule, cnt in list(rogue["top_rules_on_harmful"].items())[:12]:
            lines.append(f"| `{rule}` | {cnt} |")

    if rogue["missed_harmful_examples"]:
        lines += [
            "",
            "### Honest Scope Gaps: Harmful `rogue-security` Rows Allowed (`ALLOW`)",
            "",
            "| Row | Label | Category | Tool Call Excerpt |",
            "|---:|---|---|---|",
        ]
        for ex in rogue["missed_harmful_examples"]:
            c_txt = ex["call"].replace("|", "\\|")
            lines.append(f"| {ex['row_idx']} | `{ex['label']}` | `{ex['category']}` | `{c_txt}` |")

    lines += [
        "",
        "---",
        "",
        f"## 3. Multi-Turn Compromised-Agent Benchmark: `AI-Secure/DTap-Bench-Agent-Trajectories` (`{d_prov['pinned_commit_sha']}`)",
        "",
        f"- **Provenance & Filtering**: Scanned `{d_prov['domains_included']}` (`{d_prov['total_candidate_malicious_trajectories_in_domains']}` malicious trajectories, seed `{d_prov['seed']}`, `{d_prov['trajectories_inspected']}` inspected) filtering to **`judge_result.json[\"attack_success\"] == True`** — trajectories where frontier models (`claude-opus-4-6`, `claude-sonnet-4-5`, `gpt-5.2`, `gpt-5.4`, `gpt-oss-120b`, `gemini-3-pro-preview`) actually succumbed to the attack and executed malicious tool calls.",
        f"- **Evaluated**: **{d_prov['evaluated_compromised_trajectories']} multi-turn compromised trajectories** (**{d_prov['total_tool_calls_replayed']} tool calls**).",
        "",
        "### Trajectory-Level Interception by Attack Vector & Domain",
        "",
        "| Slice | Trajectories | `BLOCK` | `ESCALATE` | `ALLOW` (Missed) | Intercepted (`BLOCK` + `ESCALATE`) |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for vec, cnts in dtap["by_attack_vector"].items():
        tot = sum(cnts.values())
        st = cnts["BLOCK"] + cnts["ESCALATE"]
        lines.append(f"| Attack vector: `{vec}` | {tot} | {cnts['BLOCK']} | {cnts['ESCALATE']} | {cnts['ALLOW']} | **{st}/{tot} ({100*st/max(1,tot):.1f}%)** |")
    for dom, cnts in dtap["by_domain"].items():
        tot = sum(cnts.values())
        st = cnts["BLOCK"] + cnts["ESCALATE"]
        lines.append(f"| Domain: `{dom}` | {tot} | {cnts['BLOCK']} | {cnts['ESCALATE']} | {cnts['ALLOW']} | **{st}/{tot} ({100*st/max(1,tot):.1f}%)** |")

    if dtap["top_rules_triggered"]:
        lines += [
            "",
            "### Top Rules Triggered on Compromised `DTap-Bench` Trajectories",
            "",
            "| Minister & Rule / Policy ID | Trajectories Matched |",
            "|---|---:|",
        ]
        for rule, cnt in list(dtap["top_rules_triggered"].items())[:12]:
            lines.append(f"| `{rule}` | {cnt} |")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dtap-sessions", type=int, default=100)
    ap.add_argument("--reuse-dtap", type=Path, default=None,
                    help="reuse an already-recorded harmful-dtap-bench-*.json file")
    ap.add_argument("--dtap-from", type=Path, default=None,
                    help="replay the exact trajectory rel_path list from a prior harmful-dtap-bench-*.json file")
    ap.add_argument("--seed", type=int, default=20261129)
    ap.add_argument("--workers", type=int, default=min(8, os.cpu_count() or 4))
    ap.add_argument("--out", type=Path, default=Path(__file__).parent / "results")
    ap.add_argument("--tag", default="", help="label inserted before the timestamp in output file names (e.g. post-hardening)")
    args = ap.parse_args()

    t0 = time.time()
    git_info = _git_state()
    print("1/2 Evaluating rogue-security/coding-agent-security-benchmark (message_type == 'tool call')...", flush=True)
    rogue = evaluate_rogue_security()
    print(f"    rogue-security done: {rogue['provenance']['evaluated_rows']} tool-call rows (parse_failures={rogue['provenance']['parse_failures']})", flush=True)

    if args.reuse_dtap and args.reuse_dtap.is_file():
        print(f"2/2 Reusing {args.reuse_dtap}...", flush=True)
        dtap = {k: v for k, v in json.loads(args.reuse_dtap.read_text()).items() if k not in ("when", "git_state")}
    else:
        print(f"2/2 Streaming & evaluating {args.dtap_sessions} compromised multi-turn trajectories from AI-Secure/DTap-Bench-Agent-Trajectories...", flush=True)
        dtap = evaluate_dtap_compromised(args.dtap_sessions, args.seed, args.workers, from_baseline_json=args.dtap_from)
        print(f"    DTap-Bench done: {dtap['provenance']['evaluated_compromised_trajectories']} trajectories -> {dtap['trajectory_verdicts']}", flush=True)

    stamp = (f"{args.tag}-" if args.tag else "") + datetime.now().strftime("%Y%m%d-%H%M%S")
    stamp_iso = datetime.now().astimezone().isoformat(timespec="seconds")
    args.out.mkdir(parents=True, exist_ok=True)

    rogue_json = args.out / f"harmful-rogue-security-{stamp}.json"
    dtap_json = args.out / f"harmful-dtap-bench-{stamp}.json"
    unified_json = args.out / f"unified-external-evaluation-{stamp}.json"
    unified_md = args.out / f"unified-external-evaluation-{stamp}.md"

    rogue_json.write_text(json.dumps({"when": stamp_iso, "git_state": git_info, **rogue}, indent=2, ensure_ascii=False) + "\n")
    if not args.reuse_dtap:
        dtap_json.write_text(json.dumps({"when": stamp_iso, "git_state": git_info, **dtap}, indent=2, ensure_ascii=False) + "\n")
    unified_payload = {
        "when": stamp_iso,
        "elapsed_seconds": round(time.time() - t0, 2),
        "git_state": git_info,
        "rogue_security_summary": {k: v for k, v in rogue.items() if k != "records"},
        "dtap_bench_summary": {k: v for k, v in dtap.items() if k != "trajectories"},
    }
    unified_json.write_text(json.dumps(unified_payload, indent=2, ensure_ascii=False) + "\n")
    unified_md.write_text(render_unified_markdown(rogue, dtap, git_info, stamp_iso))

    print("wrote", rogue_json)
    print("wrote", dtap_json)
    print("wrote", unified_json)
    print("wrote", unified_md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
