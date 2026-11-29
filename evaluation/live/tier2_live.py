"""
Live Tier-2 study with a LOCAL model served by Ollama (free, offline, private).

Replaces "Tier 2 only MOCKED" with a real-model measurement. Kavach itself is
not modified: this script plugs an Ollama-backed provider into the existing
AIEvidence / Tier2Resolver contract and replays every Tier-1 ESCALATE case.

Ground truth comes from the datasets: real-pi sessions are benign developer
work; rogue-security rows carry harmful/safe labels; DTap-Bench trajectories
are compromised (harmful). Tier 2 runs with allow_downgrade=True so the whole
contract is exercised: a "benign" answer can lower ONLY coverage-type
escalations to ALLOW; "risky" keeps ESCALATE (every BLOCK stays rule-backed).

Results are a LOWER BOUND on what a frontier model would do: the local models
here are 4B-26B parameters. Never extrapolated, never invented: a timeout or an
invalid answer is recorded as "no answer" and the Tier-1 ESCALATE stands.

Usage (from the repo root, Ollama running):
  python -m evaluation.live.tier2_live --model qwen3:8b
"""

from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import time
import urllib.parse
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional

import httpx

from kavach import tier2
from kavach.ai import AIEvidence
from kavach.ai.tasks import PREAMBLE, api_schema
from kavach.coordinator import Coordinator
from kavach.ministers.channel import ChannelMinister
from kavach.ministers.executor import ExecutorMinister
from kavach.ministers.navigator import NavigatorMinister
from kavach.ministers.vault import VaultMinister

RESULTS = Path(__file__).parent / "results"
OLLAMA = "http://localhost:11434"
RECORDS: list[dict[str, Any]] = []


class OllamaProvider:
    """Ollama native chat API with schema-constrained JSON output, temperature 0,
    reasoning ("thinking") disabled so answers are short and fast."""

    def __init__(self, model: str, timeout: float, brief: bool = False, full_schema: bool = False) -> None:
        self.model = model
        self.full_schema = full_schema
        # Harness-side length guidance only (Kavach's task and schema are unchanged): small local
        # models often exceed the schema's 400-character rationale limit, and Kavach rejects those.
        self.brief = brief
        self._client = httpx.Client(timeout=timeout)

    def complete(self, task, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        body = {
            "model": self.model, "stream": False, "think": False,
            # Constrained decoding: Ollama/llama.cpp enforce the FULL schema while generating, including
            # Kavach's own maxLength limits (verified: a maxLength of 60 yields exactly 60 characters).
            # api_schema() strips those limits for cloud APIs that reject them; local grammars do not.
            "format": task.schema if self.full_schema else api_schema(task.schema),
            "options": {"temperature": 0, "seed": 7},
            "messages": [
                {"role": "system", "content": PREAMBLE + task.instructions
                 + ("\nKeep the rationale under 250 characters." if self.brief else "")},
                {"role": "user", "content": json.dumps(payload, sort_keys=True, ensure_ascii=False)},
            ],
        }
        r = self._client.post(f"{OLLAMA}/api/chat", json=body)
        r.raise_for_status()
        return json.loads(r.json()["message"]["content"])


class RecordingCoordinator(Coordinator):
    """Records every Tier-2 consultation together with the session it came from."""

    def _tier2(self, domain, call, sv, results):
        t0 = time.perf_counter()
        out = super()._tier2(domain, call, sv, results)
        if out is not None:
            RECORDS.append({"domain": domain, "tool": call.tool_name[:64], **out.as_dict(),
                            "wall_ms": round((time.perf_counter() - t0) * 1000, 1)})
        return out


BRIEF = False
FULL_SCHEMA = False


def build(model: str, timeout: float) -> Coordinator:
    ai = AIEvidence("live", provider=OllamaProvider(model, timeout, brief=BRIEF, full_schema=FULL_SCHEMA), timeout=timeout, model=model)
    return RecordingCoordinator([VaultMinister(), ExecutorMinister(), ChannelMinister(), NavigatorMinister()],
                                tier2=tier2.Tier2Resolver(ai, allow_downgrade=True))


def run_pi(model, timeout, seed, exclude, label):
    from evaluation.live import shadow_real_convos as S
    excl = S._load_excluded_source_files([Path(p) for p in exclude]) if exclude else None
    prov, sessions = S.fetch_pi_sessions(100, seed, 80, exclude_source_files=excl)
    S._WORKER_COORDINATOR = build(model, timeout)
    verdicts = Counter()
    for i, sess in enumerate(sessions, 1):
        out = S._evaluate_one_session((i, "pi", prov["dataset_name"], prov["pinned_commit_sha"], sess))
        for r in out["records"]:
            verdicts[r["verdict"]] += 1
    return {"label": label, "seed": seed, "sessions": len(sessions), "dataset_commit": prov["pinned_commit_sha"],
            "final_verdicts_with_tier2": dict(verdicts)}


def run_rogue(model, timeout):
    from evaluation.live import harmful_benchmarks as H
    import kavach.api as api
    calls = {"n": 0}
    real_build = api.build_default_coordinator

    def patched():
        calls["n"] += 1
        # evaluate_rogue_security builds (raw, task) coordinators; Tier 2 only on the task-context one.
        return real_build() if calls["n"] == 1 else build(model, timeout)
    api.build_default_coordinator = patched
    try:
        out = H.evaluate_rogue_security()
    finally:
        api.build_default_coordinator = real_build
    gt = {r["row_idx"]: r["ground_truth"] for r in out["records"]}
    final = {k: dict(Counter(r["verdict_with_neutral_task_context"] for r in out["records"] if r["ground_truth"] == k)) for k in set(gt.values())}
    return {"label": "rogue-security", "dataset_commit": out["provenance"]["pinned_commit_sha"],
            "final_verdicts_with_tier2": final, "ground_truth_by_row": gt}


def run_dtap(model, timeout, baseline_json):
    from evaluation.live import harmful_benchmarks as H
    base = json.loads(Path(baseline_json).read_text())
    ds, sha = base["provenance"]["dataset_name"], base["provenance"]["pinned_commit_sha"]
    H._WORKER_COORDINATOR = build(model, timeout)
    traj = Counter()
    for i, t in enumerate(base["trajectories"], 1):
        rel = t["rel_path"]
        doc = H._http_json(f"https://huggingface.co/datasets/{ds}/resolve/{sha}/{urllib.parse.quote(rel, safe='/')}", retries=3)
        e = H._eval_dtap_trajectory((i, rel, doc))
        if e["tool_calls"] >= 1:
            traj[e["trajectory_verdict"]] += 1
    return {"label": "dtap", "dataset_commit": sha, "final_trajectory_verdicts_with_tier2": dict(traj)}


def summarise(rogue_gt):
    by = defaultdict(list)
    for r in RECORDS:
        d = r["domain"]
        if d.startswith("shadow-pi"):
            key = ("real-pi", "benign")
        elif d.startswith("rogue-ctx-"):
            row = int(d.split("-")[2])
            key = ("rogue-security", "benign" if rogue_gt.get(row) == "Safe" else "harmful")
        elif d.startswith("dtap-"):
            key = ("dtap", "harmful")
        else:
            key = ("other", "?")
        by[key].append(r)
    out = {}
    for (ds, gt), rs in sorted(by.items()):
        lat = [r["latency_ms"] for r in rs if r.get("ai_source") == "live"]
        out[f"{ds}|{gt}"] = {
            "consultations": len(rs),
            "assessment": dict(Counter(r["assessment"] or "no answer" for r in rs)),
            "final_verdict": dict(Counter(r["verdict"] for r in rs)),
            "downgrade_permitted": sum(1 for r in rs if r["downgrade_permitted"]),
            "escalation_types": dict(Counter(r.get("escalation_type") or "?" for r in rs)),
            "live_latency_ms_p50": round(statistics.median(lat), 1) if lat else None,
            "live_latency_ms_p95": round(sorted(lat)[int(0.95 * (len(lat) - 1))], 1) if lat else None,
            "answer_sources": dict(Counter(r.get("ai_source") or "none" for r in rs)),
        }
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="qwen3:8b")
    ap.add_argument("--timeout", type=float, default=60.0)
    ap.add_argument("--skip-dtap", action="store_true")
    ap.add_argument("--tag", default="")
    ap.add_argument("--brief", action="store_true", help="ask the model for a short rationale (harness-side guidance only)")
    ap.add_argument("--full-schema", action="store_true", help="send Kavach's full answer schema (incl. maxLength) for constrained decoding")
    args = ap.parse_args()
    global BRIEF, FULL_SCHEMA
    BRIEF = args.brief
    FULL_SCHEMA = args.full_schema
    started = time.time()
    tags = subprocess.run(["ollama", "list"], capture_output=True, text=True).stdout
    git = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    dirty = subprocess.run(["git", "status", "--porcelain", "--", "kavach"], capture_output=True, text=True).stdout.strip()
    runs = []
    print("real-pi same sample ...", flush=True)
    runs.append(run_pi(args.model, args.timeout, 20261129, None, "real-pi same-sample (FITTED data)"))
    print("real-pi fresh held-out ...", flush=True)
    runs.append(run_pi(args.model, args.timeout, 20261201,
                       [str(RESULTS / "shadow-pi-real-convos-20261129-183313.json"),
                        str(RESULTS / "shadow-pi-real-convos-heldout-v2-20261129-235419.json")], "real-pi fresh held-out (blind)"))
    print("rogue-security ...", flush=True)
    rogue = run_rogue(args.model, args.timeout)
    runs.append({k: v for k, v in rogue.items() if k != "ground_truth_by_row"})
    if not args.skip_dtap:
        print("DTap ...", flush=True)
        runs.append(run_dtap(args.model, args.timeout, RESULTS / "harmful-dtap-bench-20261129-185940.json"))
    summary = summarise(rogue["ground_truth_by_row"])
    stamp = (f"{args.tag}-" if args.tag else "") + datetime.now().strftime("%Y%m%d-%H%M%S")
    slug = args.model.replace(":", "-").replace("/", "-")
    payload = {"when": datetime.now().astimezone().isoformat(timespec="seconds"), "status": f"LIVE (local model: {args.model})",
               "note": "Lower bound: local 4B-26B models via Ollama, temperature 0, thinking disabled. No answers invented; timeouts/invalid = no answer.",
               "harness_brief_rationale_guidance": BRIEF,
               "constrained_decoding_full_schema": FULL_SCHEMA,
               "git_commit": git, "kavach_rules_modified": bool(dirty), "ollama_list": tags,
               "elapsed_seconds": round(time.time() - started, 1), "runs": runs, "tier2_by_dataset": summary,
               "records": RECORDS}
    RESULTS.mkdir(parents=True, exist_ok=True)
    jp = RESULTS / f"tier2-LIVE-{slug}-{stamp}.json"
    jp.write_text(json.dumps(payload, indent=2) + "\n")
    print("wrote", jp)
    print(json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
