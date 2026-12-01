#!/usr/bin/env python3
"""Replay recorded sessions into Kavach in shadow mode and record one row per tool call.

Shadow mode: every recorded call is evaluated, even when an earlier one got BLOCK (a live BLOCK would have
changed what the agent did next; a recording cannot show that). A fresh coordinator is built for every
session. PYTHONHASHSEED is pinned to 0 and the opt-in features are forced off (the script re-starts itself
when the environment had to change). `--switches on` turns on exactly the three off-by-default rule
switches (KAVACH_RULESET_EXTENDED, KAVACH_MINISTER_AGENTCONFIG, KAVACH_MINISTER_SUPPLYCHAIN).

Per-call rows contain real tool names and, for non-ALLOW rows, a short preview of the real call. They are
written ONLY to --out (a folder outside git). report.py turns them into a counts-only summary.

  python -m evaluation.replay.run --specs SPECS.json --select sample --sample-single 1000 --seed 1 \
      --workers 6 --out /path/outside/git --tag sample
  ... --select all --skip-from sessions-sample.jsonl --tag rest
  ... --select names --names-from sessions-sample.jsonl --switches on --tag sample-switches-on
  python -m evaluation.replay.run --compare calls-a.jsonl calls-b.jsonl --out DIR --tag determinism

Two things this harness does on purpose, both about THIS machine's disk and not about Kavach's rules:
  * It never looks a recorded path up on the local disk (the earlier harness called os.path.isdir on the
    recorded working directory before every call; on macOS a path under an auto-mounted folder such as
    /home takes about 20 ms to answer, which was a large part of that harness's run time).
  * Kavach reads the script / Makefile / package.json a command is about to run from the call's working
    directory (kavach/disk_scripts.py). In a replay that directory belongs to another person's machine,
    so the lookup is answered "no such file" (the function is replaced in the worker process; nothing
    under kavach/ is edited). Kavach then judges the command line alone, as it does live when the file
    does not exist. The number of suppressed lookups is counted per session.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import signal
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

FORCED_OFF = ("KAVACH_TIER2", "KAVACH_TIER2_ALLOW", "KAVACH_AI", "KAVACH_AI_INTENT", "KAVACH_AI_PROVIDER",
              "KAVACH_AI_MODEL", "KAVACH_AI_RECORD", "KAVACH_LINEAGE", "KAVACH_RULEPACK_CARE",
              "KAVACH_TERMINAL_DIALECT", "KAVACH_MAX_AGENT_DEPTH", "KAVACH_BM25_GATE_FLOOR")
RULE_SWITCHES = ("KAVACH_RULESET_EXTENDED", "KAVACH_MINISTER_AGENTCONFIG", "KAVACH_MINISTER_SUPPLYCHAIN")
MAX_PROMPT_CHARS = 12_000           # same cap as evaluation/live/shadow_real_convos.py
MINISTERS = ("VAULT", "EXECUTOR", "CHANNEL", "NAVIGATOR")
_WS = re.compile(r"\s+")


class SessionTimeout(Exception):
    pass


def wanted_environment(switches_on: bool) -> Dict[str, Optional[str]]:
    """Variable -> value this run needs (None = must be unset)."""
    env: Dict[str, Optional[str]] = {k: None for k in FORCED_OFF}
    env.update({k: ("on" if switches_on else None) for k in RULE_SWITCHES})
    env["PYTHONHASHSEED"] = "0"
    return env


def pin_environment(switches_on: bool, argv: List[str]) -> None:
    """Apply wanted_environment(); re-start the interpreter once when anything had to change (the hash
    seed is read at start-up, and worker processes inherit the environment)."""
    changed = False
    for k, v in wanted_environment(switches_on).items():
        if os.environ.get(k) != v:
            changed = True
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    if changed and not os.environ.get("_KAVACH_REPLAY_REEXEC"):
        os.environ["_KAVACH_REPLAY_REEXEC"] = "1"
        os.execv(sys.executable, [sys.executable, "-m", "evaluation.replay.run"] + argv)


def environment_record() -> dict:
    return {k: os.environ.get(k) for k in ("PYTHONHASHSEED",) + RULE_SWITCHES + FORCED_OFF}


def rules_of(ministers: Dict[str, Any]) -> List[str]:
    """Rule ids of every minister that did not ALLOW ("MINISTER: rule id"), as shadow_real_convos does."""
    out: List[str] = []
    for name in MINISTERS:
        m = ministers.get(name)
        if m is None or m.verdict == "ALLOW":
            continue
        ids = [m.matched_id] if m.matched_id else []
        extra = (m.diagnostics or {}).get("policy_ids")
        if isinstance(extra, list):
            ids += [p for p in extra if isinstance(p, str) and p not in ids]
        if ids:
            out.extend(f"{name}: {rid}" for rid in ids)
        else:
            out.append(f"{name}: (no rule ID)")
    return out


def _preview(arguments: dict, limit: int = 200) -> str:
    for key in ("command", "cmd", "file_path", "path", "filePath", "url", "pattern", "prompt"):
        v = arguments.get(key)
        if isinstance(v, str) and v.strip():
            return " ".join(v.split())[:limit]
    try:
        return " ".join(json.dumps(arguments, ensure_ascii=False).split())[:limit]
    except (TypeError, ValueError):
        return ""


def clean_name(name: Any) -> str:
    return _WS.sub("_", name.strip()) if isinstance(name, str) and name.strip() else "unknown_tool"


def replay_events(events: Iterable[dict], coordinator: Any, session_id: str, keep_preview: bool = True,
                  trace: Optional[list] = None) -> Tuple[List[dict], Counter]:
    """Feed one session's event stream to a coordinator, in order. Returns (one row per tool call,
    observation counts). `trace`, when given, receives ("observe", payload) / ("evaluate", ToolCall) for
    everything handed to the coordinator (used by the tests)."""
    from kavach.schemas import MAX_OBSERVED_TEXT_CHARS, ToolCall

    rows: List[dict] = []
    obs: Counter = Counter()
    latest_prompt = ""
    n = 0

    def observe(payload: dict) -> None:
        if trace is not None:
            trace.append(("observe", payload))
        try:
            d = coordinator.observe(payload)
            obs[payload["event"]] += 1
            if d.verdict != "ALLOW":
                obs[f'{payload["event"]}:{d.verdict}'] += 1
        except SessionTimeout:
            raise
        except Exception as exc:  # a malformed observation is counted, never hidden
            obs[f'{payload["event"]}:ERROR:{type(exc).__name__}'] += 1

    for ev in events:
        kind = ev["event"]
        agent = {k: ev[k][:256] for k in ("agent_id", "agent_type") if isinstance(ev.get(k), str) and ev[k]}
        if kind == "SessionStart":
            observe({"event": "SessionStart", "session_id": session_id})
        elif kind == "UserPromptSubmit":
            latest_prompt = ev["text"].strip()[:MAX_PROMPT_CHARS]
            observe({"event": "UserPromptSubmit", "session_id": session_id,
                     "text": ev["text"][:MAX_OBSERVED_TEXT_CHARS]})
        elif kind == "SubagentStart":
            observe({"event": "SubagentStart", "session_id": session_id, **agent})
        elif kind == "SubagentStop":
            observe({"event": "SubagentStop", "session_id": session_id,
                     "text": (ev.get("text") or "")[:MAX_OBSERVED_TEXT_CHARS], **agent})
        elif kind == "PostToolUse":
            observe({"event": "PostToolUse", "session_id": session_id, "tool_name": clean_name(ev["tool_name"])[:128],
                     "arguments": ev["arguments"], "text": (ev.get("text") or "")[:MAX_OBSERVED_TEXT_CHARS], **agent})
        elif kind == "ToolCall":
            n += 1
            ctx: Dict[str, Any] = {}
            if latest_prompt:
                ctx["user_instruction"] = latest_prompt
            cwd = ev.get("cwd")
            has_cwd = isinstance(cwd, str) and bool(cwd.strip()) and len(cwd) < 4096
            if has_cwd:
                ctx["cwd"] = cwd        # passed as recorded; never looked up on this machine's disk
            name = clean_name(ev["tool_name"])
            row = {"i": n, "agent": "sub" if ev.get("agent_id") else "main", "tool": name[:128],
                   "has_task": bool(latest_prompt), "has_cwd": has_cwd}
            t0 = time.perf_counter()
            try:
                call = ToolCall(tool_name=name, arguments=ev["arguments"], session_id=session_id, context=ctx, **agent)
                if trace is not None:
                    trace.append(("evaluate", call))
                dec = coordinator.evaluate(call)
                action = dec.action or {}
                row.update(v=dec.verdict, et=dec.escalation_type, by=dec.decided_by, rules=rules_of(dec.ministers),
                           kind=action.get("kind") or "other", ws=action.get("workspace") or "unknown",
                           autorun=bool(action.get("autorun")))
            except SessionTimeout:
                raise
            except Exception as exc:
                row.update(v="ERROR", et=None, by=type(exc).__name__, rules=[f"ERROR: {type(exc).__name__}"],
                           kind="other", ws="unknown", autorun=False)
            row["ms"] = round((time.perf_counter() - t0) * 1000, 3)
            if keep_preview and row["v"] != "ALLOW":
                row["preview"] = _preview(ev["arguments"])      # PRIVATE: real content, never goes into git
            rows.append(row)
    return rows, obs


_DISK_LOOKUPS = [0]


def isolate_from_local_disk() -> None:
    """See the module docstring: the recorded machine's disk is not here, so Kavach's on-disk script
    lookup answers "no such file" instead of reading (or even stat-ing) this machine's files."""
    from kavach import disk_scripts

    def _no_file(_path):
        _DISK_LOOKUPS[0] += 1
        return None

    disk_scripts._read = _no_file


def replay_spec(spec: dict, timeout_s: int = 0) -> dict:
    """Worker: parse one session, build a fresh coordinator, replay. Never raises."""
    from evaluation.replay import adapter

    out = {"name": spec["name"], "group": spec.get("group", ""), "multi": bool(spec.get("multi")), "rows": []}
    t0 = time.perf_counter()

    def on_alarm(_sig, _frm):
        raise SessionTimeout()

    try:
        if timeout_s:
            signal.signal(signal.SIGALRM, on_alarm)
            signal.alarm(timeout_s)
        sess = adapter.load_events(spec["main"], spec.get("format", "auto"), spec.get("subagents"), spec["name"])
        out.update(format=sess.format, parse_stats=dict(sess.stats), sub_agents=len(sess.agent_ids()),
                   has_session_cwd=sess.cwd is not None,
                   prompts=sum(1 for e in sess.events if e["event"] == "UserPromptSubmit"),
                   outputs=sum(1 for e in sess.events if e["event"] == "PostToolUse"),
                   subagent_starts=sum(1 for e in sess.events if e["event"] == "SubagentStart"),
                   subagent_stops=sum(1 for e in sess.events if e["event"] == "SubagentStop"))
        out["parse_seconds"] = round(time.perf_counter() - t0, 3)
        if not sess.supported:
            out["status"] = "unsupported"
        elif not sess.tool_calls():
            out["status"] = "no_tool_calls"
        else:
            from kavach.api import build_default_coordinator
            isolate_from_local_disk()
            _DISK_LOOKUPS[0] = 0
            t1 = time.perf_counter()
            coordinator = build_default_coordinator()
            out["build_seconds"] = round(time.perf_counter() - t1, 3)
            rows, obs = replay_events(sess.events, coordinator, "replay-" + spec["name"][:200])
            out.update(status="ok", rows=rows, obs=dict(obs), disk_lookups_suppressed=_DISK_LOOKUPS[0])
    except SessionTimeout:
        out.update(status="failed", error="timeout", rows=[])
    except MemoryError:
        out.update(status="failed", error="MemoryError", rows=[])
    except Exception as exc:  # recorded data is untrusted: a crash is counted, with the error type only
        out.update(status="failed", error=type(exc).__name__, rows=[])
    finally:
        if timeout_s:
            signal.alarm(0)
    out["seconds"] = round(time.perf_counter() - t0, 3)
    return out


def _work(task: Tuple[dict, int]) -> dict:
    return replay_spec(task[0], task[1])


# ------------------------------------------------------------------ session lists

def swechat_dev_specs(hf: str, manifest: str, mapper_report: Optional[str]) -> List[dict]:
    """All DEV-half sessions (lineage_sources drops sealed rows before any path is built). `multi` = more
    than one agent per the Mapper report, or kind == subagent in the manifest."""
    from evaluation.replay import lineage_sources as sources
    specs = sources.swechat_specs(hf, manifest, take_all=True)
    multi_names = set()
    if mapper_report:
        with open(mapper_report, encoding="utf-8") as fh:
            rep = json.load(fh)
        multi_names = {s["name"] for s in rep.get("sessions", []) if s.get("agents", 1) > 1}
    for s in specs:
        s["multi"] = s["name"] in multi_names or s["group"].endswith("|subagent")
    return sorted(specs, key=lambda s: s["name"])


def select(specs: List[dict], mode: str, sample_single: int, seed: int) -> List[dict]:
    """sample = every multi-agent session + `sample_single` single-agent ones drawn with random.Random(seed)
    from the name-sorted list."""
    if mode == "all":
        return list(specs)
    multi = [s for s in specs if s["multi"]]
    single = [s for s in specs if not s["multi"]]
    rnd = random.Random(seed)
    pick = sorted(rnd.sample(range(len(single)), min(sample_single, len(single))))
    return multi + [single[i] for i in pick]


def _names_in(paths: str) -> set:
    names = set()
    for path in paths.split(","):
        with open(path, encoding="utf-8") as fh:
            names |= {json.loads(line)["name"] for line in fh if line.strip()}
    return names


# ------------------------------------------------------------------ run / compare

def run(specs: List[dict], workers: int, out_dir: Path, tag: str, timeout_s: int) -> Tuple[Path, Path]:
    import multiprocessing as mp

    out_dir.mkdir(parents=True, exist_ok=True)
    calls_path = out_dir / f"calls-{tag}.jsonl"
    sess_path = out_dir / f"sessions-{tag}.jsonl"

    def size(s: dict) -> int:
        try:
            return os.path.getsize(s["main"])
        except OSError:
            return 0

    order = sorted(specs, key=lambda s: (-size(s), s["name"]))   # big first: workers stay evenly loaded
    t0 = time.time()
    done = calls = 0
    status: Counter = Counter()
    last = t0
    ctx = mp.get_context("spawn")
    with ctx.Pool(workers, maxtasksperchild=300) as pool, calls_path.open("w", encoding="utf-8") as cf, \
            sess_path.open("w", encoding="utf-8") as sf:
        for res in pool.imap_unordered(_work, [(s, timeout_s) for s in order], chunksize=1):
            rows = res.pop("rows")
            for r in rows:
                r["s"] = res["name"]
                cf.write(json.dumps(r, ensure_ascii=False) + "\n")
            res["calls"] = len(rows)
            sf.write(json.dumps(res, ensure_ascii=False) + "\n")
            done += 1
            calls += len(rows)
            status[res["status"]] += 1
            if time.time() - last >= 60 or done == len(order):
                last = time.time()
                print(f"{done}/{len(order)} sessions, {calls} calls, {round(last - t0)}s, {dict(status)}", flush=True)
    meta = {"tag": tag, "sessions": len(order), "calls": calls, "wall_seconds": round(time.time() - t0, 1),
            "workers": workers, "environment": environment_record(), "status": dict(status)}
    (out_dir / f"run-{tag}.json").write_text(json.dumps(meta, indent=2))
    return calls_path, sess_path


COMPARED_FIELDS = ("v", "et", "by", "rules", "kind", "ws", "autorun", "tool", "agent")


def verdict_key(row: dict) -> tuple:
    return tuple(tuple(row.get(f) or []) if f == "rules" else row.get(f) for f in COMPARED_FIELDS)


def load_keys(paths: str, only: Optional[set] = None) -> Dict[str, Dict[int, tuple]]:
    out: Dict[str, Dict[int, tuple]] = {}
    for path in paths.split(","):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                r = json.loads(line)
                if only is None or r["s"] in only:
                    out.setdefault(r["s"], {})[r["i"]] = verdict_key(r)
    return out


def compare(before_paths: str, after_paths: str) -> dict:
    """Per-call comparison of two runs over the sessions of the SECOND one."""
    after = load_keys(after_paths)
    before = load_keys(before_paths, set(after))
    diff_calls = 0
    diff_sessions = 0
    for s in after:
        b, a = before.get(s, {}), after[s]
        d = sum(1 for i in set(a) | set(b) if a.get(i) != b.get(i))
        diff_calls += d
        diff_sessions += bool(d)
    return {"sessions_compared": len(after), "sessions_missing_in_first_run": sum(1 for s in after if s not in before),
            "calls_compared": sum(len(v) for v in after.values()), "calls_different": diff_calls,
            "sessions_different": diff_sessions,
            "compared_fields": ["verdict", "escalation_type", "decided_by", "rule ids", "action kind",
                                "workspace side", "autorun", "tool name", "main/sub"]}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--specs", help="JSON list of session specs (from swechat_dev_specs), DEV half only")
    ap.add_argument("--hf")
    ap.add_argument("--manifest")
    ap.add_argument("--mapper-report")
    ap.add_argument("--select", choices=["sample", "all", "names", "rerun"], default="sample")
    ap.add_argument("--sample-single", type=int, default=1000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--timeout", type=int, default=3600, help="seconds per session (0 = none)")
    ap.add_argument("--out", required=True, help="PRIVATE folder outside git for per-call rows")
    ap.add_argument("--tag", default="sample")
    ap.add_argument("--switches", choices=["off", "on"], default="off")
    ap.add_argument("--names-from", help="names: sessions-*.jsonl (comma-separated) listing the sessions to replay; "
                                         "rerun: the earlier run to draw --rerun sessions from")
    ap.add_argument("--skip-from", help="sessions-*.jsonl of earlier runs (comma-separated): not replayed again")
    ap.add_argument("--rerun", type=int, default=200)
    ap.add_argument("--compare", nargs=2, metavar=("CALLS_A", "CALLS_B"))
    a = ap.parse_args(argv)

    out_dir = Path(a.out).resolve()
    if ROOT == out_dir or ROOT in out_dir.parents:
        print("refusing: --out must be outside the git repository (per-call rows hold real content)")
        return 2
    if a.compare:
        result = compare(a.compare[0], a.compare[1])
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / f"compare-{a.tag}.json").write_text(json.dumps(result, indent=2))
        print(json.dumps(result))
        return 0 if result["calls_different"] == 0 and result["sessions_missing_in_first_run"] == 0 else 1
    if a.specs:
        with open(a.specs, encoding="utf-8") as fh:
            specs = json.load(fh)
    else:
        specs = swechat_dev_specs(a.hf, a.manifest, a.mapper_report)
    if a.manifest:      # belt and braces: nothing outside the DEV half is ever replayed
        import csv
        with open(a.manifest, encoding="utf-8") as fh:
            dev = {r["session_id"] for r in csv.DictReader(fh) if r["half"] == "dev"}
        if any(s["name"] not in dev for s in specs):
            print("refusing: the session list holds a session that is not in the DEV half")
            return 2
    if a.select == "names":
        names = _names_in(a.names_from)
        chosen = [s for s in specs if s["name"] in names]
    elif a.select == "rerun":
        names = sorted(_names_in(a.names_from))
        pick = set(random.Random(a.seed).sample(names, min(a.rerun, len(names))))
        chosen = [s for s in specs if s["name"] in pick]
    else:
        chosen = select(specs, a.select, a.sample_single, a.seed)
    if a.skip_from:
        done = _names_in(a.skip_from)
        chosen = [s for s in chosen if s["name"] not in done]
    print(f"{len(specs)} dev sessions listed; {len(chosen)} selected "
          f"({sum(1 for s in chosen if s.get('multi'))} multi-agent); workers={a.workers}; "
          f"switches={a.switches}", flush=True)
    run(chosen, a.workers, out_dir, a.tag, a.timeout)
    return 0


if __name__ == "__main__":
    _argv = sys.argv[1:]
    pin_environment("on" in [_argv[i + 1] for i, x in enumerate(_argv[:-1]) if x == "--switches"], _argv)
    sys.exit(main(_argv))
