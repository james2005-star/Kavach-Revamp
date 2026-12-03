#!/usr/bin/env python3
"""Whole-system speed and cost (docs/whole-system-cost-plan.md). Distributions only: no pass or fail lines.

Every recorded event goes through the whole path as it is on this branch: Coordinator.evaluate (a tool call:
Clerk, ministers, decision table, Speaker, live map when on) or Coordinator.observe (a prompt, a tool result,
an agent start or stop). Each call is timed with time.perf_counter. Nothing under kavach/ is changed: the
coordinator is wrapped by a timing object that only forwards calls.

Sub-commands (all outputs go ONLY to --out, a private folder outside git; raw files hold session names and
times, never recorded content):

    pi-cache  fetch real-pi parts s1/s2/s3 once (seeds and exclusions of evaluation/step1/measure.sh) into a
              private cache, so every repetition replays the same bytes
    pi        replay the cached parts, one coordinator per part (as evaluation/lineage/additions_pi.py)
    swechat   replay the SWE-chat practice sample (DEV half only), a fresh coordinator per session
    hook      real-pi part s1 through the real hook process (scripts/kavach_vscode_hook.py --agent claude),
              one process per event, against a local Kavach service started here with the same switches
    report    read the raw files and print the counts and distributions as Markdown

Switches: --live-map off|on, --context off|on (only when this branch has kavach/context). All other optional
features are forced off, as in evaluation/replay/run.py. Run with PYTHONHASHSEED=0.

Resumable: a finished unit (session, part, repetition) is kept and skipped on a rerun; a finished run leaves
<name>.done next to its files.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import os
import platform
import resource
import socket
import subprocess
import sys
import time
import urllib.request
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

FORCED_OFF = ("KAVACH_TIER2", "KAVACH_TIER2_ALLOW", "KAVACH_AI", "KAVACH_AI_INTENT", "KAVACH_AI_PROVIDER",
              "KAVACH_AI_MODEL", "KAVACH_AI_RECORD", "KAVACH_LINEAGE", "KAVACH_RULEPACK_CARE",
              "KAVACH_TERMINAL_DIALECT", "KAVACH_MAX_AGENT_DEPTH", "KAVACH_BM25_GATE_FLOOR",
              "KAVACH_RULESET_EXTENDED", "KAVACH_MINISTER_AGENTCONFIG", "KAVACH_MINISTER_SUPPLYCHAIN")
HAS_CONTEXT = (ROOT / "kavach" / "context").is_dir()
PI_PARTS = (("s1", 20261129, []),
            ("s2", 20261130, ["shadow-pi-real-convos-20261129-183313.json"]),
            ("s3", 20261201, ["shadow-pi-real-convos-20261129-183313.json",
                              "shadow-pi-real-convos-heldout-v2-20261129-235419.json"]))


# ------------------------------------------------------------------ switches and machine

def set_switches(live_map: str, context: str) -> Dict[str, Optional[str]]:
    if context == "on" and not HAS_CONTEXT:
        sys.exit("this branch has no context minister (kavach/context): --context on is not possible")
    for k in FORCED_OFF:
        os.environ.pop(k, None)
    os.environ["KAVACH_LIVE_MAP"] = live_map
    if HAS_CONTEXT:
        os.environ["KAVACH_CONTEXT_MINISTER"] = context
    else:
        os.environ.pop("KAVACH_CONTEXT_MINISTER", None)
    return {k: os.environ.get(k) for k in ("KAVACH_LIVE_MAP", "KAVACH_CONTEXT_MINISTER", "PYTHONHASHSEED")}


def machine() -> Dict[str, Any]:
    def sysctl(name: str) -> str:
        try:
            return subprocess.run(["sysctl", "-n", name], capture_output=True, text=True, timeout=5).stdout.strip()
        except Exception:
            return ""
    commit = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    return {"cpu": sysctl("machdep.cpu.brand_string"), "cores": os.cpu_count(), "memory_bytes": sysctl("hw.memsize"),
            "os": platform.platform(), "python": platform.python_version(), "commit": commit,
            "loadavg": [round(x, 2) for x in os.getloadavg()], "time": time.strftime("%Y-%m-%dT%H:%M:%S%z")}


def peak_rss_bytes() -> int:
    r = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return int(r if sys.platform == "darwin" else r * 1024)       # macOS: bytes; Linux: kilobytes


# ------------------------------------------------------------------ timing wrapper

class Timed:
    """Forwards evaluate/observe to the coordinator and keeps how long each took (microseconds)."""

    def __init__(self, coordinator: Any) -> None:
        self._c = coordinator
        self.eval_us: List[float] = []
        self.obs_us: Dict[str, List[float]] = defaultdict(list)

    def evaluate(self, call):
        t0 = time.perf_counter()
        try:
            return self._c.evaluate(call)
        finally:
            self.eval_us.append(round((time.perf_counter() - t0) * 1e6, 1))

    def observe(self, payload):
        t0 = time.perf_counter()
        try:
            return self._c.observe(payload)
        finally:
            ev = payload.get("event") if isinstance(payload, dict) else getattr(payload, "event", "?")
            self.obs_us[str(ev)].append(round((time.perf_counter() - t0) * 1e6, 1))

    def __getattr__(self, name):
        return getattr(self._c, name)


def map_sizes(coordinator: Any, domains: List[str]) -> List[dict]:
    """Size of each session tree's map (read after the session; not part of the timed path)."""
    lm = getattr(coordinator, "live_map", None)
    if lm is None:
        return []
    out = []
    for d in domains:
        m = lm._maps.get(d)
        if m is None:
            out.append({"no_map": True})
            continue
        snap = m.snapshot()
        out.append({"nodes": len(m.graph.nodes), "edges": len(m.graph.edges),
                    "drawn_nodes": len(snap["nodes"]), "drawn_edges": len(snap["edges"]),
                    "frozen": bool(m.frozen), "incomplete": bool(snap["incomplete"]),
                    "feed_dropped": m.feed_dropped, "events": m.events})
    return out


def _done_units(path: Path) -> set:
    if not path.exists():
        return set()
    with path.open(encoding="utf-8") as fh:
        return {json.loads(line)["unit"] for line in fh if line.strip()}


def _private_out(p: str) -> Path:
    out = Path(p).resolve()
    if ROOT == out or ROOT in out.parents:
        sys.exit("refusing: --out must be outside the git repository")
    out.mkdir(parents=True, exist_ok=True)
    return out


# ------------------------------------------------------------------ real-pi

def pi_cache(a) -> int:
    from evaluation.live import shadow_real_convos as S
    out = _private_out(a.out)
    R = ROOT / "evaluation" / "live" / "results"
    for part, seed, excl in PI_PARTS:
        dest = out / f"pi-{part}.json"
        if dest.exists():
            continue
        paths = [R / e for e in excl]
        excluded = S._load_excluded_source_files(paths)
        prov, sessions = S.fetch_pi_sessions(100, seed, 80, excluded, [str(p) for p in paths])
        dest.write_text(json.dumps({"prov": prov, "sessions": sessions}), encoding="utf-8")
        print(f"{part}: {len(sessions)} sessions, dataset commit {prov['pinned_commit_sha']}", flush=True)
    return 0


def pi(a) -> int:
    from evaluation.live import shadow_real_convos as S
    env = set_switches(a.live_map, a.context)
    out = _private_out(a.out)
    units = out / f"pi-{a.tag}.jsonl"
    done = _done_units(units)
    for part, _seed, _excl in PI_PARTS:
        unit = f"{part}:rep{a.rep}"
        if unit in done:
            continue
        cache = json.loads((Path(a.cache) / f"pi-{part}.json").read_text(encoding="utf-8"))
        prov, sessions = cache["prov"], cache["sessions"]
        m0 = machine()
        t_build = time.perf_counter()
        S._init_worker()                                   # a fresh coordinator per part
        build_s = time.perf_counter() - t_build
        coord = S._WORKER_COORDINATOR
        timed = Timed(coord)
        S._WORKER_COORDINATOR = timed
        sessions_out = []
        t0 = time.perf_counter()
        for idx, s in enumerate(sessions, 1):
            n_eval = len(timed.eval_us)
            res = S._evaluate_one_session((idx, "pi", prov["dataset_name"], prov["pinned_commit_sha"], s))
            domain = f"shadow-pi-{idx:04d}-{s['session_id'][:48]}"
            sessions_out.append({"calls": len(res["records"]), "eval_us_n": len(timed.eval_us) - n_eval,
                                 "map": (map_sizes(coord, [domain]) or [None])[0]})
        wall = time.perf_counter() - t0
        rec = {"unit": unit, "part": part, "rep": a.rep, "env": env, "dataset_commit": prov["pinned_commit_sha"],
               "sessions": len(sessions), "build_seconds": round(build_s, 3), "wall_seconds": round(wall, 3),
               "eval_us": timed.eval_us, "obs_us": dict(timed.obs_us), "session_rows": sessions_out,
               "peak_rss_bytes": peak_rss_bytes(), "map_errors": getattr(coord.live_map, "errors", None)
               if coord.live_map is not None else None, "machine_start": m0, "loadavg_end": list(os.getloadavg())}
        with units.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
        S._WORKER_COORDINATOR = None
        print(f"{unit}: {len(sessions)} sessions, {len(timed.eval_us)} calls, {round(wall, 1)}s, "
              f"load {os.getloadavg()[0]:.1f}", flush=True)
    return 0


# ------------------------------------------------------------------ SWE-chat practice sample

def _swechat_one(spec: dict) -> dict:
    from evaluation.replay import adapter
    from evaluation.replay import run as R

    out: Dict[str, Any] = {"unit": spec["name"], "pid": os.getpid()}
    t0 = time.perf_counter()
    try:
        sess = adapter.load_events(spec["main"], spec.get("format", "auto"), spec.get("subagents"), spec["name"])
        if not sess.supported:
            out["status"] = "unsupported"
        elif not sess.tool_calls():
            out["status"] = "no_tool_calls"
        else:
            from kavach.api import build_default_coordinator
            R.isolate_from_local_disk()
            tb = time.perf_counter()
            coord = build_default_coordinator()
            out["build_seconds"] = round(time.perf_counter() - tb, 4)
            timed = Timed(coord)
            rows, _obs = R.replay_events(sess.events, timed, "replay-" + spec["name"][:200], keep_preview=False)
            domains = coord.live_map.sessions() if coord.live_map is not None else []
            out.update(status="ok", calls=len(rows), errors=sum(1 for r in rows if r["v"] == "ERROR"),
                       eval_us=timed.eval_us, obs_us=dict(timed.obs_us), maps=map_sizes(coord, domains),
                       map_errors=coord.live_map.errors if coord.live_map is not None else None)
    except MemoryError:
        out.update(status="failed", error="MemoryError")
    except Exception as exc:          # recorded data is untrusted: a crash is counted, with the error type only
        out.update(status="failed", error=type(exc).__name__)
    out["seconds"] = round(time.perf_counter() - t0, 4)
    out["peak_rss_bytes"] = peak_rss_bytes()
    return out


def _init_pool(live_map: str, context: str) -> None:
    set_switches(live_map, context)


def swechat(a) -> int:
    import multiprocessing as mp
    from evaluation.replay import run as R

    env = set_switches(a.live_map, a.context)
    out = _private_out(a.out)
    with open(a.specs, encoding="utf-8") as fh:
        specs = json.load(fh)
    with open(a.manifest, encoding="utf-8") as fh:
        dev = {r["session_id"] for r in csv.DictReader(fh) if r["half"] == "dev"}
    names = R._names_in(a.names_from)
    chosen = [s for s in specs if s["name"] in names]
    if any(s["name"] not in dev for s in chosen):
        print("refusing: the session list holds a session that is not in the DEV half")
        return 2
    units = out / f"swechat-{a.tag}.jsonl"
    done = _done_units(units)

    def size(s: dict) -> int:
        try:
            return os.path.getsize(s["main"])
        except OSError:
            return 0
    todo = sorted((s for s in chosen if s["name"] not in done), key=lambda s: (-size(s), s["name"]))
    if a.limit:
        todo = todo[-a.limit:]
    meta = out / f"swechat-{a.tag}.meta.jsonl"
    with meta.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"start": machine(), "env": env, "workers": a.workers, "selected": len(chosen),
                             "already_done": len(done), "to_replay": len(todo)}) + "\n")
    print(f"{len(chosen)} sessions selected, {len(done)} already done, {len(todo)} to replay; env {env}", flush=True)
    t0, n = time.time(), 0
    with mp.get_context("spawn").Pool(a.workers, initializer=_init_pool, initargs=(a.live_map, a.context),
                                      maxtasksperchild=200) as pool, units.open("a", encoding="utf-8") as uf:
        for res in pool.imap_unordered(_swechat_one, todo, chunksize=1):
            uf.write(json.dumps(res) + "\n")
            uf.flush()
            n += 1
            if n % 100 == 0 or n == len(todo):
                print(f"{n}/{len(todo)} sessions, {round(time.time() - t0)}s, load {os.getloadavg()[0]:.1f}", flush=True)
    with meta.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"end": machine(), "wall_seconds": round(time.time() - t0, 1)}) + "\n")
    return 0


# ------------------------------------------------------------------ hook layer

def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def hook(a) -> int:
    from evaluation.live import shadow_real_convos as S
    env = set_switches(a.live_map, a.context)
    out = _private_out(a.out)
    home = _private_out(a.hook_home)
    units = out / f"hook-{a.tag}.jsonl"
    done = _done_units(units)
    cache = json.loads((Path(a.cache) / "pi-s1.json").read_text(encoding="utf-8"))
    port = _free_port()
    senv = dict(os.environ)
    server = subprocess.Popen([sys.executable, "-m", "uvicorn", "kavach.api:app", "--host", "127.0.0.1",
                               "--port", str(port), "--log-level", "warning"], cwd=str(ROOT), env=senv,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(300):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1).read()
                break
            except Exception:
                time.sleep(0.2)
        else:
            sys.exit("the local Kavach service did not start")
        henv = {k: v for k, v in os.environ.items() if not k.startswith("KAVACH_")}
        henv.update(KAVACH_LOCAL_API_URL=f"http://127.0.0.1:{port}", KAVACH_HOME=str(home / "kavach-home"),
                    KAVACH_VSCODE_HOME=str(home / "data-home"), KAVACH_MODE="enforce", KAVACH_AGENT="claude")
        script = str(ROOT / "scripts" / "kavach_vscode_hook.py")

        def run_hook(event: dict) -> float:
            t0 = time.perf_counter()
            subprocess.run([sys.executable, script, "--agent", "claude"], input=json.dumps(event).encode("utf-8"),
                           env=henv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
            return round((time.perf_counter() - t0) * 1e6, 1)

        m0 = machine()
        for idx, s in enumerate(cache["sessions"], 1):
            unit = f"s1:{idx}"
            if unit in done:
                continue
            sid = f"cost-hook-{a.tag}-{idx:04d}"
            times: Dict[str, List[float]] = defaultdict(list)
            calls: Dict[str, tuple] = {}
            mapping = defaultdict(int)
            times["SessionStart"].append(run_hook({"hook_event_name": "SessionStart", "session_id": sid,
                                                   "source": "startup"}))
            for ev in s["events"]:
                if ev["kind"] == "user":
                    times["UserPromptSubmit"].append(run_hook({"hook_event_name": "UserPromptSubmit",
                                                               "session_id": sid, "prompt": ev["text"]}))
                elif ev["kind"] == "tool_call":
                    name, args = S._normalize_tool_call(ev["tool_name"], ev["arguments"], mapping)
                    if not name:
                        continue
                    calls[ev["call_id"]] = (name, args)
                    times["PreToolUse"].append(run_hook({"hook_event_name": "PreToolUse", "session_id": sid,
                                                         "tool_name": name, "tool_input": args}))
                elif ev["kind"] == "tool_result" and ev.get("text"):
                    name, args = calls.get(ev["call_id"], (ev.get("tool_name") or "unknown_tool", {}))
                    times["PostToolUse"].append(run_hook({"hook_event_name": "PostToolUse", "session_id": sid,
                                                          "tool_name": name, "tool_input": args,
                                                          "tool_response": ev["text"]}))
            with units.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({"unit": unit, "env": env, "hook_us": dict(times), "machine_start": m0,
                                     "loadavg_end": list(os.getloadavg())}) + "\n")
            if idx % 10 == 0:
                print(f"hook {unit}, load {os.getloadavg()[0]:.1f}", flush=True)
    finally:
        server.terminate()
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
    return 0


# ------------------------------------------------------------------ report

def pct(xs: List[float], p: float) -> float:
    """Nearest-rank percentile."""
    if not xs:
        return float("nan")
    s = sorted(xs)
    return s[max(0, math.ceil(p / 100 * len(s)) - 1)]


def dist(xs: List[float], scale: float = 1.0, nd: int = 3) -> List[Any]:
    if not xs:
        return [0, "-", "-", "-", "-", "-"]
    f = lambda v: round(v / scale, nd)  # noqa: E731
    return [len(xs), f(min(xs)), f(pct(xs, 50)), f(pct(xs, 95)), f(pct(xs, 99)), f(max(xs))]


def _row(label: str, d: List[Any]) -> str:
    return "| " + " | ".join([label] + [f"{x:,}" if isinstance(x, int) else str(x) for x in d]) + " |"


def report(a) -> int:
    out = Path(a.out)
    lines: List[str] = []
    H = "| Run | n | min | median | p95 | p99 | max |\n|---|---:|---:|---:|---:|---:|---:|"
    # in-process: tool calls and observations, in milliseconds
    ev_rows, obs_rows, mem_rows, map_rows, run_rows = [], [], [], [], []
    for f in sorted(out.glob("pi-*.jsonl")) + sorted(out.glob("swechat-*.jsonl")):
        if f.name.endswith(".meta.jsonl"):
            continue
        recs = [json.loads(line) for line in f.open(encoding="utf-8") if line.strip()]
        tag = f.stem
        ev, obs, maps, rss = [], defaultdict(list), [], defaultdict(int)
        status: Dict[str, int] = defaultdict(int)
        for r in recs:
            status[r.get("status", "ok")] += 1
            ev += r.get("eval_us", [])
            for k, v in (r.get("obs_us") or {}).items():
                obs[k] += v
            if "session_rows" in r:
                maps += [x["map"] for x in r["session_rows"] if x.get("map")]
                rss[r["unit"]] = r["peak_rss_bytes"]
            else:
                maps += r.get("maps", [])
                rss[r["pid"]] = max(rss[r["pid"]], r.get("peak_rss_bytes", 0))
        ev_rows.append(_row(tag, dist(ev, 1000)))
        allobs = [x for v in obs.values() for x in v]
        obs_rows.append(_row(tag + " (all)", dist(allobs, 1000)))
        for k in sorted(obs):
            obs_rows.append(_row(f"{tag} {k}", dist(obs[k], 1000)))
        mem_rows.append(_row(tag, dist(list(rss.values()), 1024 * 1024, 1)))
        real = [m for m in maps if not m.get("no_map")]
        if real:
            for key in ("nodes", "edges", "drawn_nodes", "drawn_edges"):
                map_rows.append(_row(f"{tag} {key}", dist([m[key] for m in real], 1, 0)))
            map_rows.append(f"| {tag} maps frozen / incomplete / feed records dropped | "
                            f"{sum(m['frozen'] for m in real)} / {sum(m['incomplete'] for m in real)} / "
                            f"{sum(m['feed_dropped'] for m in real)} of {len(real)} | | | | | |")
        run_rows.append(f"| {tag} | {len(recs)} | {dict(status)} |")
    lines += ["### Units per run", "| Run | units | status |", "|---|---:|---|"] + run_rows
    lines += ["", "### Tool call (Coordinator.evaluate), milliseconds per action", H] + ev_rows
    lines += ["", "### Observation (Coordinator.observe), milliseconds per event", H] + obs_rows
    lines += ["", "### Peak memory per process (MiB; SWE-chat: per worker process, real-pi: per part)", H] + mem_rows
    lines += ["", "### Map size per session tree (live map on only)", H] + map_rows
    hk = []
    for f in sorted(out.glob("hook-*.jsonl")):
        recs = [json.loads(line) for line in f.open(encoding="utf-8") if line.strip()]
        t: Dict[str, List[float]] = defaultdict(list)
        for r in recs:
            for k, v in r["hook_us"].items():
                t[k] += v
        for k in sorted(t):
            hk.append(_row(f"{f.stem} {k}", dist(t[k], 1000)))
    lines += ["", "### Hook process, start to exit, milliseconds per event", H] + hk
    print("\n".join(lines))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["pi-cache", "pi", "swechat", "hook", "report"])
    ap.add_argument("--out", required=True, help="PRIVATE folder outside git")
    ap.add_argument("--cache", help="folder of the real-pi cache (pi-cache --out)")
    ap.add_argument("--tag", default="run")
    ap.add_argument("--rep", type=int, default=1)
    ap.add_argument("--live-map", choices=["off", "on"], default="off")
    ap.add_argument("--context", choices=["off", "on"], default="off")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--limit", type=int, default=0, help="smoke check only")
    ap.add_argument("--specs")
    ap.add_argument("--manifest")
    ap.add_argument("--names-from")
    ap.add_argument("--hook-home", help="private folder for the hook's own files")
    a = ap.parse_args(argv)
    if a.cmd != "report" and os.environ.get("PYTHONHASHSEED") != "0":
        sys.exit("run with PYTHONHASHSEED=0")
    return {"pi-cache": pi_cache, "pi": pi, "swechat": swechat, "hook": hook, "report": report}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
