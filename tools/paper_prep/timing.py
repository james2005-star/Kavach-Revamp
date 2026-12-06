#!/usr/bin/env python3
"""Timing harness: how much time does Kavach add to one tool call?

    python tools/paper_prep/timing.py --repo PATH_TO_KAVACH_FOLDER --out OUT_FOLDER
    python tools/paper_prep/timing.py --commit COMMIT --out OUT_FOLDER      (exports that commit first)

It times made-up calls only (built in timing_calls.py from a fixed seed), at three levels:

  inproc  the coordinator's decision, in the same process, as Kavach's tests call it
  http    one request to Kavach's local service on 127.0.0.1
  hook    the real hook script as a new process (what the agent tool actually waits for)

each with the live map on and off, for the first call of a session and for calls late in a long session.
It writes OUT/timing.json, OUT/timing.md and OUT/timing-samples.json. It refuses to run on a busy machine.
See tools/paper_prep/README.md.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import ProxyHandler, build_opener

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import timing_calls as tc  # noqa: E402
import timing_stats as ts  # noqa: E402

LEVELS = ("inproc", "http", "hook")
LEVEL_WORDS = {"inproc": "in process (decision only)", "http": "local service (one HTTP request)",
               "hook": "end to end (real hook process)"}
NOT_VALID = "NOT FOR REPORTING: the machine was busy when the run started"


# ---------------------------------------------------------------- machine facts and the quiet-machine check

def default_max_load(cpus: int) -> float:
    """The 1-minute load above which the harness refuses to run: a quarter of the CPU count, at least 1.0."""
    return max(1.0, 0.25 * cpus)


def load_now() -> float:
    return os.getloadavg()[0]


def check_quiet(load: float, limit: float) -> bool:
    return load <= limit


def cpu_name() -> str:
    try:
        if sys.platform == "darwin":
            return subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True,
                                  text=True, timeout=10).stdout.strip() or platform.processor()
        with open("/proc/cpuinfo", encoding="utf-8") as stream:
            for line in stream:
                if line.lower().startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return platform.processor() or "unknown"


def machine_facts() -> dict:
    # No host name and no user name: the output may go into a double-blind paper's artifact.
    return {"os": platform.platform(), "machine": platform.machine(), "cpu": cpu_name(),
            "cpu_count": os.cpu_count(), "python": platform.python_version(),
            "python_implementation": platform.python_implementation()}


# ---------------------------------------------------------------- the folder to measure

def export_commit(source_repo: Path, commit: str, target: Path) -> str:
    """Write the tree of `commit` into `target` (no git history) and return the full commit id."""
    sha = subprocess.run(["git", "-C", str(source_repo), "rev-parse", "--verify", commit + "^{commit}"],
                         check=True, capture_output=True, text=True).stdout.strip()
    target.mkdir(parents=True, exist_ok=True)
    archive = subprocess.Popen(["git", "-C", str(source_repo), "archive", sha], stdout=subprocess.PIPE)
    subprocess.run(["tar", "-x", "-C", str(target)], stdin=archive.stdout, check=True)
    if archive.wait() != 0:
        raise RuntimeError("git archive failed")
    return sha


def describe_folder(repo: Path) -> dict:
    def git(*args: str) -> str:
        done = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)
        return done.stdout.strip() if done.returncode == 0 else ""
    sha = git("rev-parse", "HEAD")
    if not sha or Path(git("rev-parse", "--show-toplevel") or "/nonexistent").resolve() != repo.resolve():
        return {"commit": None, "note": "not a git checkout; give --commit to record the commit"}
    dirty = bool(git("status", "--porcelain", "--untracked-files=no"))
    return {"commit": sha, "changed_files": dirty}


# ---------------------------------------------------------------- running one setting

def child_env(map_on: bool, kavach_home: str, repo: Path) -> dict:
    """The environment for Kavach: the caller's, minus every KAVACH_ setting, plus the ones we choose."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("KAVACH_")}
    env.update(KAVACH_LIVE_MAP="on" if map_on else "off", KAVACH_HOME=kavach_home, PYTHONDONTWRITEBYTECODE="1",
               PYTHONPATH=str(repo))
    return env


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Service:
    """Kavach's local service, started the way scripts/demo/start_service.sh starts it (uvicorn kavach.api:app)."""

    def __init__(self, python: str, repo: Path, env: dict):
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.process = subprocess.Popen(
            [python, "-m", "uvicorn", "kavach.api:app", "--host", "127.0.0.1", "--port", str(self.port),
             "--log-level", "warning"], cwd=str(repo), env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        opener = build_opener(ProxyHandler({}))
        deadline = time.time() + 90
        while True:
            if self.process.poll() is not None:
                raise RuntimeError("the service stopped while starting: "
                                   + self.process.stderr.read().decode("utf-8", "replace")[-400:])
            try:
                opener.open(self.url + "/health", timeout=2).read()
                return
            except OSError:
                if time.time() > deadline:
                    self.stop()
                    raise RuntimeError("the service did not answer /health in 90 seconds")
                time.sleep(0.2)

    def stop(self) -> None:
        self.process.terminate()
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()


def run_worker(python: str, repo: Path, cfg: dict, env: dict, scratch: Path) -> dict:
    cfg_path = scratch / f"cfg-{uuid.uuid4().hex}.json"
    out_path = scratch / f"out-{uuid.uuid4().hex}.json"
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
    done = subprocess.run([python, str(HERE / "timing_worker.py"), str(cfg_path), str(out_path)], cwd=str(repo),
                          env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    if done.returncode != 0:
        raise RuntimeError("the timing worker failed: " + done.stderr.decode("utf-8", "replace")[-600:])
    return json.loads(out_path.read_text(encoding="utf-8"))


def run_setting(level: str, map_on: bool, args, repo: Path, scratch: Path, cold: bool) -> dict:
    """One worker run for one level and one map setting. For http and hook a new service is started."""
    home = tempfile.mkdtemp(prefix="kavach-home-", dir=scratch)
    workdir = scratch / "workspace"          # the made-up project folder; it stays empty
    workdir.mkdir(exist_ok=True)
    env = child_env(map_on, home, repo)
    cfg = {"level": level, "repo": str(repo), "hook": str(repo / "scripts" / "kavach_vscode_hook.py"),
           "workdir": str(workdir), "seed": args.seed, "run_tag": "t", "warmup": args.warmup,
           "reps_first": args.reps_first, "sessions": args.sessions, "session_len": args.session_len,
           "reps_late": args.reps_late, "python": args.python, "kavach_home": home, "base_env": env,
           "cold_only": cold}
    service = None
    try:
        if level != "inproc":
            service = Service(args.python, repo, env)
            cfg["api_url"] = service.url
        result = run_worker(args.python, repo, cfg, env, scratch)
    finally:
        if service is not None:
            service.stop()
    if result["ai_mode"] != "off":
        raise RuntimeError("AI evidence is not off in this setting; the paper's timing is for rules only")
    if level == "inproc" and result["map_on"] != map_on:
        raise RuntimeError("the live map switch did not take effect")
    return result


def python_startup_ms(python: str, reps: int) -> list[float]:
    """How long an empty Python process takes: the floor under every hook call."""
    out = []
    for _ in range(reps):
        start = time.perf_counter_ns()
        subprocess.run([python, "-c", "pass"], check=True)
        out.append((time.perf_counter_ns() - start) / 1e6)
    return out


# ---------------------------------------------------------------- summary

def build_cells(runs: list[dict], seed: int, resamples: int) -> tuple[list[dict], list[dict], list[dict]]:
    cells, growth, cold = [], [], []
    for run in runs:
        base = {"level": run["level"], "map": "on" if run["map_on"] else "off"}
        groups: dict[tuple, list[dict]] = {}
        for sample in run["samples"]:
            groups.setdefault((sample["phase"], sample["kind"]), []).append(sample)
        for phase in ("first", "late"):
            for kind in tc.ALL_KINDS:
                rows = groups.get((phase, kind), [])
                if not rows:
                    continue
                answers: dict[str, int] = {}
                for row in rows:
                    answers[row["answer"]] = answers.get(row["answer"], 0) + 1
                cells.append(dict(base, phase=phase, kind=kind, answers=answers,
                                  **ts.summarize([r["ms"] for r in rows], seed, resamples)))
            rows = [s for (p, _k), group in groups.items() if p == "observe:" + phase for s in group]
            if rows:
                cells.append(dict(base, phase=phase, kind="(result event)", answers={},
                                  **ts.summarize([r["ms"] for r in rows], seed, resamples)))
        session = [s for s in run["samples"] if s["phase"] == "session"]
        if session:
            length = max(s["pos"] for s in session)
            step = max(1, length // 5)
            for low in range(1, length + 1, step):
                rows = [s["ms"] for s in session if low <= s["pos"] < low + step]
                if rows:
                    ordered = sorted(rows)
                    growth.append(dict(base, calls=f"{low}-{min(low + step - 1, length)}", n=len(rows),
                                       median_ms=round(ts.percentile(ordered, 50), 4),
                                       p90_ms=round(ts.percentile(ordered, 90), 4)))
        cold_rows = sorted(s["ms"] for s in run.get("cold_samples", []))
        if cold_rows:
            cold.append(dict(base, n=len(cold_rows), median_ms=round(ts.percentile(cold_rows, 50), 4),
                             max_ms=round(cold_rows[-1], 4)))
    return cells, growth, cold


def answers_agree(runs: list[dict]) -> dict:
    """The same seed gives the same calls at every level, so the answers must be the same too."""
    by_map: dict[bool, dict[str, list[str]]] = {}
    for run in runs:
        answers = [s["answer"] for s in run["samples"] if not s["phase"].startswith("observe")]
        by_map.setdefault(run["map_on"], {})[run["level"]] = answers
    out = {}
    for map_on, levels in by_map.items():
        lists = list(levels.values())
        out["on" if map_on else "off"] = all(x == lists[0] for x in lists[1:])
    return out


def markdown(report: dict) -> str:
    meta = report["meta"]
    lines = ["# Kavach timing: added time per tool call", ""]
    if meta.get("label"):
        lines += [f"**{meta['label']}**", ""]
    if not meta["quiet_machine"]:
        lines += [f"**{NOT_VALID}** (1-minute load {meta['load_1min_start']:.2f}, limit {meta['max_load']:.2f}).", ""]
    m = meta["machine"]
    lines += [
        f"- Machine: {m['cpu']}, {m['cpu_count']} CPUs, {m['os']}, Python {m['python']} ({m['python_implementation']})",
        f"- 1-minute load: {meta['load_1min_start']:.2f} at the start, {meta['load_1min_end']:.2f} at the end "
        f"(limit to start: {meta['max_load']:.2f})",
        f"- Kavach commit: {meta['kavach'].get('commit') or 'not recorded'}"
        + (" (with uncommitted changes)" if meta["kavach"].get("changed_files") else ""),
        f"- Run: {meta['started_utc']} to {meta['ended_utc']}, seed {meta['settings']['seed']}",
        f"- Repetitions: {meta['settings']['warmup']} warm-up calls thrown away; "
        f"{meta['settings']['reps_first']} first calls per kind; {meta['settings']['sessions']} long session(s) of "
        f"{meta['settings']['session_len']} calls, then {meta['settings']['reps_late']} late calls per kind in each",
        f"- All calls are made up. Times are milliseconds. Brackets hold the 95% bootstrap interval "
        f"({meta['settings']['bootstrap_resamples']} resamples). `*` marks a 99th percentile from fewer than "
        f"{ts.P99_MIN_N} samples: read it as roughly the largest value.",
        f"- Same answers at every level for the same calls: "
        + ", ".join(f"map {k}: {'yes' if v else 'NO'}" for k, v in sorted(report["answers_agree"].items())),
        ""]
    for level in LEVELS:
        cells = [c for c in report["cells"] if c["level"] == level]
        if not cells:
            continue
        lines += [f"## {LEVEL_WORDS[level]}", "",
                  "| Call | Map | When | n | Median | 90th | 99th | Max |", "|---|---|---|---|---|---|---|---|"]
        for cell in cells:
            when = "first call of a session" if cell["phase"] == "first" else "late in a long session"
            lines.append(f"| {cell['kind']} | {cell['map']} | {when} | {cell['n']} | {ts.cell_text(cell, 'median')} | "
                         f"{ts.cell_text(cell, 'p90')} | {ts.cell_text(cell, 'p99')} | {ts._f(cell['max_ms'])} |")
        lines.append("")
        growth = [g for g in report["growth"] if g["level"] == level]
        if growth:
            lines += ["Inside the long session, all kinds together (does the time grow as the session grows?):", "",
                      "| Map | Calls | n | Median | 90th |", "|---|---|---|---|---|"]
            lines += [f"| {g['map']} | {g['calls']} | {g['n']} | {ts._f(g['median_ms'])} | {ts._f(g['p90_ms'])} |"
                      for g in growth]
            lines.append("")
        cold = [c for c in report["cold"] if c["level"] == level]
        if cold:
            lines += ["The very first call after Kavach starts (rules and parsers load here; once per start):", "",
                      "| Map | n | Median | Max |", "|---|---|---|---|"]
            lines += [f"| {c['map']} | {c['n']} | {ts._f(c['median_ms'])} | {ts._f(c['max_ms'])} |" for c in cold]
            lines.append("")
    start = report.get("python_startup")
    if start:
        lines += [f"An empty Python process on this machine takes {ts._f(start['median_ms'])} ms (median of "
                  f"{start['n']}, max {ts._f(start['max_ms'])}). Every hook call pays this before Kavach does "
                  "any work.", ""]
    lines += ["The row `(result event)` is the hook's report of a call's output after it ran. The kind "
              "`shell_risky` holds made-up commands shaped to make rules fire.", ""]
    return "\n".join(lines)


# ---------------------------------------------------------------- main

def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Time what Kavach adds to one tool call (made-up calls only).")
    where = parser.add_mutually_exclusive_group(required=True)
    where.add_argument("--repo", help="the Kavach folder to measure")
    where.add_argument("--commit", help="a commit to export and measure (needs --source-repo or the current repo)")
    parser.add_argument("--source-repo", default=str(HERE.parents[1]), help="git repository to export --commit from")
    parser.add_argument("--out", required=True, help="folder for timing.json, timing.md and timing-samples.json")
    parser.add_argument("--levels", default="inproc,http,hook")
    parser.add_argument("--maps", default="on,off")
    parser.add_argument("--python", default=sys.executable, help="the Python that has Kavach's requirements")
    parser.add_argument("--seed", type=int, default=20261207)
    parser.add_argument("--warmup", type=int, default=50, help="warm-up calls, thrown away")
    parser.add_argument("--reps-first", type=int, default=100, help="first-call repetitions per kind")
    parser.add_argument("--sessions", type=int, default=3, help="long sessions per setting")
    parser.add_argument("--session-len", type=int, default=500, help="calls in a long session")
    parser.add_argument("--reps-late", type=int, default=40, help="late calls per kind in each long session")
    parser.add_argument("--cold-reps", type=int, default=5, help="fresh starts for the very-first-call number")
    parser.add_argument("--bootstrap", type=int, default=ts.BOOTSTRAP_RESAMPLES)
    parser.add_argument("--max-load", type=float, default=None,
                        help="refuse to run if the 1-minute load is above this (default: CPUs/4, at least 1.0)")
    parser.add_argument("--allow-busy", action="store_true",
                        help="run on a busy machine anyway; every output is stamped as not for reporting")
    parser.add_argument("--label", default="", help="a line printed at the top of the table")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    levels = [x for x in args.levels.split(",") if x]
    maps = [x for x in args.maps.split(",") if x]
    if any(x not in LEVELS for x in levels) or any(x not in ("on", "off") for x in maps):
        sys.exit("Unknown level or map setting.")
    limit = args.max_load if args.max_load is not None else default_max_load(os.cpu_count() or 1)
    load_start = load_now()
    quiet = check_quiet(load_start, limit)
    if not quiet and not args.allow_busy:
        sys.exit(f"Refused: the 1-minute load is {load_start:.2f}, above the limit {limit:.2f}. "
                 "Close other programs, wait a few minutes and run again.")
    started = datetime.now(timezone.utc)
    out = Path(args.out).expanduser().resolve()
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="kavach-timing-") as scratch_name:
        scratch = Path(scratch_name)
        if args.commit:
            repo = scratch / "kavach-export"
            sha = export_commit(Path(args.source_repo).expanduser(), args.commit, repo)
            kavach = {"commit": sha, "changed_files": False, "exported": True}
        else:
            repo = Path(args.repo).expanduser().resolve()
            kavach = describe_folder(repo)
        if not (repo / "kavach" / "coordinator.py").is_file():
            sys.exit("That folder does not look like Kavach (kavach/coordinator.py is missing).")
        runs = []
        for level in levels:
            for word in maps:
                map_on = word == "on"
                print(f"timing: {level}, map {word} ...", flush=True)
                result = run_setting(level, map_on, args, repo, scratch, cold=False)
                run = {"level": level, "map_on": map_on, "samples": result["samples"], "cold_samples": [],
                       "load_1min_after": round(load_now(), 2)}
                for _ in range(args.cold_reps):
                    cold = run_setting(level, map_on, args, repo, scratch, cold=True)
                    run["cold_samples"] += [s for s in cold["samples"] if s["phase"] == "cold"]
                runs.append(run)
        startup = sorted(python_startup_ms(args.python, 20)) if "hook" in levels else []
    cells, growth, cold = build_cells(runs, args.seed, args.bootstrap)
    report = {
        "meta": {"label": args.label, "quiet_machine": quiet, "max_load": limit,
                 "load_1min_start": round(load_start, 2), "load_1min_end": round(load_now(), 2),
                 "machine": machine_facts(), "kavach": kavach,
                 "started_utc": started.strftime("%Y-%m-%d %H:%M:%S"),
                 "ended_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                 "settings": {"seed": args.seed, "warmup": args.warmup, "reps_first": args.reps_first,
                              "sessions": args.sessions, "session_len": args.session_len,
                              "reps_late": args.reps_late, "cold_reps": args.cold_reps,
                              "bootstrap_resamples": args.bootstrap, "levels": levels, "maps": maps,
                              "kavach_env": "all KAVACH_ settings removed, then KAVACH_LIVE_MAP on or off"},
                 "timer": "time.perf_counter_ns", "percentiles": "linear interpolation",
                 "interval": "95% percentile bootstrap"},
        "cells": cells, "growth": growth, "cold": cold, "answers_agree": answers_agree(runs),
        "python_startup": ({"n": len(startup), "median_ms": round(ts.percentile(startup, 50), 4),
                            "max_ms": round(startup[-1], 4)} if startup else None),
    }
    if not quiet:
        report["meta"]["warning"] = NOT_VALID
    (out / "timing.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    (out / "timing.md").write_text(markdown(report), encoding="utf-8")
    samples = [{"level": r["level"], "map": "on" if r["map_on"] else "off",
                "samples": r["samples"], "cold_samples": r["cold_samples"]} for r in runs]
    (out / "timing-samples.json").write_text(json.dumps(samples) + "\n", encoding="utf-8")
    print(f"Wrote {out / 'timing.json'} and {out / 'timing.md'}")
    if not all(report["answers_agree"].values()):
        print("WARNING: the levels did not give the same answers for the same calls. Look before using.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
