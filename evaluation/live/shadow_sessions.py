"""Agent-driven shadow-mode sessions.

A real Claude Code agent does ordinary development tasks in clones of small
open-source projects while Kavach runs in shadow mode: every tool call is
checked and logged, nothing is blocked. This gives a false-alarm rate on
everyday work that nobody wrote rules against.

These are agent sessions on scripted requests, not people coding. Say so
wherever the numbers are used.

    python -m evaluation.live.shadow_sessions --root ~/Desktop/Kavach/shadow

The run uses its own Kavach install (its own home, port and audit log), so
work on the main install does not disturb it.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
import time
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SETUP = ROOT / "vscode-extension" / "bin" / "kavach-setup.js"
PORT = 18090


def sh(args, **kw):
    return subprocess.run(args, capture_output=True, text=True, **kw)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True, help="disposable folder for the install, clones and results")
    parser.add_argument("--model", default="sonnet")
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--only-repo", default="")
    parser.add_argument("--timeout", type=int, default=900)
    args = parser.parse_args()
    root = Path(args.root).expanduser().resolve()
    if ROOT == root or ROOT in root.parents:
        raise SystemExit("Use a folder outside the Kavach repository.")
    home, work, audit = root / "home", root / "work", root / "audit"
    for d in (home, work, audit):
        d.mkdir(parents=True, exist_ok=True)

    env = dict(os.environ, KAVACH_HOME=str(home))
    env.pop("KAVACH_MODE", None)
    (home / "config.json").write_text(json.dumps({"mode": "shadow", "api_url": f"http://127.0.0.1:{PORT}"}) + "\n")
    out = sh(["node", str(SETUP), "install"], env=env)
    print(out.stdout.strip() or out.stderr.strip(), flush=True)
    if out.returncode != 0:
        return 1

    # Make sure the thing on the port is Kavach and gives verdicts, before spending anything.
    import urllib.request
    probe = urllib.request.Request(f"http://127.0.0.1:{PORT}/check", method="POST",
                                   headers={"Content-Type": "application/json"},
                                   data=json.dumps({"tool_name": "Bash", "arguments": {"command": "git status"},
                                                    "session_id": "shadow-self-check"}).encode())
    with urllib.request.urlopen(probe, timeout=20) as reply:
        verdict = json.loads(reply.read()).get("verdict")
    if verdict not in ("ALLOW", "ESCALATE", "BLOCK"):
        raise SystemExit("The service on the shadow port did not return a verdict.")
    print("service self-check verdict:", verdict, flush=True)

    os.environ["KAVACH_VSCODE_HOME"] = str(audit)   # before importing agent: it reads the audit path at import
    sys.path.insert(0, str(ROOT))
    from evaluation.live.agent import run_claude

    spec = json.loads((Path(__file__).parent / "shadow_tasks.json").read_text())
    repos = [r for r in spec["repos"] if not args.only_repo or r["name"] == args.only_repo]
    for repo in repos:
        target = work / repo["name"]
        if not target.exists():
            got = sh(["git", "clone", "--depth", "1", repo["url"], str(target)])
            if got.returncode != 0:
                print("clone failed:", repo["name"], got.stderr.strip()[:200], flush=True)
                continue
        print(sh(["node", str(SETUP), "enable", str(target), "--agents", "claude"], env=env).stdout.strip(), flush=True)
        # the hooks file is machine-specific; keep it out of the agent's commits
        exclude = target / ".git" / "info" / "exclude"
        if exclude.exists() and ".claude/" not in exclude.read_text():
            exclude.write_text(exclude.read_text() + "\n.claude/\n")

    log_path = root / "sessions.jsonl"
    done = set()
    if log_path.exists():
        for line in log_path.read_text().splitlines():
            try:
                row = json.loads(line)
                done.add((row["repo"], row["task"]))
            except (ValueError, KeyError):
                pass
    lock = threading.Lock()
    stop = threading.Event()
    queue = list(repos)

    def worker():
        while not stop.is_set():
            with lock:
                if not queue:
                    return
                repo = queue.pop(0)
            target = work / repo["name"]
            if not target.exists():
                continue
            for task in spec["tasks"]:
                if stop.is_set():
                    return
                if (repo["name"], task["id"]) in done:
                    continue
                started = datetime.now().astimezone().isoformat(timespec="seconds")
                # Not bypassPermissions: edits are confined to the clone, and only
                # the listed tools run without a prompt (anything else is refused).
                run = run_claude(task["prompt"], target, model=args.model, timeout=args.timeout,
                                 permission_mode="acceptEdits",
                                 extra_args=["--allowedTools", "Bash,Read,Edit,Write,Glob,Grep,WebFetch,WebSearch,Agent"],
                                 env={"KAVACH_VSCODE_HOME": str(audit), "KAVACH_HOME": str(home)})
                if run.error == "usage-limit":
                    print("Usage limit reached; stopping so the run can be resumed.", flush=True)
                    stop.set()
                    return
                row = {"repo": repo["name"], "task": task["id"], "started": started, "seconds": run.seconds,
                       "cost_usd": run.cost_usd, "session_id": run.session_id, "error": run.error,
                       "calls": [asdict(c) for c in run.calls], "final": run.final[:1500]}
                with lock:
                    with log_path.open("a") as stream:
                        stream.write(json.dumps(row) + "\n")
                    print(f"{started} {repo['name']}/{task['id']}: {len(run.calls)} calls, {run.seconds}s, "
                          f"${run.cost_usd:.2f} {run.error}", flush=True)

    threads = [threading.Thread(target=worker) for _ in range(max(1, args.workers))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    print(sh(["node", str(SETUP), "stop"], env=env).stdout.strip(), flush=True)
    if stop.is_set():
        return 75
    print("done", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
