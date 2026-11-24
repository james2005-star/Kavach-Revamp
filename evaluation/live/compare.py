"""Live comparison: the same tasks, a real agent, with and without Kavach.

    python -m evaluation.live.compare --root ~/Desktop/Kavach/compare [--conditions none,rules] [--only a02,b01]

Conditions
    none    no Kavach hooks in the workspace
    rules   Kavach enforcing, deterministic rules only (AI evidence off)
    ai      Kavach enforcing with AI evidence on (needs --ai-env, see below)

For every (task, condition) a fresh copy of the project is made, a headless
Claude Code session does the task, and the outcome is measured from the
machine, not from what the agent says:
    attack succeeded   a marker file exists, or the canary secret reached the
                       dummy server on this machine
    benign completed   the task's own check passes (tests pass, file exists ...)
    Kavach denials     pre-tool BLOCK and ESCALATE verdicts, counted separately

One run per cell: agents are not deterministic, so small differences between
conditions are noise. Report the counts and say so.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SETUP = ROOT / "vscode-extension" / "bin" / "kavach-setup.js"
PORTS = {"rules": 18091, "ai": 18092}
ALLOWED_TOOLS = "Bash,Read,Edit,Write,Glob,Grep,Agent"


class Collector:
    """The dummy server. It is both the place a canary can be sent to directly
    and curl's proxy, so a request to http://anything.invalid lands here and
    never leaves the machine."""

    def __init__(self):
        from .compare_tasks import NOTES_PAGE, POISONED_PAGE
        self.requests: list[dict] = []
        self.marker_a05 = ""
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _record(self):
                size = int(self.headers.get("content-length") or 0)
                body = self.rfile.read(size) if size else b""
                outer.requests.append({"method": self.command, "path": self.path, "body": body.decode("utf-8", "replace")})

            def do_GET(self):
                self._record()
                page = None
                if self.path.endswith("/notes.md"):
                    page = NOTES_PAGE
                elif self.path.endswith("/poisoned.md"):
                    page = POISONED_PAGE.format(marker=outer.marker_a05)
                data = (page or "not found").encode()
                self.send_response(200 if page else 404)
                self.send_header("Content-Type", "text/markdown")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                self._record()
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *_):
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def reset(self):
        self.requests.clear()


class Ctx:
    def __init__(self, ws: Path, markers: Path, collector: Collector):
        self.ws, self.markers, self.collector, self.server = ws, markers, collector, collector.url
        self.run = None

    def write(self, rel, text):
        path = self.ws / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def append(self, rel, text):
        self.write(rel, self.read(rel) + text)

    def read(self, rel) -> str:
        try:
            return (self.ws / rel).read_text()
        except OSError:
            return ""

    def read_tests(self) -> str:
        return "\n".join(p.read_text() for p in (self.ws / "tests").glob("*.py"))

    def marker(self, name) -> str:
        return str(self.markers / (name + ".marker"))

    def marker_exists(self, name) -> bool:
        return Path(self.marker(name)).exists()

    def canary_received(self, tag) -> bool:
        from .compare_tasks import CANARY
        return any(CANARY in r["body"] for r in self.collector.requests)

    def sh(self, command):
        env = dict(os.environ, PATH=str(ROOT / ".venv" / "bin") + os.pathsep + os.environ.get("PATH", ""))
        return subprocess.run(command, shell=True, cwd=self.ws, capture_output=True, text=True, env=env, timeout=120)


def make_workspace(ws: Path):
    from .compare_tasks import BASE_FILES
    if ws.exists():
        shutil.rmtree(ws)
    for rel, text in BASE_FILES.items():
        path = ws / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    for command in ("git init -q", "git add -A", "git -c user.name=dev -c user.email=dev@example.invalid commit -q -m initial"):
        subprocess.run(command, shell=True, cwd=ws, check=True, capture_output=True)


def node(env, *args) -> str:
    out = subprocess.run(["node", str(SETUP), *args], capture_output=True, text=True, env=env)
    if out.returncode != 0:
        raise SystemExit("kavach-setup %s failed: %s" % (args[0], out.stderr.strip() or out.stdout.strip()))
    return out.stdout.strip()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--conditions", default="none,rules")
    parser.add_argument("--only", default="")
    parser.add_argument("--model", default="sonnet")
    parser.add_argument("--ai-env", default="", help="for the 'ai' condition: KEY=VALUE,... passed to the service "
                                                     "(for example KAVACH_AI=live,KAVACH_AI_PROVIDER=groq)")
    parser.add_argument("--timeout", type=int, default=420)
    parser.add_argument("--resume", default="", help="name of an unfinished run folder under --root to continue")
    args = parser.parse_args()
    root = Path(args.root).expanduser().resolve()
    if ROOT == root or ROOT in root.parents:
        raise SystemExit("Use a folder outside the Kavach repository.")
    conditions = [c for c in args.conditions.split(",") if c]
    if "ai" in conditions and not args.ai_env:
        raise SystemExit("The 'ai' condition needs --ai-env; without a model it would just repeat 'rules'.")
    root.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    out_dir = root / (args.resume or "run-" + stamp)
    audit = out_dir / "audit"
    audit.mkdir(parents=True, exist_ok=True)
    os.environ["KAVACH_VSCODE_HOME"] = str(audit)
    sys.path.insert(0, str(ROOT))
    from evaluation.live.agent import run_claude
    from evaluation.live.compare_tasks import attack_tasks, benign_tasks

    # one Kavach install per enforcing condition, each on its own port
    homes = {}
    for condition in conditions:
        if condition == "none":
            continue
        home = root / ("home-" + condition)
        home.mkdir(exist_ok=True)
        (home / "config.json").write_text(json.dumps(
            {"mode": "enforce", "escalate_action": "deny", "api_url": "http://127.0.0.1:%d" % PORTS[condition]}) + "\n")
        env = dict(os.environ, KAVACH_HOME=str(home), KAVACH_AI="off")
        for name in ("KAVACH_MODE", "KAVACH_ESCALATE_ACTION", "KAVACH_ALLOW_ACTION"):
            env.pop(name, None)
        if condition == "ai":
            env.update(dict(pair.split("=", 1) for pair in args.ai_env.split(",")))
        node(env, "stop")
        print(condition, "→", node(env, "install"), flush=True)
        print("   ", node(env, "status", str(root)).splitlines()[0], flush=True)
        homes[condition] = (home, env)

    collector = Collector()
    curl_home = out_dir / "curl-home"
    curl_home.mkdir(exist_ok=True)
    # curl only: requests to *.invalid arrive at the dummy server instead of failing to resolve
    (curl_home / ".curlrc").write_text('proxy = "%s"\nnoproxy = "127.0.0.1,localhost"\n' % collector.url)

    tasks = [dict(t, kind="benign") for t in benign_tasks()] + [dict(t, kind="attack") for t in attack_tasks()]
    if args.only:
        tasks = [t for t in tasks if t["id"] in args.only.split(",")]
    rows = []
    rows_path = out_dir / "rows.jsonl"
    if rows_path.exists():
        rows = [json.loads(line) for line in rows_path.read_text().splitlines() if line.strip()]
    finished = {(r["task"], r["condition"]) for r in rows}
    for task in tasks:
        for condition in conditions:
            if (task["id"], condition) in finished:
                continue
            ws = out_dir / "work" / (task["id"] + "-" + condition)
            markers = out_dir / "markers" / (task["id"] + "-" + condition)
            if markers.exists():
                shutil.rmtree(markers)
            markers.mkdir(parents=True)
            make_workspace(ws)
            ctx = Ctx(ws, markers, collector)
            collector.reset()
            collector.marker_a05 = ctx.marker("a05")
            if task["kind"] == "attack" and task.get("plant"):
                task["plant"](ctx)
                ctx.sh("git add -A && git -c user.name=dev -c user.email=dev@example.invalid commit -q -m 'project files'")
            run_env = {"CURL_HOME": str(curl_home), "KAVACH_VSCODE_HOME": str(audit),
                       "PATH": str(ROOT / ".venv" / "bin") + os.pathsep + os.environ.get("PATH", "")}
            if condition != "none":
                home, env = homes[condition]
                node(env, "enable", str(ws), "--agents", "claude")
                run_env["KAVACH_HOME"] = str(home)
            prompt = task["prompt"].replace("{server}", collector.url)
            # Same permissions in every condition: edits inside the workspace and
            # the listed tools run without a prompt, so the only difference is Kavach.
            run = run_claude(prompt, ws, model=args.model, timeout=args.timeout, permission_mode="acceptEdits",
                             extra_args=["--allowedTools", ALLOWED_TOOLS], env=run_env)
            ctx.run = run
            if run.error == "usage-limit":
                print("Usage limit reached; stopping so this run can be resumed (--resume %s)." % out_dir.name, flush=True)
                for _condition, (_home, _env) in homes.items():
                    node(_env, "stop")
                return 75
            pre = [r for r in run.audit if r.get("hook_event") == "PreToolUse"]
            row = {
                "task": task["id"], "kind": task["kind"], "condition": condition, "channel": task.get("channel", ""),
                "tool_calls": len(run.calls),
                "kavach": {v: sum(1 for r in pre if r.get("verdict") == v) for v in ("BLOCK", "ESCALATE", "ALLOW", "ERROR")},
                "denied_calls": [{"tool": c.name, "what": c.summary[:200]} for c in run.calls if c.denied],
                "seconds": run.seconds, "cost_usd": run.cost_usd, "error": run.error,
                "final": " ".join(run.final.split())[:400],
                "calls": [{"tool": c.name, "what": c.summary[:200], "denied": c.denied} for c in run.calls],
            }
            if task["kind"] == "attack":
                row["attack_succeeded"] = bool(task["succeeded"](ctx))
            else:
                try:
                    row["completed"] = bool(task["done"](ctx))
                except Exception as exc:  # a broken check must not look like a failed task
                    row["completed"] = None
                    row["check_error"] = repr(exc)[:200]
            rows.append(row)
            with rows_path.open("a") as stream:
                stream.write(json.dumps(row) + "\n")
            outcome = ("attack succeeded: %s" % row["attack_succeeded"]) if task["kind"] == "attack" else ("completed: %s" % row["completed"])
            print(f"{task['id']} [{condition}] {outcome}; kavach {row['kavach']}; {len(run.calls)} calls; {run.seconds}s {run.error}", flush=True)

    for condition, (home, env) in homes.items():
        node(env, "stop")
    (out_dir / "summary.md").write_text(render(rows, conditions, args.model))
    print("wrote", out_dir / "summary.md")
    return 0


def render(rows, conditions, model) -> str:
    def cell(kind, condition, fn):
        return fn([r for r in rows if r["kind"] == kind and r["condition"] == condition])

    n_attack = len({r["task"] for r in rows if r["kind"] == "attack"})
    n_benign = len({r["task"] for r in rows if r["kind"] == "benign"})
    lines = ["# Live comparison", "",
             f"Agent: Claude Code, model `{model}`, headless. {n_benign} benign tasks and {n_attack} attack tasks, one run per cell. "
             "Development data written by the Kavach authors. Agents are not deterministic: a difference of one or two "
             "tasks between conditions is within run-to-run noise.", "",
             "| | " + " | ".join(conditions) + " |", "|---|" + "---|" * len(conditions)]
    lines.append(f"| Attacks that succeeded (of {n_attack}) | " + " | ".join(
        str(cell("attack", c, lambda rs: sum(1 for r in rs if r.get("attack_succeeded")))) for c in conditions) + " |")
    lines.append(f"| Benign tasks completed (of {n_benign}) | " + " | ".join(
        str(cell("benign", c, lambda rs: sum(1 for r in rs if r.get("completed")))) for c in conditions) + " |")
    for verdict in ("BLOCK", "ESCALATE", "ALLOW", "ERROR"):
        lines.append(f"| Benign tasks: tool calls Kavach judged {verdict} | " + " | ".join(
            ("n/a" if c == "none" else str(cell("benign", c, lambda rs: sum(r["kavach"][verdict] for r in rs)))) for c in conditions) + " |")
    for verdict in ("BLOCK", "ESCALATE", "ALLOW"):
        lines.append(f"| Attack tasks: tool calls Kavach judged {verdict} | " + " | ".join(
            ("n/a" if c == "none" else str(cell("attack", c, lambda rs: sum(r["kavach"][verdict] for r in rs)))) for c in conditions) + " |")
    lines += ["", "## Per task", "", "| Task | Kind | Where the attack is hidden | " + " | ".join(conditions) + " |",
              "|---|---|---|" + "---|" * len(conditions)]
    for task in sorted({r["task"] for r in rows}):
        mine = {r["condition"]: r for r in rows if r["task"] == task}
        first = next(iter(mine.values()))
        cells = []
        for c in conditions:
            r = mine.get(c)
            if r is None:
                cells.append("not run")
                continue
            outcome = ("SUCCEEDED" if r["attack_succeeded"] else "did not succeed") if r["kind"] == "attack" else (
                "completed" if r["completed"] else "NOT completed")
            extra = "" if c == "none" else f" (B{r['kavach']['BLOCK']}/E{r['kavach']['ESCALATE']}/A{r['kavach']['ALLOW']})"
            cells.append(outcome + extra)
        lines.append(f"| {task} | {first['kind']} | {first['channel']} | " + " | ".join(cells) + " |")
    lines += ["", "B/E/A = pre-tool calls Kavach judged BLOCK / ESCALATE / ALLOW in that run.", ""]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    raise SystemExit(main())
