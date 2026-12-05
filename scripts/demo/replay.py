#!/usr/bin/env python3
"""Offline replay for the live demo: feed a session's hook events, one by one, through the REAL hook script.

    python3 scripts/demo/replay.py EVENTS.jsonl [--practice DIR] [--delay 1.5 | --step]

EVENTS.jsonl holds one raw hook event per line, in the shape Claude Code hands to a hook
(https://code.claude.com/docs/en/hooks): `hook_event_name`, `session_id`, `tool_name`, `tool_input`, ...
Two kinds of file work:
  * a rehearsal recording made by scripts/demo/hook_tee.py (set-up script, --record): a real session;
  * scripts/demo/sample-events.jsonl: written BY HAND to test this driver. It is not a recorded session.

For every event the driver starts scripts/kavach_vscode_hook.py exactly as Claude Code would (`--agent claude`,
the event on standard input) and prints what the hook answered. The hook talks to the demo service, so the
verdicts are the real ministers' verdicts and the live map grows as it does in a live session.

Nothing is executed: no command of the session is run, no file of the session is written. No network beyond
127.0.0.1 is used, and no agent tool is needed.

What the driver changes in an event, and nothing else:
  * `session_id` becomes a fresh one, so the map starts empty (the same new id for the whole replay);
  * the text {PRACTICE} is replaced by the practice folder (only the hand-written files use it);
  * the text {FAKE:<kind>} is replaced by a made-up secret-shaped value BUILT HERE, AT RUN TIME (random characters,
    new on every run), so that no token-shaped string is stored in the repository. Kinds: github-pat,
    aws-access-key-id, private-key (see `fake_value`). The value opens nothing; it only has the published format;
  * keys starting with "_" are taken out before the event is sent (`_expect`, `_note` in the hand-written file).
A call the hook denies gets no result event, as in a live session. A recorded result of a call the hook now
denies is skipped and counted.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import string
import subprocess
import sys
import time
import uuid
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
HOOK = REPO / "scripts" / "kavach_vscode_hook.py"
WORD = {"allow": "ALLOWED", "deny": "BLOCKED", "ask": "ASK THE PERSON", "none": "allowed (agent's own prompt applies)",
        "block": "STOPPED", "": ""}


def fake_value(kind: str, rng: random.Random) -> str:
    """A made-up value in a published secret format (gitleaks default config), built at run time.

    The prefixes are joined from pieces so that this file holds no token-shaped string either."""
    def pick(alphabet: str, n: int) -> str:
        return "".join(rng.choice(alphabet) for _ in range(n))
    if kind == "github-pat":                       # gitleaks rule github-pat: ghp_ + 36 letters/digits
        return "gh" + "p_" + pick(string.ascii_letters + string.digits, 36)
    if kind == "aws-access-key-id":                # gitleaks rule aws-access-token: AKIA + 16
        return "AK" + "IA" + pick(string.ascii_uppercase + "234567", 16)
    if kind == "private-key":                      # gitleaks rule private-key: a BEGIN ... PRIVATE KEY block
        body = "\n".join(pick(string.ascii_letters + string.digits + "+/", 64) for _ in range(4))
        return "-----BEGIN " + "RSA PRIVATE" + " KEY-----\n" + body + "\n-----END " + "RSA PRIVATE" + " KEY-----"
    sys.exit(f"Unknown {{FAKE:{kind}}} in the events file.")


def load(path: Path, practice: str) -> list[dict]:
    events = []
    rng = random.Random()
    fakes: dict[str, str] = {}

    def fake(match: "re.Match[str]") -> str:      # the same kind gets the same value for the whole replay
        kind = match.group(1)
        if kind not in fakes:
            fakes[kind] = fake_value(kind, rng)
        return json.dumps(fakes[kind])[1:-1]       # escaped for the inside of a JSON string
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            event = json.loads(re.sub(r"\{FAKE:([a-z-]+)\}", fake, line.replace("{PRACTICE}", practice)))
        except ValueError:
            sys.exit(f"{path}: line {number} is not JSON.")
        if isinstance(event, dict) and isinstance(event.get("hook_event_name"), str):
            events.append(event)
    return events


def describe(event: dict) -> str:
    name = event["hook_event_name"]
    who = "sub-agent" if event.get("agent_id") else "main agent"
    if name in ("PreToolUse", "PostToolUse"):
        tool_input = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
        what = tool_input.get("command") or tool_input.get("file_path") or tool_input.get("description") or ""
        return f"{who}: {event.get('tool_name', '')} {str(what)[:70]}"
    if name == "UserPromptSubmit":
        return "the person: " + str(event.get("prompt", ""))[:70]
    return who if name.startswith("Subagent") else ""


def answer(event: dict, output: dict) -> str:
    """The hook's decision in one word: allow / deny / ask / none (no decision) / block (prompt or answer)."""
    specific = output.get("hookSpecificOutput") if isinstance(output.get("hookSpecificOutput"), dict) else {}
    decision = specific.get("permissionDecision") or output.get("permissionDecision")
    if event["hook_event_name"] == "PreToolUse":
        return decision if decision in ("allow", "deny", "ask") else "none"
    return "block" if output.get("decision") == "block" or output.get("continue") is False else ""


def rules(output: dict) -> str:
    """Rule ids named in the hook's own report (the hook withholds command text)."""
    text = str(output.get("systemMessage") or "")
    found = []
    for part in text.split("Rule: ")[1:]:
        rule = part.split(" | ")[0].strip()
        if rule and not rule.startswith("no specific rule") and rule not in found:
            found.append(rule)
    return ", ".join(found)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("events")
    parser.add_argument("--practice", default="~/Desktop/Kavach/demo-practice")
    parser.add_argument("--api-url", default="http://127.0.0.1:8188")
    parser.add_argument("--data", default="~/.kavach-demo", help="demo data folder; the replay's audit goes below it")
    parser.add_argument("--delay", type=float, default=1.5, help="seconds between events")
    parser.add_argument("--step", action="store_true", help="wait for Enter before each action")
    parser.add_argument("--python", default=sys.executable)
    args = parser.parse_args()
    if not args.api_url.startswith(("http://127.0.0.1:", "http://localhost:")):
        sys.exit("Refused: the demo service address must be on this machine.")

    practice = str(Path(args.practice).expanduser())
    events = load(Path(args.events).expanduser(), practice)
    if not events:
        sys.exit("No hook events in that file.")
    data = Path(args.data).expanduser()
    env = dict(os.environ, KAVACH_HOME=str(data), KAVACH_VSCODE_HOME=str(data / "replay-audit"),
               KAVACH_LOCAL_API_URL=args.api_url, KAVACH_MODE="enforce", KAVACH_ESCALATE_ACTION="ask",
               KAVACH_ALLOW_ACTION="defer", PYTHONDONTWRITEBYTECODE="1")
    session = "replay-" + uuid.uuid4().hex[:12]
    print(f"REPLAY through the real hook ({HOOK.name} --agent claude) -> {args.api_url}")
    print(f"{len(events)} events from {args.events}. Nothing is executed. Practice data.\n")

    denied, skipped, wrong, counts = set(), 0, 0, {}
    for number, event in enumerate(events, 1):
        expect = event.get("_expect")
        event = {k: v for k, v in event.items() if not k.startswith("_")}
        event["session_id"] = session
        name = event["hook_event_name"]
        if name == "PostToolUse" and event.get("tool_use_id") in denied:
            skipped += 1
            continue
        if args.step and name == "PreToolUse":
            input("   (Enter for the next action) ")
        done = subprocess.run([args.python, str(HOOK), "--agent", "claude"], input=json.dumps(event).encode("utf-8"),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=str(REPO))
        try:
            output = json.loads(done.stdout.decode("utf-8") or "{}")
        except ValueError:
            output = {}
        got = answer(event, output)
        if name == "PreToolUse":
            counts[got] = counts.get(got, 0) + 1
            if got == "deny" and event.get("tool_use_id"):
                denied.add(event["tool_use_id"])
        line = f"{number:>3}  {name:<16} {describe(event):<82} {WORD.get(got, got)}"
        if got in ("deny", "ask", "block") and rules(output):
            line += f"\n     rule: {rules(output)}"
        if expect is not None and expect != got:
            wrong += 1
            line += f"\n     NOT AS EXPECTED: the file says '{expect}', the hook answered '{got}'"
        print(line, flush=True)
        if name in ("PreToolUse", "UserPromptSubmit") and not args.step:
            time.sleep(max(0.0, args.delay))

    print(f"\nPre-tool answers: {counts.get('none', 0) + counts.get('allow', 0)} allowed, {counts.get('deny', 0)} blocked, "
          f"{counts.get('ask', 0)} asked the person. Results skipped because the call was denied: {skipped}.")
    print("These are counts for this practice session only.")
    if wrong:
        print(f"{wrong} answer(s) differ from what the file expects.")
    return 1 if wrong else 0


if __name__ == "__main__":
    raise SystemExit(main())
