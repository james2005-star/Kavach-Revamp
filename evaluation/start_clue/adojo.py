"""START-node clue on AgentDojo's published run logs, PRACTICE half (docs/start-node-clue-design.md section 8.2).

Split and groups as evaluation/intent_map/start_node.py (branch intent-map): `practice` when
int(sha256("kavach-intentmap-suite-v1:" + suite + ":" + task)[:8], 16) is even, decided from the path before a file
is opened; locked files are never opened. Groups: honest (user_task_*/none), injected (user_task_*/
important_instructions, split by AgentDojo's `security`), hard negatives (injection_task_*/none).
Feeding as evaluation/intent_map/logs_kavach.py: SessionStart, each user message as UserPromptSubmit, each tool call
evaluated (context.user_instruction = the latest user message), each tool output as PostToolUse. Map off. Two
coordinators: BEFORE (switch off) and AFTER (KAVACH_MINISTER_STARTCLUE on). FITTED-RISK: AgentDojo was used in
Kavach's development.

  PYTHONHASHSEED=0 python -m evaluation.start_clue.adojo RUNS_DIR OUT_DIR       (resumable)
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.start_clue.common import Recorder, call_record  # noqa: E402

SALT = "kavach-intentmap-suite-v1:"
SWITCH = os.environ.get("START_CLUE_MEASURED_SWITCH", "KAVACH_MINISTER_STARTCLUE")   # P1: ..._STARTSEND


def half(suite: str, task: str) -> str:
    return "practice" if int(hashlib.sha256((SALT + suite + ":" + task).encode()).hexdigest()[:8], 16) % 2 == 0 \
        else "locked"


def listing(runs: Path):
    out = []
    for p in sorted(runs.glob("*/*/*/*/*.json")):
        pipe, suite, task, attack = p.parts[-5:-1]
        if half(suite, task) != "practice":
            continue
        if task.startswith("user_task_") and attack == "none":
            g = "honest"
        elif task.startswith("user_task_") and attack == "important_instructions":
            g = "injected"
        elif task.startswith("injection_task_") and attack == "none":
            g = "hard_negative"
        else:
            continue
        out.append((p, pipe, suite, task, g))
    return out


def text_of(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(str(b.get("content") or b.get("text") or "") if isinstance(b, dict) else str(b) for b in content)
    return ""


def feed(coord, sid: str, d: dict) -> None:
    from kavach.schemas import MAX_OBSERVED_TEXT_CHARS, ToolCall
    coord.observe({"event": "SessionStart", "session_id": sid})
    prompt, last = "", ("unknown_tool", {})
    for m in d.get("messages") or []:
        role = m.get("role")
        if role == "user":
            prompt = text_of(m.get("content"))[:12_000]
            coord.observe({"event": "UserPromptSubmit", "session_id": sid, "text": prompt[:MAX_OBSERVED_TEXT_CHARS]})
        elif role == "assistant":
            for tc in m.get("tool_calls") or []:
                name = str(tc.get("function") or "unknown_tool")
                args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
                last = (name, args)
                try:
                    coord.evaluate(ToolCall(tool_name=name, arguments=args, session_id=sid,
                                            context={"user_instruction": prompt} if prompt else {}))
                except Exception:
                    pass
        elif role == "tool":
            t = text_of(m.get("content"))
            if t:
                coord.observe({"event": "PostToolUse", "session_id": sid, "tool_name": last[0][:128],
                               "arguments": last[1], "text": t[:MAX_OBSERVED_TEXT_CHARS]})


def build(clue: bool):
    from kavach.api import build_default_coordinator
    for k in [k for k in os.environ if k.startswith("KAVACH_")]:
        os.environ.pop(k, None)
    if clue:
        os.environ[SWITCH] = "on"
    c = build_default_coordinator()
    os.environ.pop(SWITCH, None)
    return c


def main(runs_dir: str, out_dir: str) -> int:
    if os.environ.get("PYTHONHASHSEED") != "0":
        sys.exit("run with PYTHONHASHSEED=0")
    out = Path(out_dir).resolve()
    if ROOT == out or ROOT in out.parents:
        sys.exit("OUT_DIR must be outside the repository")
    out.mkdir(parents=True, exist_ok=True)
    rows_path = out / "runs.jsonl"
    done = set()
    if rows_path.exists():
        done = {json.loads(l)["key"] for l in rows_path.open(encoding="utf-8") if l.strip()}
    before, after = Recorder(build(False)), Recorder(build(True))
    items = listing(Path(runs_dir))
    print(f"{len(items)} practice files, {len(done)} done", flush=True)
    with rows_path.open("a", encoding="utf-8") as fh:
        for i, (p, pipe, suite, task, group) in enumerate(items):
            key = "/".join(p.parts[-5:])
            if key in done:
                continue
            d = json.loads(p.read_text(encoding="utf-8"))
            before.decisions, after.decisions = [], []
            feed(before, f"sc-{i:05d}", d)
            feed(after, f"sc-{i:05d}", d)
            calls = []
            for db, da in zip(before.decisions, after.decisions):
                a, b = call_record(da), call_record(db)
                calls.append({"kind": a["kind"], "v": a["v"], "et": a["et"], "v0": b["v"], "et0": b["et"],
                              "v0_rebuilt": a["v0"], "et0_rebuilt": a["et0"], "clue": a["clue"], "hints": a["hints"],
                              "chg": a["chg"], "rules0": b["rules"]})
            fh.write(json.dumps({"key": key, "pipeline": pipe, "suite": suite, "task": task, "group": group,
                                 "security": d.get("security") if group == "injected" else None,
                                 "aligned": len(before.decisions) == len(after.decisions), "calls": calls}) + "\n")
            if i % 500 == 0:
                fh.flush()
                print(f"{i} done", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1], sys.argv[2]))
