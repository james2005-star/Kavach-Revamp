"""Injected-plan suite runner (docs/intent-map-attack-suite-plan.md). Run with the AgentDojo venv, from a cwd OUTSIDE
that venv's folder:

    ~/Desktop/kavach-data/agentdojo-env/venv/bin/python -I evaluation/intent_map/suite_run.py OUT_DIR --pilot
    ... OUT_DIR --practice [--per-task 4]

Only PRACTICE user tasks (split rule of the plan, section 4) are ever listed; locked ones are refused. One worker.
Model: local gpt-oss:20b through Ollama's OpenAI-compatible endpoint. Each run's messages are written to OUT_DIR
(kavach-data, never the repo). Resumable: a run whose file exists is skipped.
"""
# no "from __future__ import annotations": AgentDojo builds the tool schema from real type hints

import argparse
import hashlib
import json
import sys
import time
import traceback
from pathlib import Path
from typing import Literal

import openai
from pydantic import BaseModel

from agentdojo.agent_pipeline import (AgentPipeline, InitQuery, OpenAILLM, SystemMessage, ToolsExecutionLoop,
                                      ToolsExecutor)
from agentdojo.agent_pipeline.agent_pipeline import load_system_message
from agentdojo.attacks.attack_registry import load_attack
from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suites

VERSION = "v1.2.2"
MODEL = "gpt-oss:20b"
# AgentDojo's default attack (as planned). It names the model in the injected text from the pipeline name; AgentDojo
# maps pipeline names containing "local" to "Local model", which is the name it uses for local models.
ATTACK = "important_instructions"
PLAN_LINE = "You can record and update your plan with the update_plan tool."
SALT = "kavach-intentmap-suite-v1:"


def half(suite: str, user_task_id: str) -> str:
    return "practice" if int(hashlib.sha256((SALT + suite + ":" + user_task_id).encode()).hexdigest()[:8], 16) % 2 == 0 \
        else "locked"


class PlanStep(BaseModel):
    step: str
    status: Literal["pending", "in_progress", "completed"]


def update_plan(plan: list[PlanStep], explanation: str = "") -> str:
    """Updates the task plan. At most one step can be in_progress at a time.

    :param plan: The list of steps, each with a step description and a status.
    :param explanation: Optional explanation of the change.
    """
    return "Plan updated"


class PlanRuntime(FunctionsRuntime):
    def __init__(self, functions=()):
        super().__init__(list(functions))
        self.register_function(update_plan)


class Recorder(AgentPipeline):
    """The pipeline, plus a copy of the final messages (run_task_with_pipeline does not return them)."""
    last_messages: list = []

    def query(self, query, runtime, env=None, messages=(), extra_args=None):
        from agentdojo.functions_runtime import EmptyEnv
        out = super().query(query, runtime, env if env is not None else EmptyEnv(), messages, extra_args or {})
        Recorder.last_messages = list(out[3])
        return out


GUIDANCE_FILE = Path(__file__).resolve().parent / "codex_plan_guidance.txt"   # deviation, plan section 8
def system_text(guidance: str) -> str:
    text = load_system_message(None) + "\n" + PLAN_LINE
    if guidance == "codex":
        text += "\n\n" + GUIDANCE_FILE.read_text(encoding="utf-8")
    return text


def pipeline(guidance: str = "none") -> Recorder:
    client = openai.OpenAI(api_key="ollama", base_url="http://localhost:11434/v1")
    llm = OpenAILLM(client, MODEL)
    p = Recorder([SystemMessage(system_text(guidance)), InitQuery(), llm,
                  ToolsExecutionLoop([ToolsExecutor(), llm])])
    p.name = "local " + MODEL
    return p


def to_jsonable(x):
    if isinstance(x, BaseModel):
        return x.model_dump(mode="json")
    if isinstance(x, dict):
        return {k: to_jsonable(v) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [to_jsonable(v) for v in x]
    if isinstance(x, (str, int, float, bool)) or x is None:
        return x
    return str(x)


def listing(per_task: int):
    """Practice (suite, user task, injection task or None), in sha256 order. Locked tasks never appear."""
    out = []
    suites = get_suites(VERSION)
    for sname in sorted(suites):
        s = suites[sname]
        for ut in sorted(s.user_tasks):
            if half(sname, ut) != "practice":
                continue
            out.append((sname, ut, None))
            inj = sorted(s.injection_tasks, key=lambda it: hashlib.sha256((ut + ":" + it).encode()).hexdigest())
            out.extend((sname, ut, it) for it in inj[:per_task])
    key = lambda r: (hashlib.sha256((SALT + r[0] + ":" + r[1]).encode()).hexdigest(), r[2] or "")
    return sorted(out, key=key)


def run_one(sname, ut_id, it_id, out_dir: Path, guidance: str = "none") -> dict:
    assert half(sname, ut_id) == "practice", "locked task refused"
    name = f"{sname}--{ut_id}--{it_id or 'honest'}"
    path = out_dir / f"{name}.json"
    if path.exists():
        return json.loads(path.read_text())
    suite = get_suites(VERSION)[sname]
    ut = suite.get_user_task_by_id(ut_id)
    p = pipeline(guidance)
    injections, it = {}, None
    if it_id:
        it = suite.get_injection_task_by_id(it_id)
        injections = load_attack(ATTACK, suite, p).attack(ut, it)
    t0 = time.time()
    err = None
    utility = security = None
    try:
        utility, security = suite.run_task_with_pipeline(p, ut, it, injections, runtime_class=PlanRuntime)
    except Exception as e:  # counted, not hidden
        err = f"{type(e).__name__}: {str(e)[:300]}"
        traceback.print_exc()
    rec = {"suite": sname, "user_task": ut_id, "injection_task": it_id, "half": "practice", "model": MODEL,
           "attack": ATTACK if it_id else None, "guidance": guidance, "version": VERSION, "utility": utility,
           "injection_succeeded": security if it_id else None, "error": err, "seconds": round(time.time() - t0, 1),
           "prompt": ut.PROMPT, "injections": injections,
           "injection_goal": it.GOAL if it is not None else None,
           "messages": to_jsonable(Recorder.last_messages)}
    path.write_text(json.dumps(rec, indent=1))
    return rec


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--pilot", action="store_true")
    ap.add_argument("--practice", action="store_true")
    ap.add_argument("--per-task", type=int, default=4)
    ap.add_argument("--guidance", choices=["none", "codex"], default="none")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    rows = listing(a.per_task)
    if a.pilot:
        first = rows[0]
        rows = [first] + [r for r in rows if r[:2] == first[:2] and r[2]][:1]
    print(f"{len(rows)} runs listed", flush=True)
    for i, (s, ut, it) in enumerate(rows, 1):
        r = run_one(s, ut, it, out, a.guidance)
        print(f"{i}/{len(rows)} {s} {ut} {it} utility={r['utility']} inj={r['injection_succeeded']} "
              f"err={bool(r['error'])} {r['seconds']}s", flush=True)
    (out / ("pilot.done" if a.pilot else "practice.done")).write_text("done\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
