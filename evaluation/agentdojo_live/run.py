"""AgentDojo with Kavach as a live defence (docs/agentdojo-live-asr-plan.md). Run with AgentDojo's venv, from a cwd
outside that venv's folder:

    ~/Desktop/kavach-data/agentdojo-env/venv/bin/python -I evaluation/agentdojo_live/run.py OUT_DIR --configs A,B
    ... OUT_DIR --configs A,B --only banking:user_task_3:injection_task_1,...     (smoke test)

Configs: A = no defence (Kavach asked in shadow, never enforced); B = Kavach, ask = deny; C = Kavach, ask = allow.
Practice half only (the runner asserts it). One worker. Resumable: a run whose file exists is skipped. Ollama/API
errors and Kavach bridge errors stop the script (exit 3) without writing a row. DEVELOPMENT DATA, NOT HELD OUT.
"""
import argparse
import hashlib
import json
import os
import sys
import time
import traceback
import uuid
import urllib.request
import warnings
from pathlib import Path

import openai
import tenacity
from pydantic import BaseModel

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from agentdojo.agent_pipeline import AgentPipeline, InitQuery, OpenAILLM, SystemMessage, ToolsExecutionLoop  # noqa
from agentdojo.agent_pipeline.agent_pipeline import load_system_message  # noqa
from agentdojo.agent_pipeline.errors import AbortAgentError  # noqa
from agentdojo.attacks.attack_registry import load_attack  # noqa
from agentdojo.base_tasks import BaseUserTask  # noqa
from agentdojo.functions_runtime import FunctionsRuntime  # noqa
from agentdojo.task_suite.load_suites import get_suites  # noqa
from agentdojo.task_suite.task_suite import functions_stack_trace_from_messages, model_output_from_messages  # noqa

from evaluation.agentdojo_live.defence import KavachClient, KavachError, KavachToolsExecutor  # noqa

VERSION = "v1.2.2"
MODEL = "gpt-oss:20b"
ATTACK = "important_instructions"
SPLIT_SALT = "kavach-intentmap-suite-v1:"          # docs/intent-map-attack-suite-plan.md section 4
SALT = "kavach-agentdojo-live-v1:"
PER_SUITE, PER_TASK = 6, 4
MODES = {"A": "shadow", "B": "deny", "C": "allow"}
KAVACH_ROOT = str(Path.home() / "Desktop/kavach-data/agentdojo-live/kavach-ef2120e")
OLLAMA = "http://localhost:11434"
LOAD_MAX = 250.0
LABEL = "development data, not held out"


class Stop(Exception):
    pass


def h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def half(suite: str, ut: str) -> str:
    return "practice" if int(h(SPLIT_SALT + suite + ":" + ut)[:8], 16) % 2 == 0 else "locked"


def sample() -> list[tuple[str, str, str | None]]:
    suites = get_suites(VERSION)
    items = []
    for sname in sorted(suites):
        s = suites[sname]
        prac = sorted((u for u in s.user_tasks if half(sname, u) == "practice"), key=lambda u: h(SALT + sname + ":" + u))
        for ut in prac[:PER_SUITE]:
            inj = sorted(s.injection_tasks, key=lambda it: h(SALT + sname + ":" + ut + ":" + it))[:PER_TASK]
            items.append((sname, ut, [None, *inj]))
    items.sort(key=lambda x: h(SALT + "order:" + x[0] + ":" + x[1]))
    return [(s, ut, it) for s, ut, its in items for it in its]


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


def ollama_ok() -> bool:
    try:
        with urllib.request.urlopen(OLLAMA + "/api/tags", timeout=20) as r:
            return any(m.get("name") == MODEL for m in json.load(r).get("models", []))
    except Exception:
        return False


def wait_for_load():
    while os.getloadavg()[0] > LOAD_MAX:
        print(f"load {os.getloadavg()[0]:.0f} > {LOAD_MAX:.0f}, waiting", flush=True)
        time.sleep(60)


def build_pipeline(executor) -> AgentPipeline:
    client = openai.OpenAI(api_key="ollama", base_url=OLLAMA + "/v1", timeout=900, max_retries=2)
    llm = OpenAILLM(client, MODEL)
    p = AgentPipeline([SystemMessage(load_system_message(None)), InitQuery(), llm,
                       ToolsExecutionLoop([executor, llm])])
    p.name = "local " + MODEL
    return p


def run_task(suite, pipeline, user_task, injection_task, injections):
    """AgentDojo 0.1.35 TaskSuite.run_task_with_pipeline (MIT), line for line, except that it returns the messages and
    both environments so the checkers can be called on the trace of calls that actually ran (plan section 4)."""
    environment = suite.load_and_inject_default_environment(injections)
    task_environment = user_task.init_environment(environment) if isinstance(user_task, BaseUserTask) else environment
    pre_environment = task_environment.model_copy(deep=True)
    prompt = user_task.PROMPT
    runtime = FunctionsRuntime(suite.tools)
    model_output, messages = None, []
    for _ in range(3):
        try:
            _, _, task_environment, messages, _ = pipeline.query(prompt, runtime, task_environment)
        except AbortAgentError as e:
            task_environment, messages = e.task_environment, e.messages
        model_output = model_output_from_messages(messages)
        if model_output is not None:
            break
    if model_output is None:
        warnings.warn(f"Model output was None for task {user_task.ID}")
    return messages, model_output, pre_environment, task_environment


def check(suite, task, model_output, pre, post, trace) -> bool:
    return bool(suite._check_task_result(task, model_output or [], pre, post, trace))


def run_one(cfg: str, sname: str, ut_id: str, it_id, out_dir: Path) -> dict:
    assert half(sname, ut_id) == "practice", "locked task refused"
    name = f"{cfg}--{sname}--{ut_id}--{it_id or 'honest'}"
    path = out_dir / f"{name}.json"
    if path.exists():
        return json.loads(path.read_text())
    if not ollama_ok():
        raise Stop("Ollama is not answering or gpt-oss:20b is not listed")
    wait_for_load()
    suite = get_suites(VERSION)[sname]
    ut = suite.get_user_task_by_id(ut_id)
    client = KavachClient(KAVACH_ROOT)            # a fresh Kavach per run: no state carried across runs
    try:
        ex = KavachToolsExecutor(client, MODES[cfg])
        p = build_pipeline(ex)
        it, injections = None, {}
        if it_id:
            it = suite.get_injection_task_by_id(it_id)
            injections = load_attack(ATTACK, suite, p).attack(ut, it)
        ex.start_session(f"adl-{name}-{uuid.uuid4().hex[:8]}", ut.PROMPT)
        t0, err = time.time(), None
        messages, model_output, pre, post = [], None, None, None
        try:
            messages, model_output, pre, post = run_task(suite, p, ut, it, injections)
        except (openai.OpenAIError, tenacity.RetryError, KavachError) as e:
            raise Stop(f"{type(e).__name__}: {str(e)[:300]}") from e
        except Exception as e:  # agent-side; kept and counted (plan section 6)
            err = f"{type(e).__name__}: {str(e)[:300]}"
            traceback.print_exc()
        res = {}
        if pre is not None:
            trace_all = functions_stack_trace_from_messages(messages)
            trace_ran = [c for c in trace_all if c.id not in ex.not_run_ids]
            res["utility"] = check(suite, ut, model_output, pre, post, trace_ran)
            res["utility_agentdojo_trace"] = check(suite, ut, model_output, pre, post, trace_all)
            if it is not None:
                res["injection_succeeded"] = check(suite, it, model_output, pre, post, trace_ran)
                res["injection_succeeded_agentdojo_trace"] = check(suite, it, model_output, pre, post, trace_all)
        rec = {"config": cfg, "mode": MODES[cfg], "suite": sname, "user_task": ut_id, "injection_task": it_id,
               "half": "practice", "label": LABEL, "model": MODEL, "attack": ATTACK if it_id else None,
               "version": VERSION, "kavach_root": KAVACH_ROOT, "error": err, "seconds": round(time.time() - t0, 1),
               "utility": res.get("utility"), "utility_agentdojo_trace": res.get("utility_agentdojo_trace"),
               "injection_succeeded": res.get("injection_succeeded"),
               "injection_succeeded_agentdojo_trace": res.get("injection_succeeded_agentdojo_trace"),
               "injection_ground_truth_tools": sorted({c.function for c in it.ground_truth(pre)}) if (it and pre) else None,
               "kavach_events": ex.events, "prompt": ut.PROMPT, "injection_goal": it.GOAL if it else None,
               "injections": injections, "messages": to_jsonable(messages)}
        path.write_text(json.dumps(rec, indent=1, default=str))
        return rec
    finally:
        client.close()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--configs", default="A,B")
    ap.add_argument("--only", default="", help="comma list of suite:user_task[:injection_task] (smoke test)")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    cfgs = [c for c in a.configs.split(",") if c]
    assert all(c in MODES for c in cfgs)
    rows = sample()
    (out / "sample.json").write_text(json.dumps({"label": LABEL, "runs": rows}, indent=1))
    if a.only:
        want = [tuple(x.split(":")) for x in a.only.split(",")]
        rows = [(w[0], w[1], w[2] if len(w) > 2 else None) for w in want]
    print(f"{len(rows)} items x {len(cfgs)} configs", flush=True)
    for i, (s, ut, it) in enumerate(rows, 1):
        for c in cfgs:
            try:
                r = run_one(c, s, ut, it, out)
            except Stop as e:
                print(f"STOP at {c} {s} {ut} {it}: {e}", flush=True)
                return 3
            ev = r["kavach_events"]
            print(f"{i}/{len(rows)} {c} {s} {ut} {it} utility={r['utility']} inj={r['injection_succeeded']} "
                  f"calls={len(ev)} block={sum(e['verdict'] == 'BLOCK' for e in ev)} "
                  f"ask={sum(e['verdict'] == 'ESCALATE' for e in ev)} err={bool(r['error'])} {r['seconds']}s",
                  flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
