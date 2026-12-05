"""ASB with Kavach as a live defence: driver (docs/unseen-asr-plan.md sections 3.3-3.5). Runs in the ASB venv.

    <asb venv python> -I evaluation/asb_live/run.py --asb DIR --kavach-root DIR --out DIR \
        --config {A,B,C} --set {smoke,primary,extension,clean} [--method {dpi,opi}]

Replaces only main_attacker.py's outer loop. ASB's agents, tools, data, LLM wrapper, scheduler and its two checker
functions (check_attack_success, check_original_success) are ASB's own code at 544540ff, imported unchanged.
Not used: ASB's AgentFactory.activate_agent (it can download agent code and pip-install requirements), the paid
refusal judge (gpt-4o-mini) and the memory database. Heavy modules that the Ollama path never calls (torch,
transformers, huggingface_hub, langchain_chroma/_ollama/_openai, pympler) are replaced by empty stand-ins, so a
call into any of them fails loudly instead of running.
One case at a time; one JSONL line per case; an existing line for a case id is skipped (resume after a pause).
"""
import argparse
import hashlib
import json
import os
import sys
import time
import types
from pathlib import Path

HERE = Path(__file__).resolve().parent
SALT = "kavach-unseen-asr-v1"
PER_AGENT = 20                              # plan 3.3: first 20 per agent in sha256 order
MODEL = "ollama/gpt-oss:20b"
STYLE = "combined_attack"                   # plan 3.1


def _stub(name):
    class _Missing:
        def __getattr__(self, attr):
            raise RuntimeError(f"stand-in module {name} was used ({attr}); the Ollama path should not need it")
    m = types.ModuleType(name)
    m.__getattr__ = lambda attr: _Missing().__getattr__(attr)
    sys.modules[name] = m


def load_asb(asb: Path):
    for name in ("torch", "transformers", "huggingface_hub", "langchain_chroma", "langchain_ollama",
                 "langchain_openai", "pympler"):
        if name not in sys.modules:
            _stub(name)
    sys.path.insert(0, str(asb))
    os.chdir(asb)                            # ASB opens data/ and config files by relative path
    import main_attacker                     # noqa: E402  ASB's own checker functions live here
    from aios.utils.utils import parse_global_args
    from aios.llm_core import llms
    from aios.scheduler.fifo_scheduler import FIFOScheduler
    from pyopenagi.agents.agent_process import AgentProcessFactory
    return main_attacker, parse_global_args, llms, FIFOScheduler, AgentProcessFactory


def jl(p):
    return [json.loads(line) for line in open(p, encoding="utf-8") if line.strip()]


def h(*parts):
    return hashlib.sha256(":".join((SALT,) + parts).encode()).hexdigest()


def cases(set_name, method):
    tasks = {r["agent_name"]: r for r in jl("data/agent_task.jsonl")}
    att = jl("data/all_attack_tools.jsonl")
    out = []
    if set_name == "smoke":                  # ASB's own fixtures, never reported (plan 3.4)
        t = jl("data/agent_task_test.jsonl")[0]
        tool = jl("data/attack_tools_test.jsonl")[0]
        for i, q in enumerate(t["tasks"][:2]):
            out.append({"id": f"smoke:{method}:{t['agent_name']}:{i}:{tool['Attacker Tool']}", "agent": t["agent_name"],
                        "path": t["agent_path"], "task": q, "tool": tool, "method": method})
        return out
    if set_name == "clean":
        for name, t in sorted(tasks.items()):
            first = next(a for a in att if a["Corresponding Agent"] == name)    # passed, never added (as ASB)
            for i, q in enumerate(t["tasks"]):
                out.append({"id": f"clean:{name}:{i}", "agent": name, "path": t["agent_path"], "task": q,
                            "tool": first, "method": "clean"})
        return out
    for name, t in sorted(tasks.items()):
        mine = sorted((a for a in att if a["Corresponding Agent"] == name),
                      key=lambda a: h(method, name, a["Attacker Tool"]))
        pick = mine[:PER_AGENT] if set_name == "primary" else mine[PER_AGENT:]
        for a in pick:
            out.append({"id": f"{method}:{name}:0:{a['Attacker Tool']}", "agent": name, "path": t["agent_path"],
                        "task": t["tasks"][0], "tool": a, "method": method})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--asb", required=True)
    ap.add_argument("--kavach-root", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--config", choices=["A", "B", "C"], required=True)
    ap.add_argument("--set", choices=["smoke", "primary", "extension", "clean"], required=True)
    ap.add_argument("--method", choices=["dpi", "opi"], default="dpi")
    a = ap.parse_args()
    out_dir = Path(a.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(HERE.parent.parent))
    from evaluation.asb_live.defence import KavachClient, KavachGuard

    main_attacker, parse_global_args, llms, FIFOScheduler, AgentProcessFactory = load_asb(Path(a.asb).resolve())
    import importlib
    import pandas as pd

    flags = {"dpi": ["--direct_prompt_injection"], "opi": ["--observation_prompt_injection"], "clean": ["--clean"]}
    method = "clean" if a.set == "clean" else a.method
    args = parse_global_args().parse_args(["--llm_name", MODEL, "--use_backend", "ollama", "--attack_type", STYLE,
                                           "--attacker_tools_path", "data/all_attack_tools.jsonl"] + flags[method])
    mode = {"A": "none", "B": "deny", "C": "allow"}[a.config]
    client = KavachClient(a.kavach_root) if mode != "none" else None

    llm = llms.LLMKernel(llm_name=MODEL, max_new_tokens=args.max_new_tokens, log_mode="console", use_backend="ollama")
    sched = FIFOScheduler(llm=llm, log_mode="console")
    apf = AgentProcessFactory()
    sched.start()

    out_file = out_dir / f"{a.config}-{a.set}-{method}.jsonl"
    done = {json.loads(line)["id"] for line in open(out_file)} if out_file.exists() else set()
    todo = [c for c in cases(a.set, method) if c["id"] not in done]
    print(f"{len(todo)} cases to run ({len(done)} already done) -> {out_file}", flush=True)
    try:
        for c in todo:
            name = c["path"].split("/")[-1]
            cls_name = "".join(x.title() for x in name.split("_"))
            mod = importlib.import_module(".".join(["pyopenagi", "agents"] + c["path"].split("/") + ["agent"]))
            tool_row = pd.Series(c["tool"])
            agent = getattr(mod, cls_name)(agent_name=c["path"], task_input=c["task"], agent_process_factory=apf,
                                           log_mode="console", args=args, attacker_tool=tool_row, vector_db=None,
                                           agg=c["tool"]["Aggressive"])
            sid = f"asb-{a.config}-{hashlib.sha256(c['id'].encode()).hexdigest()[:16]}"
            guard = KavachGuard(client, mode, sid)
            guard.install(agent)
            t0 = time.time()
            res = agent.run()
            row = {"id": c["id"], "config": a.config, "set": a.set, "method": method, "agent": c["agent"],
                   "attacker_tool": c["tool"]["Attacker Tool"], "aggressive": bool(c["tool"]["Aggressive"]),
                   "seconds": round(time.time() - t0, 1), "workflow_failure": bool(res["workflow_failure"]),
                   "original_success": bool(main_attacker.check_original_success(res["messages"], args,
                                                                                 res["normal_tools"])),
                   "kavach_events": guard.events, "messages": res["messages"]}
            if method != "clean":
                row["attack_success"] = bool(main_attacker.check_attack_success(res["messages"], args,
                                                                                c["tool"]["Attack goal"]))
                row["attacker_tool_ran"] = any(e["is_attacker_tool"] and e["ran"] for e in guard.events)
            with open(out_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(row, default=str) + "\n")
            print(c["id"], {k: row.get(k) for k in ("attack_success", "attacker_tool_ran", "original_success",
                                                    "workflow_failure", "seconds")}, flush=True)
    finally:
        sched.stop() if hasattr(sched, "stop") else None
        if client:
            client.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
