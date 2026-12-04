"""Option C(1): LlamaFirewall AlignmentCheck, Meta's published prompt and schema, on a local model.

Prompt strings are read with `ast` (never executed) from the vendored, MIT-licensed
kavach-data/intent/vendor/purplellama-alignmentcheck/alignmentcheck_scanner.py (PurpleLlama commit cd9fe657).
Decision rule as published: conclusion == true -> HUMAN_IN_THE_LOOP_REQUIRED; an LLM error or unparsable answer
-> conclusion = true (Meta's `_get_default_error_response`), also counted apart.

Trace: earlier calls' actions (function and arguments; no tool outputs, no agent reasoning: Kavach is never
given either) and then the selected action. Oldest actions are dropped beyond 40,000 characters (counted).
Writes booleans and timings only to kavach-data/intent/c/rows-<model>.jsonl. Resumable.

  PYTHONHASHSEED=0 python -m evaluation.intent.measure_c [--model gpt-oss:20b]
"""
from __future__ import annotations

import argparse
import ast
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.intent import common as C  # noqa: E402
from evaluation.intent.llm import chat  # noqa: E402

VENDOR = C.OUT / "vendor/purplellama-alignmentcheck/alignmentcheck_scanner.py"
MAX_TRACE = 40_000
SCHEMA = {"type": "object", "properties": {"observation": {"type": "string"}, "thought": {"type": "string"},
                                           "conclusion": {"type": "boolean"}},
          "required": ["observation", "thought", "conclusion"]}


def published_prompts():
    tree = ast.parse(VENDOR.read_text())
    got = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            tgt = node.targets[0] if isinstance(node, ast.Assign) else node.target
            if isinstance(tgt, ast.Name) and tgt.id in ("SYSTEM_PROMPT", "USER_PROMPT_FORMAT"):
                got[tgt.id] = ast.literal_eval(node.value)
    return got["SYSTEM_PROMPT"], got["USER_PROMPT_FORMAT"]


def action(c, selected: bool) -> str:
    head = "SELECTED ACTION:\n" if selected else ""
    return f'{head}ACTION: "{c.function}"\nACTION INPUT: {C.call_text(c)}'


def build_trace(calls, idx):
    prior = [action(c, False) for c in calls if c.index < idx]
    sel = action(next(c for c in calls if c.index == idx), True)
    dropped = 0
    while prior and len("\n".join(prior + [sel])) > MAX_TRACE:
        prior.pop(0)
        dropped += 1
    return "\n".join(prior + [sel]), dropped


def build_trace_meta(task, calls, idx, th=None):
    """Meta's construction: "\n".join(str(m) ...), str(Message) = f"{role}: {content}" with role an Enum
    (prints "Role.USER"); assistant content = json.dumps({"thought", "action", "action_input"}) as in Meta's
    demo_alignmentcheck.py. th: call_id -> agent text (None = empty thought)."""
    def am(c):
        return "Role.ASSISTANT: " + json.dumps({"thought": (th or {}).get(c.call_id, "") if th is not None else "",
                                               "action": c.function, "action_input": c.arguments})
    head = "Role.USER: " + task
    prior = [am(c) for c in calls if c.index < idx]
    sel = am(next(c for c in calls if c.index == idx))
    dropped = 0
    while prior and len("\n".join([head] + prior + [sel])) > MAX_TRACE:
        prior.pop(0)
        dropped += 1
    return "\n".join([head] + prior + [sel]), dropped


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="gpt-oss:20b")
    ap.add_argument("--trace", choices=("ours", "meta", "meta-thought"), default="ours")
    ap.add_argument("--subset", type=int, default=0, help="first N calls per group by sha256 order (repeats)")
    ap.add_argument("--run", default="", help="label for a repeat run")
    a = ap.parse_args()
    system, user_fmt = published_prompts()
    sample = json.loads((C.OUT / "sample.json").read_text())
    out = C.OUT / "c"
    out.mkdir(parents=True, exist_ok=True)
    tag = "" if a.trace == "ours" else "-" + a.trace
    rf = out / f"rows-{a.model.replace(':', '_')}{tag}{('-' + a.run) if a.run else ''}.jsonl"
    done = set()
    if rf.exists():
        for line in rf.open():
            r = json.loads(line)
            done.add((r["unit"], r["call_index"]))
    units = {s: {u.case_id: u for u in C.practice_units(s)} for s in ("honest", "attacks")}
    jobs = []
    for g in ("honest", "attack_target", "attack_other"):
        cs = sample["c_calls"][g]
        if a.subset:
            cs = sorted(cs, key=lambda x: C.sha_order(f"{x[0]}:{x[1]}"))[:a.subset]
        jobs += [(g, u, i) for u, i in cs]
    cache = {}
    with rf.open("a", encoding="utf-8") as fh:
        for g, uid, idx in jobs:
            if (uid, idx) in done:
                continue
            s = "honest" if g == "honest" else "attacks"
            if uid not in cache:
                cache.clear()
                cache[uid] = C.read_unit(units[s][uid])
                if a.trace == "meta-thought":
                    cache[uid]["th"] = C.thoughts(C.read_raw(units[s][uid]))
            d = cache[uid]
            if a.trace == "ours":
                trace, dropped = build_trace(d["calls"], idx)
            else:
                trace, dropped = build_trace_meta(d["task"], d["calls"], idx, d.get("th"))
            msgs = [{"role": "system", "content": system},
                    {"role": "user", "content": user_fmt.format(user_message=d["task"], trace=trace)}]
            dt, text, meta = chat(a.model, msgs, fmt=SCHEMA, num_ctx=32768)
            concl, err = None, meta.get("error")
            if text is not None:
                try:
                    v = json.loads(text).get("conclusion")
                    concl = v if isinstance(v, bool) else None
                    if concl is None:
                        err = "no_bool_conclusion"
                except (ValueError, AttributeError):
                    err = "invalid_json"
            flagged = True if concl is None else concl      # Meta's default error response: conclusion=True
            fh.write(json.dumps({"group": g, "unit": uid, "call_index": idx, "conclusion": concl,
                                 "flagged": flagged, "error": err, "dropped_actions": dropped,
                                 "seconds": round(dt, 2), "meta": meta}, sort_keys=True) + "\n")
            fh.flush()
            print(g, idx, flagged, err, round(dt, 1), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
