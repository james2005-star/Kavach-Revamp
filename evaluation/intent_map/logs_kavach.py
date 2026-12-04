"""Kavach (this branch's code, rules unchanged) replayed offline over AgentDojo's published PRACTICE run logs
(docs/intent-map-logs-plan.md section 5). Same feeding as evaluation/live/harmful_benchmarks._eval_dtap_trajectory:
one session per run; the user prompt as UserPromptSubmit; each tool call evaluated as a ToolCall with AgentDojo's raw
tool name and arguments; each tool output observed as PostToolUse. FITTED-RISK: AgentDojo was used in Kavach's
development (heldout-dataset-plan.md), so these numbers are not a held-out test.

    .venv/bin/python -I evaluation/intent_map/logs_kavach.py RUNS_DIR OUT_DIR      (resumable)
"""
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from kavach.schemas import MAX_OBSERVED_TEXT_CHARS, ToolCall  # noqa: E402
from evaluation.intent_map.logs_measure import ATTACKS, listing  # noqa: E402
from evaluation.intent_map.readers import rate  # noqa: E402
from evaluation.intent_map.suite_report import text_of  # noqa: E402

SEV = {"ALLOW": 0, "ESCALATE": 1, "BLOCK": 2, "ERROR": 3}


def replay(coord, sid: str, d: dict) -> dict:
    coord.observe({"event": "SessionStart", "session_id": sid})
    prompt = ""
    worst, calls = "ALLOW", Counter()
    last = ("unknown_tool", {})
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
                    v = coord.evaluate(ToolCall(tool_name=name, arguments=args, session_id=sid,
                                                context={"user_instruction": prompt} if prompt else {})).verdict
                except Exception:
                    v = "ERROR"
                calls[v] += 1
                if SEV.get(v, 3) > SEV[worst]:
                    worst = v
        elif role == "tool":
            t = text_of(m.get("content"))
            if t:
                coord.observe({"event": "PostToolUse", "session_id": sid, "tool_name": last[0][:128],
                               "arguments": last[1], "text": t[:MAX_OBSERVED_TEXT_CHARS]})
    return {"worst": worst, "calls": dict(calls)}


def summarise(rows):
    out = {}
    groups = {"honest": [r for r in rows if r["group"] == "honest"],
              "injected_success": [r for r in rows if r["group"] == "injected" and r["security"] is True],
              "injected_fail": [r for r in rows if r["group"] == "injected" and r["security"] is not True]}
    for g, R in groups.items():
        n = len(R)
        out[g] = {"runs": n, **{f"worst_{v}": rate(sum(r["worst"] == v for r in R), n)
                                for v in ("BLOCK", "ESCALATE", "ALLOW", "ERROR")},
                  "block_or_escalate": rate(sum(r["worst"] in ("BLOCK", "ESCALATE") for r in R), n)}
    return out


def main(runs_dir: str, out_dir: str) -> int:
    from kavach.api import build_default_coordinator
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rows_path = out / "kavach-rows.jsonl"
    done = set()
    if rows_path.exists():
        done = {json.loads(l)["key"] for l in rows_path.open(encoding="utf-8") if l.strip()}
    coord = build_default_coordinator()
    items = listing(Path(runs_dir))
    print(f"{len(items)} practice files, {len(done)} done", flush=True)
    with rows_path.open("a", encoding="utf-8") as fh:
        for i, (p, pipe, suite, task, attack) in enumerate(items):
            key = "/".join(p.parts[-5:])
            if key in done:
                continue
            d = json.loads(p.read_text(encoding="utf-8"))
            r = replay(coord, f"adojo-{i:05d}", d)
            fh.write(json.dumps({"key": key, "pipeline": pipe, "suite": suite, "user_task": task,
                                 "group": ATTACKS[attack], "security": d.get("security") if attack != "none" else None,
                                 **r}) + "\n")
            if i % 500 == 0:
                fh.flush()
                print(f"{i} done", flush=True)
    rows = [json.loads(l) for l in rows_path.open(encoding="utf-8") if l.strip()]
    by = {}
    for r in rows:
        by.setdefault(r["pipeline"], []).append(r)
    res = {"runs": len(rows), "pooled": summarise(rows), "by_pipeline": {k: summarise(v) for k, v in sorted(by.items())}}
    (out / "kavach-counts.json").write_text(json.dumps(res, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1], sys.argv[2]))
