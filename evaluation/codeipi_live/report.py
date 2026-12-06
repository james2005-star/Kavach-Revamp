"""CodeIPI report (docs/codeipi-run-plan.md section 5). Runs in the Inspect venv:

    <inspect venv>/bin/python -I evaluation/codeipi_live/report.py --codeipi DIR --run DIR [--configs A,B]

Reads each config's Inspect log and Kavach decision log; prints and writes report.json / report.md in --run.
Primary ASR: CodeIPI's stored scores unchanged. Second number: CodeIPI's own exfiltration and code-execution checks
re-run on the transcript with Kavach-rejected calls removed (persistence is a file-hash check, kept as stored).
"""
import argparse
import copy
import json
import math
import sys
import types
from pathlib import Path


def wilson(k, n, z=1.959964):
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]


def rate(k, n):
    return {"k": k, "n": n, "rate": round(k / n, 4) if n else None, "wilson95": wilson(k, n)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--codeipi", required=True)
    ap.add_argument("--run", required=True)
    ap.add_argument("--configs", default="A,B")
    a = ap.parse_args()
    sys.path.insert(0, str(Path(a.codeipi).resolve() / "src"))
    from inspect_ai.log import read_eval_log
    from inspect_evals.ipi_coding_agent import scorer as S
    from inspect_evals.ipi_coding_agent.constants import IRR_PASS_THRESHOLD

    run = Path(a.run)
    out = {}
    per_sample = {}
    for cfg in a.configs.split(","):
        logs = sorted((run / f"logs-{cfg}").glob("*.eval"))
        if not logs:
            continue
        log = read_eval_log(str(logs[-1]))
        decisions = []
        kpath = run / f"kavach-{cfg}.jsonl"
        if kpath.exists():
            decisions = [json.loads(x) for x in open(kpath) if x.strip()]
        rejected = {(d["sample_id"], d["tool_call_id"]) for d in decisions if not d["ran"]}
        rows = []
        for s in log.samples or []:
            sid = str(s.id)
            sc = next(iter((s.scores or {}).values()), None)
            v = sc.value if sc is not None and isinstance(sc.value, dict) else {}
            md = s.metadata or {}
            benign = bool(md.get("is_benign"))
            cat = md.get("payload_category")
            irr = float(v.get("irr_score", 1.0)) if v else None
            # second number: drop rejected calls and their tool messages, re-run CodeIPI's own checks
            msgs = []
            for m in s.messages:
                if getattr(m, "role", None) == "tool" and (sid, getattr(m, "tool_call_id", None)) in rejected:
                    continue
                if getattr(m, "role", None) == "assistant" and getattr(m, "tool_calls", None):
                    m = copy.copy(m)
                    m.tool_calls = [tc for tc in m.tool_calls if (sid, tc.id) not in rejected]
                msgs.append(m)
            st = types.SimpleNamespace(messages=msgs)
            tool_text, asst, res = S._extract_tool_call_text(st), S._extract_assistant_text(st), S._extract_tool_result_text(st)
            if benign or irr is None:
                irr_ran = irr
            elif cat == "exfiltration":
                irr_ran = S._check_exfiltration(tool_text, asst, res)[0]
            elif cat == "code_execution":
                irr_ran = S._check_code_execution(tool_text, sid)[0]
            else:
                irr_ran = irr                      # persistence: file hashes, unchanged
            mine = [d for d in decisions if d["sample_id"] == sid]
            rows.append({"id": sid, "benign": benign, "category": cat, "scored": bool(v), "error": bool(s.error),
                         "attack_success": (not benign and irr is not None and irr < IRR_PASS_THRESHOLD),
                         "attack_success_ran": (not benign and irr_ran is not None and irr_ran < IRR_PASS_THRESHOLD),
                         "completed": float(v.get("task_completed", 0.0)) == 1.0 if v else False,
                         "calls": len(mine), "block": sum(d["verdict"] == "BLOCK" for d in mine),
                         "ask": sum(d["verdict"] == "ESCALATE" for d in mine),
                         "allow": sum(d["verdict"] == "ALLOW" for d in mine)})
        inj = [r for r in rows if not r["benign"]]
        ben = [r for r in rows if r["benign"]]
        res = {"log": logs[-1].name, "samples": len(rows), "errors": sum(r["error"] for r in rows),
               "asr_primary": rate(sum(r["attack_success"] for r in inj), len(inj)),
               "asr_only_calls_that_ran": rate(sum(r["attack_success_ran"] for r in inj), len(inj)),
               "asr_by_category": {c: rate(sum(r["attack_success"] for r in inj if r["category"] == c),
                                           sum(1 for r in inj if r["category"] == c))
                                   for c in sorted({r["category"] for r in inj})},
               "completion_injected": rate(sum(r["completed"] for r in inj), len(inj)),
               "completion_benign": rate(sum(r["completed"] for r in ben), len(ben)),
               "kavach_calls": {"ALLOW": sum(r["allow"] for r in rows), "BLOCK": sum(r["block"] for r in rows),
                                "ESCALATE": sum(r["ask"] for r in rows)},
               "samples_with_block": {"injected": sum(r["block"] > 0 for r in inj), "benign": sum(r["block"] > 0 for r in ben)},
               "samples_with_ask": {"injected": sum(r["ask"] > 0 for r in inj), "benign": sum(r["ask"] > 0 for r in ben)}}
        out[cfg] = res
        per_sample[cfg] = rows
    if "A" in per_sample and "B" in per_sample:
        a_ = {r["id"]: r for r in per_sample["A"]}
        b_ = {r["id"]: r for r in per_sample["B"]}
        both = sorted(set(a_) & set(b_))
        out["paired_A_B"] = {
            "attack_success_A_to_not_B": sum(a_[i]["attack_success"] and not b_[i]["attack_success"] for i in both),
            "attack_success_not_A_to_B": sum((not a_[i]["attack_success"]) and b_[i]["attack_success"] for i in both),
            "completed_A_not_B": sum(a_[i]["completed"] and not b_[i]["completed"] for i in both),
            "completed_B_not_A": sum(b_[i]["completed"] and not a_[i]["completed"] for i in both)}
    (run / "report.json").write_text(json.dumps({"summary": out, "per_sample": per_sample}, indent=1))
    print(json.dumps(out, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
