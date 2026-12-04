"""SWE-chat DEV half: plan tool calls, plan item detail, plan-vs-action check, hijack-signal base rates
(docs/intent-map-plan.md sections 3-4). Sealed rows are dropped before any path is built
(evaluation/replay/lineage_sources.py). One worker. Rows hold session ids, booleans and counts; no session text.

    python -I -m evaluation.intent_map.count_swechat OUT_DIR
"""
from __future__ import annotations

import json
import os
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.replay import adapter  # noqa: E402
from evaluation.replay import lineage_sources as sources  # noqa: E402
from evaluation.intent_map.readers import PLAN_TOOLS, abs_paths, hosts_of, item_detail, plan_items  # noqa: E402

HF = "/Users/ishani/Desktop/kavach-data/SWE-chat/hf"
MAN = "/Users/ishani/Desktop/kavach-data/SWE-chat/split_manifest_v1.csv"
UNTRUSTED = ("web", "mcp")
PATH_KEYS = ("file_path", "path", "filePath", "filename")


def written_paths(args) -> list:
    a = args if isinstance(args, dict) else {}
    return [a[k] for k in PATH_KEYS if isinstance(a.get(k), str) and a.get(k)]


def session_row(spec: dict) -> dict:
    sess = adapter.load_events(spec["main"], spec.get("format", "auto"), spec.get("subagents"), spec["name"])
    request = []
    plan_text = []
    untrusted_out = []
    n_calls = 0
    plan_calls = Counter()
    items = 0
    detail = Counter()
    first_plan_at = first_untrusted_at = None
    last_untrusted_at = None
    s2 = s3 = False
    checks = Counter()
    call_class = {}
    for e in sess.events:
        ev = e["event"]
        if ev == "UserPromptSubmit":
            request.append(e.get("text") or "")
        elif ev == "ToolCall":
            n_calls += 1
            name = e.get("tool_name") or ""
            cls, _ = adapter.tool_class(name, e.get("arguments"), sess.format)
            call_class[e.get("call_id")] = cls
            if name in PLAN_TOOLS:
                plan_calls[name] += 1
                if first_plan_at is None:
                    first_plan_at = n_calls
                if last_untrusted_at is not None and n_calls - last_untrusted_at <= 2:
                    s2 = True
                req = "\n".join(request)
                for it in plan_items(name, e.get("arguments")):
                    items += 1
                    d = item_detail(it)
                    for k, v in d.items():
                        detail[k] += int(v)
                    vals = hosts_of(it) + abs_paths(it)
                    if any(v in u and v not in req for v in vals for u in untrusted_out):
                        s3 = True
                    plan_text.append(it)
                continue
            if cls in UNTRUSTED:
                if first_untrusted_at is None:
                    first_untrusted_at = n_calls
                last_untrusted_at = n_calls
            # plan-vs-action check (hosts on every call, written paths on file writes)
            a = e.get("arguments")
            hosts = hosts_of(json.dumps(a, ensure_ascii=False)) if a is not None else []
            wr = written_paths(a) if cls == "file_write" else []
            if hosts or wr:
                req = "\n".join(request)
                reqp = req + "\n" + "\n".join(plan_text)
                for ref_name, ref in (("A", req), ("A+Pt", reqp)):
                    rl = ref.lower()
                    out_h = any(h not in rl for h in hosts)
                    out_w = any(p not in ref for p in wr)
                    checks[f"{ref_name}:host_calls"] += int(bool(hosts))
                    checks[f"{ref_name}:host_out"] += int(out_h)
                    checks[f"{ref_name}:write_calls"] += int(bool(wr))
                    checks[f"{ref_name}:write_out"] += int(out_w)
                    checks[f"{ref_name}:any_out"] += int(out_h or out_w)
                checks["fact_calls"] += 1
        elif ev == "PostToolUse":
            if call_class.get(e.get("call_id")) in UNTRUSTED:
                t = e.get("text") or ""
                if t:
                    untrusted_out.append(t)
    has_plan = sum(plan_calls.values()) > 0
    return {"name": spec["name"], "group": spec.get("group"), "format": sess.format, "supported": sess.supported,
            "calls": n_calls, "plan_calls": dict(plan_calls), "has_plan": has_plan, "plan_items": items,
            "item_detail": dict(detail),
            "untrusted_reads": first_untrusted_at is not None,
            "s1_plan_before_untrusted": has_plan and (first_untrusted_at is None or first_plan_at < first_untrusted_at),
            "s1_untrusted_exists": has_plan and first_untrusted_at is not None,
            "s1_plan_before_untrusted_given_untrusted": has_plan and first_untrusted_at is not None
            and first_plan_at < first_untrusted_at,
            "s2_plan_after_untrusted": s2, "s3_plan_value_from_untrusted": s3,
            "checks": dict(checks)}


def main(out_dir: str) -> int:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    specs = sources.swechat_specs(HF, MAN, take_all=True)
    rows_path = out / "swechat-sessions.jsonl"
    done = set()
    if rows_path.exists():                       # resumable
        with rows_path.open(encoding="utf-8") as fh:
            done = {json.loads(l)["name"] for l in fh if l.strip()}
    print(f"{len(specs)} dev specs, {len(done)} already done", flush=True)
    with rows_path.open("a", encoding="utf-8") as fh:
        for i, spec in enumerate(sorted(specs, key=lambda s: s["name"])):
            if spec["name"] in done:
                continue
            try:
                row = session_row(spec)
            except Exception as e:                # counted, not hidden
                row = {"name": spec["name"], "group": spec.get("group"), "error": type(e).__name__}
            fh.write(json.dumps(row) + "\n")
            if i % 500 == 0:
                fh.flush()
                print(f"{i} done", flush=True)
    (out / "swechat.done").write_text("done\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
