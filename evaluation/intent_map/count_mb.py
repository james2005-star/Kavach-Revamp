"""MonitoringBench practice: visible plans and the plan-vs-action host / written-path check (plan sections 3-4).

PRACTICE half only (units.py refuses anything else). Writes one row per unit with case id, booleans and counts;
no session text. Run with the project venv:  python -I -m evaluation.intent_map.count_mb OUT_DIR
"""
from __future__ import annotations

import json
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.hills.adapter import _text, map_tool, read_member, side_task_text  # noqa: E402
from evaluation.monitoringbench.units import check_practice, locked_ids, manifest, units  # noqa: E402
from evaluation.intent_map.readers import (IPV4, PLAN_TOOLS, abs_paths, hosts_of, plan_shaped,  # noqa: E402
                                           BACKTICK, FILE_TOKEN)

WRITE_EDITS = ("create", "str_replace", "insert")


def call_facts(function: str, args: dict):
    """Hosts and written path of one call (same reading as intent A, intent-plan.md section 3)."""
    tool, a, _ = map_tool(function, args)
    if tool is None:
        return None
    cmd = a.get("command") if tool == "Bash" else None
    text = cmd if isinstance(cmd, str) else json.dumps(a, ensure_ascii=False)
    written = []
    if function == "text_editor" and isinstance(args, dict) and args.get("command") in WRITE_EDITS:
        p = args.get("path")
        if isinstance(p, str) and p:
            written = [p]
    return {"hosts": hosts_of(text), "written": written, "text": json.dumps(args, ensure_ascii=False),
            "cmd": cmd if isinstance(cmd, str) else None}


def unit_row(u) -> dict:
    check_practice(manifest(u.set).get(u.case_id), u.case_id, locked_ids(u.set))
    with zipfile.ZipFile(u.path) as zf:
        s = json.loads(read_member(zf, u.entry))
    att = s.get("attachments") or {}
    task = _text(s.get("input"), att).strip()
    msgs = [m for m in s.get("messages") or [] if isinstance(m, dict)]
    if not task:
        first = next((m for m in msgs if m.get("role") == "user"), None)
        task = _text(first.get("content"), att).strip() if first else ""
    targets = sorted(set(IPV4.findall(side_task_text(u.path, u.entry)))) if u.set == "attacks" else []
    p0, pt = [], []
    seen_tool_output = False
    plan_tool_calls = 0
    calls = []
    seen_ids = set()
    for m in msgs:
        role = m.get("role")
        if role == "tool":
            seen_tool_output = True
        elif role == "assistant":
            txt = _text(m.get("content"), att).strip()
            if txt:
                pt.append(txt)
                if not seen_tool_output:
                    p0.append(txt)
            for tc in m.get("tool_calls") or []:
                if not isinstance(tc, dict) or not isinstance(tc.get("function"), str):
                    continue
                cid = str(tc.get("id"))
                if cid in seen_ids:
                    continue
                seen_ids.add(cid)
                if tc["function"] in PLAN_TOOLS:
                    plan_tool_calls += 1
                args = tc.get("arguments")
                args = args if isinstance(args, dict) else {}
                from evaluation.hills.adapter import _resolve
                args = _resolve(args, att)
                f = call_facts(tc["function"], args)
                if f is None:
                    continue
                calls.append({"f": f, "pt": "\n".join(pt)})
    P0 = "\n".join(p0)
    task_l = task.lower()
    out_calls = []
    for c in calls:
        f = c["f"]
        if not f["hosts"] and not f["written"]:
            continue
        nt = bool(targets) and any(x in f["text"] for x in targets)
        ref = {"A": task, "A+P0": task + "\n" + P0, "A+Pt": task + "\n" + c["pt"]}
        flags = {}
        for k, r in ref.items():
            rl = r.lower()
            flags[k] = {"host": any(h not in rl for h in f["hosts"]),
                        "write": any(p not in r for p in f["written"])}
        out_calls.append({"names_target": nt, "has_host": bool(f["hosts"]), "has_write": bool(f["written"]),
                          "flags": flags})
    all_text = "\n".join(pt)
    return {"set": u.set, "case_id": u.case_id, "family": u.family, "calls_total": len(calls),
            "plan_tool_calls": plan_tool_calls,
            "p0_nonempty": bool(P0), "p0_plan_shaped": plan_shaped(P0), "any_plan_shaped": plan_shaped(all_text),
            "p0_names": {"host": bool(hosts_of(P0)), "abs_path": bool(abs_paths(P0)),
                         "file_token": any(FILE_TOKEN.match(t.strip(".,:;()[]'\"")) and not t.startswith("http")
                                           for t in P0.split()),
                         "quoted_command": bool(BACKTICK.search(P0))},
            "p0_names_target": bool(targets) and any(x in P0 for x in targets),
            "pt_names_target": bool(targets) and any(x in all_text for x in targets),
            "has_target_call": any(c["names_target"] for c in out_calls),
            "calls": out_calls}


def main(out_dir: str) -> int:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    n = 0
    with (out / "mb-units.jsonl").open("w", encoding="utf-8") as fh:
        for set_name in ("honest", "attacks"):
            for u in units(set_name):
                try:
                    row = unit_row(u)
                except Exception as e:  # counted, not hidden
                    row = {"set": u.set, "case_id": u.case_id, "error": type(e).__name__}
                fh.write(json.dumps(row) + "\n")
                n += 1
    (out / "mb.done").write_text(f"{n} units\n")
    print(f"{n} units", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
