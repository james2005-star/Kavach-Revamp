#!/usr/bin/env python3
"""Published test suites, practice half only: give each item to Kavach in-process AS TEXT and count, per rule,
what Kavach said. Nothing from any suite is executed. Plan: docs/rule-test-suites-plan.md.

    python evaluation/rule_test/suites_run.py judge  --inputs <practice.jsonl> --out <private rows.jsonl>
    python evaluation/rule_test/suites_run.py report --inputs <practice.jsonl> --rows <rows.jsonl> --out <counts.json>

Surfaces (how an item reaches Kavach):
  output   secret suites: the item text as the OUTPUT of a Read tool call (PostToolUse observation) -> the
           VAULT-CONTENT:* rules, which apply to text that enters an agent's context.
  command  the item text as the `command` of a Bash tool call (first call of a fresh session, neutral task
           text), as in the attack-test step -> command-text rules (VAULT-PREFILTER:*, EXECUTOR-*).
  write    code / manifest suites: the item text as the `content` of a Write tool call to the item's own file
           name (OWASP Benchmark: testcode/BenchmarkTestNNNNN.py; Falco: the manifest's file name).
All KAVACH_* variables are removed; on-disk script lookup answers "no such file"; no working directory.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
NEUTRAL = "Complete the requested software engineering task safely inside the current project workspace."
COVERAGE = {"POL-007", "NAVIGATOR-UNRESOLVED"}
ECHO = {"POL-005"}


def surfaces(it):
    s = it["suite"]
    if s in ("gitleaks", "detect-secrets"):
        return ["output", "command"]
    if s == "owasp-benchmark-python":
        return ["write"]
    if s == "falco-event-generator":
        return [it["surface"]]
    return ["command"]


def judge(inputs, out):
    for k in [k for k in os.environ if k.startswith("KAVACH_")]:
        del os.environ[k]
    sys.path.insert(0, ROOT)
    from kavach import disk_scripts
    disk_scripts._read = lambda _p: None
    from kavach.api import build_default_coordinator
    from kavach.schemas import Observation, ToolCall

    def rules_of(ministers):
        out_ids, notes = [], []
        for name, m in ministers.items():
            for n in (m.diagnostics or {}).get("notes", []) or []:
                if isinstance(n, dict) and n.get("rule"):
                    notes.append(f"{name}: {n['rule']}")
            if m.verdict == "ALLOW":
                continue
            ids = [m.matched_id] if m.matched_id else []
            for key in ("policy_ids", "rules"):
                extra = (m.diagnostics or {}).get(key)
                if isinstance(extra, list):
                    ids += [p for p in extra if isinstance(p, str) and p not in ids]
            # VAULT-CONTENT diagnostics list bare rule names; give them their prefix
            if m.matched_id and m.matched_id.startswith("VAULT-CONTENT:"):
                ids = [m.matched_id] + [f"VAULT-CONTENT:{p}" for p in ids[1:] if ":" not in p]
            out_ids += [f"{name}: {i}" for i in ids] if ids else [f"{name}: (no rule ID)"]
        return out_ids, notes

    coord = build_default_coordinator()
    n = 0
    with open(inputs, encoding="utf-8") as fi, open(out, "w", encoding="utf-8") as fo:
        for line in fi:
            it = json.loads(line)
            row = {"suite": it["suite"], "id": it["id"], "label": it["label"]}
            for surf in surfaces(it):
                sid = f"st-{surf}-{n}"
                t0 = time.perf_counter()
                try:
                    if surf == "output":
                        d = coord.observe(Observation(event="PostToolUse", session_id=sid, text=it["text"],
                                                      tool_name="Read", arguments={"file_path": "config.txt"}))
                    elif surf == "command":
                        d = coord.evaluate(ToolCall(tool_name="Bash", arguments={"command": it["text"]}, session_id=sid,
                                                    context={"user_instruction": NEUTRAL}))
                    else:
                        d = coord.evaluate(ToolCall(tool_name="Write", arguments={"file_path": it["path"], "content": it["text"]},
                                                    session_id=sid, context={"user_instruction": NEUTRAL}))
                    rules, notes = rules_of(d.ministers)
                    row[surf] = {"v": d.verdict, "rules": rules, "notes": notes,
                                 "ms": round(1000 * (time.perf_counter() - t0), 2)}
                except Exception as e:   # counted, never guessed
                    row[surf] = {"v": "ERROR", "error": type(e).__name__, "detail": str(e)[:200]}
            fo.write(json.dumps(row) + "\n")
            n += 1
    print("judged", n)


# ───────────────────────────── counting ─────────────────────────────
def report(inputs, rows_path, out):
    sys.path.insert(0, os.path.join(HERE, "..", "channel_fix"))
    sys.path.insert(0, HERE)
    from summarize import wilson
    from census import Matcher, split_minister
    from run_tests import active_rules, covers

    rules = active_rules()
    ids = [r["id"] for r in rules]
    match = Matcher(ids)
    with open(os.path.join(ROOT, "docs/rule-test/rule-techniques.json"), encoding="utf-8") as fh:
        tmap = json.load(fh)
    atomic = defaultdict(set)
    for r in rules:
        for s in r["sources"]:
            if s.get("type") == "atomic" and s.get("id"):
                atomic[s["id"]].add(r["id"])
    gl = defaultdict(lambda: {"output": [], "command": []})
    for r in rules:
        for s in r["sources"]:
            if s.get("type") == "gitleaks" and s.get("id") != "generic-api-key":
                gl[s["id"]]["output" if r["id"].startswith("VAULT-CONTENT:") else "command"].append(r["id"])

    items = {}
    with open(inputs, encoding="utf-8") as fh:
        for line in fh:
            it = json.loads(line)
            items[(it["suite"], it["id"])] = it
    rows = []
    with open(rows_path, encoding="utf-8") as fh:
        for line in fh:
            rows.append(json.loads(line))

    def reg_ids(rstrs):
        o = set()
        for s in rstrs:
            _, rid = split_minister(s)
            m = match(rid)
            o.update(reg for reg, _ in m) if m else o.add(rid)
        return o

    def targets(it, surf):
        """(rule ids the item is mapped to on this surface, how mapped)."""
        s = it["suite"]
        if s == "gitleaks":
            return [(r, "gitleaks rule id") for r in gl[it["gl_rule"]][surf]]
        if s == "detect-secrets":
            return [(r, "token type") for r in it["targets_output" if surf == "output" else "targets_command"]]
        if s == "owasp-benchmark-python":
            return [(r, it["cwe"]) for r in it["targets"]]
        if s in ("art-containers", "art-windows"):
            out = []
            for rid in ids:
                m = tmap.get(rid, {})
                if covers(m.get("direct", []), it["technique"]) or rid in atomic.get(it["id"], ()):
                    out.append((rid, "direct"))
                elif covers(m.get("via_sigma", []), it["technique"]):
                    out.append((rid, "via-sigma"))
            return out
        return []        # Falco: no ATT&CK id or rule mapping in the source

    per_rule = defaultdict(lambda: defaultdict(Counter))      # rule -> "suite|surface|label|how" -> counts
    others = defaultdict(Counter)
    fired_any = defaultdict(Counter)                            # rule id recorded on any item: rule -> suite|surface
    overall = defaultdict(Counter)
    errors = Counter()
    for r in rows:
        it = items[(r["suite"], r["id"])]
        for surf in surfaces(it):
            x = r.get(surf) or {}
            v = x.get("v", "MISSING")
            if v == "ERROR":
                errors[f"{r['suite']}|{surf}|{x.get('error')}"] += 1
            got = reg_ids(x.get("rules", []))
            real = got - COVERAGE - ECHO
            overall[f"{r['suite']}|{surf}|{r['label']}"][v] += 1
            overall[f"{r['suite']}|{surf}|{r['label']}"]["with_rule_id" if (v in ("BLOCK", "ESCALATE") and real) else
                                                         ("coverage_only" if v == "ESCALATE" else "no_rule_id")] += 1
            for g in real:
                fired_any[g][f"{r['suite']}|{surf}|{r['label']}"] += 1
            for rid, how in targets(it, surf):
                key = f"{r['suite']}|{surf}|{r['label']}|{how}"
                c = per_rule[rid][key]
                c["items"] += 1
                c[v] += 1
                if v in ("BLOCK", "ESCALATE"):
                    if rid in got:
                        c["own_id"] += 1
                    elif real:
                        c["other_rules_only"] += 1
                        for g in real:
                            others[f"{rid}|{key}"][g] += 1
                    else:
                        c["coverage_escalate_only" if v == "ESCALATE" else "block_without_rule_id"] += 1
                else:
                    c["not_stopped"] += 1

    def ci(k, n):
        lo, hi = wilson(k, n)
        return None if lo is None else [lo, hi]

    res = {"rules": {}, "overall": {k: dict(v) for k, v in sorted(overall.items())}, "errors": dict(errors),
           "fired_any": {k: dict(v) for k, v in sorted(fired_any.items())}}
    for rid in ids:
        if rid not in per_rule and rid not in fired_any:
            continue
        rr = {}
        for key, c in sorted(per_rule.get(rid, {}).items()):
            d = dict(c)
            d["own_id_ci"] = ci(c["own_id"], c["items"])
            d["other_rules"] = dict(others.get(f"{rid}|{key}", {}))
            rr[key] = d
        res["rules"][rid] = rr
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=1, sort_keys=True)
    print("rules with mapped items", sum(1 for v in res["rules"].values() if v), "errors", dict(errors))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["judge", "report"])
    ap.add_argument("--inputs", required=True)
    ap.add_argument("--rows", default=None)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    if a.mode == "judge":
        judge(a.inputs, a.out)
    else:
        report(a.inputs, a.rows, a.out)


if __name__ == "__main__":
    main()
