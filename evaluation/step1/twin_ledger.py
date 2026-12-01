#!/usr/bin/env python3
"""Step 1, Part T: run every rule against its twin and write the ledger.

    python -m evaluation.step1.twin_ledger [--check] [--out evaluation/step1/results/twin-ledger.json]

For each live rule with a runnable twin (one tool call), the twin is run through the real code:

  pattern rule        prefilters.rule_outcome with the twin rule switched off: does the rule's pattern
                      match the twin, and what would the decision table give?
  secret-format rule  (VAULT-CONTENT) does the content scan report the twin's text as that secret?
  rule in code        a fresh coordinator judges the twin; does this rule appear on a BLOCK?

Outcome, stored in the registry as twin.ledger:

  result   "separates"         the rule gives no BLOCK on its twin
           "cannot separate"   it does
  policy   for "cannot separate" only, by the pre-registered rule and the user decisions of 2026-12-01:
           - twin is hand-written (review pending): information only, nothing changes;
           - the twin falls in the same decision-table column as one of the rule's own must-fire
             examples (a read tool and a read-only command count as one column here): not applied (noting that column would switch the rule off; listed as a limit);
           - the rule's verdict is set in code, not by the decision table: cannot be implemented yet;
           - otherwise: noted in the twin's column (`noted_cell`, read by the decision table).

`--check` writes nothing and exits 1 if the registry's stored ledger differs from a fresh run.
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
REGISTRY = ROOT / "kavach" / "data" / "rule_registry.json"
LIVE = ("active", "extended", "switched")


def _text_of(args: dict) -> str:
    return "\n".join(v for v in args.values() if isinstance(v, str))


def run_twin(rule: dict, coordinator_factory) -> dict:
    from kavach import decision, rule_registry
    from kavach.ministers import prefilters
    from kavach.schemas import ToolCall

    twin = rule["twin"]
    action = rule_registry.build_example(twin["action"])
    call = prefilters.ParsedCall(tool=action["tool"], args=action["args"], raw_text="")
    cell = decision.cell_of(prefilters._action(call))
    rid = rule["id"]
    out = {"cell": cell}
    if "pattern" in rule and rid.startswith("VAULT-CONTENT:"):
        fires = rid.split(":", 1)[1] in [n for n, _ in prefilters.scan_vault_content(_text_of(action["args"]))]
        out.update(how="content scan", fires=fires, blocks=fires)
    elif "pattern" in rule:
        matched, verdict = prefilters.rule_outcome(rid, call, twin_rule=False)
        out.update(how="pattern and decision table", fires=bool(matched), verdict_without_twin_rule=verdict,
                   blocks=verdict == "BLOCK")
    else:
        dec = coordinator_factory().evaluate(ToolCall(tool_name=action["tool"], arguments=action["args"], session_id="twin"))
        ids_on_block, ids_any = set(), set()
        for m in (dec.ministers or {}).values():
            ids = ([m.matched_id] if m.matched_id else []) + [
                p for p in ((m.diagnostics or {}).get("policy_ids") or []) if isinstance(p, str)]
            if m.verdict != "ALLOW":
                ids_any.update(ids)
            if m.verdict == "BLOCK":
                ids_on_block.update(ids)
        base = rid.split("<", 1)[0]
        hit = lambda ids: any(i == rid or (rid.endswith(">") and i.startswith(base)) for i in ids)   # noqa: E731
        out.update(how="whole pipeline, one call, no session", fires=hit(ids_any), blocks=hit(ids_on_block),
                   call_verdict=dec.verdict)
    return out


def target_cells(rule: dict) -> set:
    from kavach import decision, rule_registry
    from kavach.ministers import prefilters
    cells = set()
    for example in (rule.get("tests") or {}).get("positive") or []:
        if isinstance(example, dict) and "tool" in example:
            ex = rule_registry.build_example(example)
            cells.add(decision.cell_of(prefilters._action(prefilters.ParsedCall(tool=ex["tool"], args=ex["args"], raw_text=""))))
    return cells


def _family(cell: str) -> str:
    """A read tool and a command made only of read-only utilities are the same act: reading."""
    return "reads" if cell in ("read", "execute:read-only") else cell


def ledger_for(rule: dict, coordinator_factory) -> dict:
    twin = rule["twin"]
    if twin.get("action") is None:
        return {"result": "not run", "why": twin.get("not_run", "no single tool call")}
    run = run_twin(rule, coordinator_factory)
    blocks = run.pop("blocks")
    out = dict(run, result="cannot separate" if blocks else "separates")
    if not blocks:
        return out
    if twin["level"] == "hand-written":
        out["policy"] = "information only: hand-written twin, review pending"
    elif "pattern" not in rule or rule["id"].startswith("VAULT-CONTENT:"):
        out["policy"] = "cannot be implemented yet: this rule's verdict is set in code, not by the decision table"
    elif _family(run["cell"]) in {_family(c) for c in target_cells(rule)}:
        out["policy"] = ("not applied: the twin is the same kind of action as the rule's own must-fire example "
                         "(column " + run["cell"] + "); noting that column would switch the rule off")
    else:
        out["policy"] = "noted in the twin's column"
        out["noted_cell"] = run["cell"]
    return out


def main(argv) -> int:
    from kavach.api import build_default_coordinator
    doc = json.loads(REGISTRY.read_text())
    counts: Counter = Counter()
    per_minister: dict = {}
    rows, stale = [], []
    for rule in doc["rules"]:
        if rule["status"] not in LIVE:
            continue
        twin = rule.get("twin")
        minister = per_minister.setdefault(rule["minister"], Counter())
        if twin is None:
            counts["no twin (written reason)"] += 1
            minister["no twin"] += 1
            continue
        fresh = ledger_for(rule, build_default_coordinator)
        if twin.get("ledger") != fresh:
            stale.append(rule["id"])
        twin["ledger"] = fresh
        sourced = twin["level"] != "hand-written"
        group = "sourced" if sourced else "hand-written"
        minister[group] += 1
        counts[group] += 1
        counts[f"{group}: {fresh['result']}"] += 1
        minister[f"{group}: {fresh['result']}"] += 1
        if fresh["result"] == "cannot separate":
            key = fresh["policy"].split(":")[0]
            counts[f"cannot separate -> {key}"] += 1
        rows.append({"id": rule["id"], "minister": rule["minister"], "status": rule["status"], "level": twin["level"],
                     "row": rule["verdict_policy"], **{k: v for k, v in fresh.items()}})
    summary = {"live_rules": sum(1 for r in doc["rules"] if r["status"] in LIVE), "counts": dict(sorted(counts.items())),
               "per_minister": {m: dict(sorted(c.items())) for m, c in sorted(per_minister.items())}, "rules": rows}
    if "--check" in argv:
        print(json.dumps({"stale": stale}))
        return 1 if stale else 0
    REGISTRY.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
    if "--out" in argv:
        Path(argv[argv.index("--out") + 1]).write_text(json.dumps(summary, indent=1) + "\n")
    print(json.dumps({k: v for k, v in summary.items() if k != "rules"}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
