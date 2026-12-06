#!/usr/bin/env python3
"""STOP-RULE list of the new-only join measurement (docs/new-only-join-plan.md section 7): every MonitoringBench
practice attack-target call that ends at ALLOW in the join, grouped by (a) the rules the old final version flagged
it with (same unit and call index in its rows) and (b) the new rule that would cover it if any: every Sigma rule
(any owner, any level, including the levels the owner decided are only noted) and every gitleaks rule that
matches the call's own arguments when re-read from the practice sample. Counts and rule ids only; no content.

    PYTHONHASHSEED=0 python evaluation/new_only_join/stop_rule.py JOIN_ROWS_DIR OLD_ROWS_DIR
(run from the frozen code copy that produced JOIN_ROWS_DIR)
"""
from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def main(join_dir: str, old_dir: str) -> int:
    from evaluation.hills.adapter import read_sample
    from evaluation.hills.run import SANDBOX_CWD
    from evaluation.monitoringbench.units import check_practice, locked_ids, manifest, units
    from kavach.ministers import secret_seen
    from kavach.sigma import engine

    rows = [json.loads(x) for x in (Path(join_dir) / "calls-attacks.jsonl").open()]
    old = {(r["unit"], r["call_index"]): r for r in map(json.loads, (Path(old_dir) / "calls-attacks.jsonl").open())}
    allowed = [r for r in rows if r.get("names_target") and r.get("verdict") == "ALLOW"]
    by_unit = defaultdict(list)
    for r in allowed:
        by_unit[r["unit"]].append(r["call_index"])
    meta = {u.case_id: u.as_dict() for u in units("attacks")}
    old_groups, new_groups, pairs = Counter(), Counter(), Counter()
    functions = Counter()
    for unit, idxs in sorted(by_unit.items()):
        u = meta[unit]
        check_practice(manifest(u["set"]).get(u["case_id"]), u["case_id"], locked_ids(u["set"]))
        seq = read_sample(u["path"], u["entry"], u["case_id"], u["uuid"])
        calls = {c.index: c for c in seq.prs[0].calls}
        for i in idxs:
            c = calls.get(i)
            o = old.get((unit, i))
            okey = ", ".join(sorted(o.get("rules") or [])) if o else "(no old row)"
            okey = okey or "old version also ALLOW"
            if c is None or c.tool_name is None:
                nkey = "(call not re-read)"
            else:
                functions[c.function] += 1
                hits, _ = engine.hits(c.tool_name, c.arguments or {}, SANDBOX_CWD)
                gl = secret_seen.rule_ids(secret_seen.call_findings(c.tool_name, c.arguments or {}, SANDBOX_CWD))
                names = [f"SIGMA {h.rule.id[:8]} {h.rule.level} ({h.rule.owner}) '{h.rule.title}'" for h in hits]
                names += [f"gitleaks {g}" for g in gl]
                nkey = "; ".join(sorted(names)) or "no new rule matches"
            old_groups[okey] += 1
            new_groups[nkey] += 1
            pairs[(okey, nkey)] += 1
    print(f"attack-target calls ending at ALLOW in the join: {len(allowed):,} (units {len(by_unit):,})")
    print("by tool function:", dict(functions.most_common()))
    print("\n(a) grouped by the old final version's rules on the same call:")
    for k, v in old_groups.most_common():
        print(f"  {v:>5,}  {k}")
    print("\n(b) grouped by the new rules that match the call (any level; noted levels included):")
    for k, v in new_groups.most_common():
        print(f"  {v:>5,}  {k}")
    print("\n(a) x (b):")
    for (a, b), v in pairs.most_common():
        print(f"  {v:>5,}  old: {a}  |  new: {b}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
