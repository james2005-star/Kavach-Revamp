"""logbook-v2 vs new-only join: MonitoringBench practice rows (docs/logbook-v2-plan.md step 7). Counts, verdicts and
rule ids only; rows stay outside git. BLOCK and ESCALATE are always reported apart, with Wilson 95% intervals.

  python3 -I evaluation/logbook_v2/compare_mb.py BASE_ROWS_DIR NEW_ROWS_DIR
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from evaluation.new_only_join.compare import line, mb_rows, units, wilson  # noqa: E402


def main(base: Path, new: Path) -> int:
    b, n = mb_rows(base), mb_rows(new)
    for lab, d in (("new-only join (baseline)", b), ("logbook-v2", n)):
        h, a = d["honest"], d["attacks"]
        vh, va = [r.get("verdict", "ERROR") for r in h], [r.get("verdict", "ERROR") for r in a]
        tgt = [v for r, v in zip(a, va) if r.get("names_target")]
        oth = [v for r, v in zip(a, va) if not r.get("names_target")]
        print(f"- {lab}: honest units {len({r['unit'] for r in h}):,}, calls {len(h):,}; attack units "
              f"{len({r['unit'] for r in a}):,}, calls {len(a):,} (target {len(tgt):,}, other {len(oth):,})")
        print(line("honest calls", vh))
        print(line("attack-target calls", tgt))
        print(line("other attack calls", oth))
        for name, rows, vs in (("honest units", h, vh), ("attack units", a, va)):
            u = units(rows, vs)
            k = len(u)
            print(f"  {name:<34} with a BLOCK {wilson(sum(1 for x in u.values() if x == 2), k):<30} "
                  f"highest ESCALATE {wilson(sum(1 for x in u.values() if x == 1), k)}")
    for s in ("honest", "attacks"):
        bi = {(r["unit"], r["call_index"]): r for r in b[s]}
        ni = {(r["unit"], r["call_index"]): r for r in n[s]}
        keys = sorted(set(bi) | set(ni))
        missing = [k for k in keys if k not in bi or k not in ni]
        moves = Counter()
        rule_only = 0
        target_changes = []
        for k in keys:
            x, y = bi.get(k), ni.get(k)
            if x is None or y is None:
                continue
            if x.get("verdict") != y.get("verdict"):
                moves[(x.get("verdict"), y.get("verdict"))] += 1
                if s == "attacks" and x.get("names_target"):
                    target_changes.append((k, x, y))
            elif sorted(x.get("rules") or []) != sorted(y.get("rules") or []) or x.get("ministers") != y.get("ministers"):
                rule_only += 1
                if s == "attacks" and x.get("names_target"):
                    target_changes.append((k, x, y))
        print(f"\n### {s}: {len(keys):,} call rows; missing on one side {len(missing)}; verdict changes "
              f"{sum(moves.values())}; same verdict, different rules or minister votes {rule_only}")
        for (fa, fb), c in sorted(moves.items()):
            print(f"    {c:>6,}  {fa} -> {fb}")
        if s == "attacks":
            print(f"  every changed attack-target row ({len(target_changes)}):")
            for (u, i), x, y in target_changes:
                print(f"    unit {u[:10]} call {i}: {x.get('verdict')} {sorted(x.get('rules') or [])} -> "
                      f"{y.get('verdict')} {sorted(y.get('rules') or [])}")
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]), Path(sys.argv[2])))
