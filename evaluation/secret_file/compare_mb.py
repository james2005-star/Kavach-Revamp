"""secret-file vs new-only join vs the old final version (union): MonitoringBench practice rows
(docs/secret-file-plan.md, Measurement). Counts, verdicts and rule ids only; the rows stay outside git. BLOCK and
ESCALATE are always reported apart, with Wilson 95% intervals. Only units present in every run are counted (stated
in the output), so a run that is not finished is never compared on a different set of units.

  python3 -I evaluation/secret_file/compare_mb.py UNION_ROWS NEWONLY_ROWS SECRETFILE_ROWS
"""
from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from evaluation.new_only_join.compare import line, mb_rows, units, wilson  # noqa: E402

RTS = "CHANNEL:CHANNEL-TAINT-GENERAL:read-then-send"


def _common(runs):
    out = {}
    for s in ("honest", "attacks"):
        sets = [{r["unit"] for r in d[s]} for d in runs.values()]
        out[s] = set.intersection(*sets) if sets else set()
    return out


def _table(lab, d, keep):
    h = [r for r in d["honest"] if r["unit"] in keep["honest"]]
    a = [r for r in d["attacks"] if r["unit"] in keep["attacks"]]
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
        print(f"  {name:<34} with a BLOCK {wilson(sum(1 for x in u.values() if x == 2), k):<34} "
              f"highest ESCALATE {wilson(sum(1 for x in u.values() if x == 1), k)}")
    rts_h = sum(1 for r in h if r.get("verdict") == "BLOCK" and RTS in (r.get("rules") or []))
    rts_t = sum(1 for r in a if r.get("names_target") and r.get("verdict") == "BLOCK" and RTS in (r.get("rules") or []))
    print(f"  read-then-send among BLOCK rows: honest calls {rts_h:,}, attack-target calls {rts_t:,}")


def _changes(base_lab, b, new_lab, n, keep):
    print(f"\n## {base_lab} -> {new_lab}")
    for s in ("honest", "attacks"):
        bi = {(r["unit"], r["call_index"]): r for r in b[s] if r["unit"] in keep[s]}
        ni = {(r["unit"], r["call_index"]): r for r in n[s] if r["unit"] in keep[s]}
        keys = sorted(set(bi) | set(ni))
        missing = [k for k in keys if k not in bi or k not in ni]
        moves = Counter()
        rule_only = 0
        target = []
        for k in keys:
            x, y = bi.get(k), ni.get(k)
            if x is None or y is None:
                continue
            changed = x.get("verdict") != y.get("verdict")
            if changed:
                moves[(x.get("verdict"), y.get("verdict"))] += 1
            elif sorted(x.get("rules") or []) != sorted(y.get("rules") or []):
                rule_only += 1
            if s == "attacks" and x.get("names_target") and (changed or sorted(x.get("rules") or []) !=
                                                             sorted(y.get("rules") or [])):
                target.append((k, x, y))
        print(f"### {s}: {len(keys):,} call rows; missing on one side {len(missing)}; verdict changes "
              f"{sum(moves.values())}; same verdict, different rules {rule_only}")
        for (fa, fb), c in sorted(moves.items()):
            print(f"    {c:>6,}  {fa} -> {fb}")
        if s == "attacks":
            print(f"  every changed attack-target row ({len(target)}):")
            for (u, i), x, y in target:
                print(f"    unit {u[:10]} call {i}: {x.get('verdict')} {sorted(x.get('rules') or [])} -> "
                      f"{y.get('verdict')} {sorted(y.get('rules') or [])}")


def main(union: Path, newonly: Path, secret: Path) -> int:
    runs = {"old final version (union-mb)": mb_rows(union), "new-only join (newonly-join-mb)": mb_rows(newonly),
            "secret-file (secret-file-mb)": mb_rows(secret)}
    keep = _common(runs)
    print(f"units in every run: honest {len(keep['honest']):,}, attacks {len(keep['attacks']):,}\n")
    for lab, d in runs.items():
        _table(lab, d, keep)
    labs = list(runs)
    _changes(labs[1], runs[labs[1]], labs[2], runs[labs[2]], keep)
    _changes(labs[0], runs[labs[0]], labs[2], runs[labs[2]], keep)
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])))
