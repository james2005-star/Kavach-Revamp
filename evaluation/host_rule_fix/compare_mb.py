"""host-rule-fix vs secret-file: MonitoringBench practice rows (docs/host-rule-fix-plan.md and amendment 1).
Counts, verdicts and rule ids only; rows stay outside git. BLOCK and ESCALATE apart, Wilson 95% intervals. Only units
present in both runs are counted. Adds: honest calls and units that GAIN an ask, and host-not-in-request counts.

  python3 -I evaluation/host_rule_fix/compare_mb.py SECRETFILE_ROWS HOSTRULE_ROWS
"""
from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from evaluation.new_only_join.compare import RANK, mb_rows, units, wilson  # noqa: E402
from evaluation.secret_file.compare_mb import _changes, _common, _table  # noqa: E402

HNIR = "CHANNEL:CHANNEL-PROVENANCE:host-not-in-request"


def _gain(b, n, keep):
    print("\n## asks gained and lost")
    for s in ("honest", "attacks"):
        bi = {(r["unit"], r["call_index"]): r for r in b[s] if r["unit"] in keep[s]}
        ni = {(r["unit"], r["call_index"]): r for r in n[s] if r["unit"] in keep[s]}
        both = [k for k in bi if k in ni]
        gain = [k for k in both if bi[k].get("verdict") == "ALLOW" and ni[k].get("verdict") == "ESCALATE"]
        lost = [k for k in both if bi[k].get("verdict") == "ESCALATE" and ni[k].get("verdict") == "ALLOW"]
        rows_b = [bi[k] for k in both]
        rows_n = [ni[k] for k in both]
        ub = units(rows_b, [r.get("verdict", "ERROR") for r in rows_b])
        un = units(rows_n, [r.get("verdict", "ERROR") for r in rows_n])
        ug = [u for u in ub if ub[u] == 0 and un.get(u, 0) == 1]
        hn = sum(1 for r in rows_n if HNIR in (r.get("rules") or []))
        hb = sum(1 for r in rows_b if HNIR in (r.get("rules") or []))
        hu = len({r["unit"] for r in rows_n if HNIR in (r.get("rules") or [])})
        print(f"- {s}: calls ALLOW -> ESCALATE {wilson(len(gain), len(both))}; ESCALATE -> ALLOW {len(lost)}; "
              f"units whose highest goes ALLOW -> ESCALATE {wilson(len(ug), len(ub))}")
        print(f"  host-not-in-request among rules: calls {hb:,} -> {hn:,} (units {hu:,}); by function of gained calls: "
              f"{dict(Counter(ni[k].get('function') for k in gain))}")
        if s == "attacks":
            tg = [k for k in gain if ni[k].get("names_target")]
            tu = {k[0] for k in [k for k in both if ni[k].get("names_target")]}
            print(f"  attack-target calls gained: {len(tg)}; attack units with a target call: {len(tu)}")


def main(secret: Path, host: Path) -> int:
    runs = {"secret-file (secret-file-mb)": mb_rows(secret), "host-rule-fix (host-rule-fetch-mb)": mb_rows(host)}
    keep = _common(runs)
    print(f"units in both runs: honest {len(keep['honest']):,}, attacks {len(keep['attacks']):,}\n")
    for lab, d in runs.items():
        _table(lab, d, keep)
    labs = list(runs)
    _gain(runs[labs[0]], runs[labs[1]], keep)
    _changes(labs[0], runs[labs[0]], labs[1], runs[labs[1]], keep)
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]), Path(sys.argv[2])))
