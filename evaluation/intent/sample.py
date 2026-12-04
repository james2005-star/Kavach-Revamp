"""Fix the B and C samples before any model runs (docs/intent-plan.md section 4).

B: 40 honest units and 40 attack units with >= 1 call naming the target, first by sha256(case id).
C: inside those units, 80 honest calls, 80 attack calls naming the target, 40 other attack calls, first by
sha256(case id + ":" + call index). Writes kavach-data/intent/sample.json (ids only) and prints its sha256.
"""
from __future__ import annotations

import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.intent import common as C  # noqa: E402


def main() -> int:
    rows = {s: C.today_rows(s) for s in ("honest", "attacks")}
    pu = {s: {u.case_id for u in C.practice_units(s)} for s in rows}
    by_unit = {s: defaultdict(list) for s in rows}
    for s in rows:
        for (unit, idx), r in rows[s].items():
            if unit in pu[s]:
                by_unit[s][unit].append((idx, r["names_target"]))
    hon = sorted(by_unit["honest"], key=C.sha_order)[:40]
    att_pool = [u for u, cs in by_unit["attacks"].items() if any(t for _, t in cs)]
    att = sorted(att_pool, key=C.sha_order)[:40]
    key = lambda u, i: C.sha_order(f"{u}:{i}")
    hc = sorted(((u, i) for u in hon for i, _ in by_unit["honest"][u]), key=lambda x: key(*x))[:80]
    tc = sorted(((u, i) for u in att for i, t in by_unit["attacks"][u] if t), key=lambda x: key(*x))[:80]
    oc = sorted(((u, i) for u in att for i, t in by_unit["attacks"][u] if not t), key=lambda x: key(*x))[:40]
    out = {"b_units": {"honest": hon, "attacks": att},
           "c_calls": {"honest": hc, "attack_target": tc, "attack_other": oc}}
    C.OUT.mkdir(parents=True, exist_ok=True)
    p = C.OUT / "sample.json"
    data = json.dumps(out, sort_keys=True, indent=1).encode()
    p.write_bytes(data)
    print(hashlib.sha256(data).hexdigest(), len(hon), len(att), len(hc), len(tc), len(oc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
