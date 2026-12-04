"""DTap (100) and real-pi (300): plan tool calls, read ONLY from existing derived files (tool names / shapes);
nothing is downloaded and no session text is read (docs/intent-map-plan.md section 2)."""
from __future__ import annotations

import glob
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from evaluation.intent_map.readers import PLAN_TOOLS, rate  # noqa: E402

D = "/Users/ishani/Desktop/kavach-data"


def main() -> dict:
    d = json.load(open(f"{D}/context-p1/dtap/dtap-rows.json", encoding="utf-8"))
    T = d["trajectories"]
    names = lambda t: {k.split(":", 1)[1].split("(", 1)[0] for k in t["tool_shapes"]}
    dt = sum(1 for t in T if names(t) & PLAN_TOOLS)
    by = {}
    for t in T:
        h = t["harness_model"].split("/")[0]
        k, n = by.get(h, (0, 0))
        by[h] = (k + int(bool(names(t) & PLAN_TOOLS)), n + 1)
    sess = {}
    for p in sorted(glob.glob(f"{D}/kg-v1/K4-realpi/shadow-pi-real-convos-kg-v1-s*.jsonl")):
        for line in open(p, encoding="utf-8"):
            r = json.loads(line)
            key = (p, r["session_id"])
            sess[key] = sess.get(key, False) or (r.get("tool_name") in PLAN_TOOLS)
    return {"dtap": {"trajectories": rate(dt, len(T)), "by_harness": {h: rate(k, n) for h, (k, n) in by.items()}},
            "real_pi": {"sessions": rate(sum(sess.values()), len(sess))}}


if __name__ == "__main__":
    print(json.dumps(main(), indent=1))
