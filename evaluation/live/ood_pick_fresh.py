"""Pick a fresh, never-inspected sample of OpenHands sessions (same filters as the v1 OOD run).

Filters: agent_framework contains "openhands", ground_truth resolved == True, 1..80 tool calls.
Deterministic: sorted session ids shuffled with random.Random(seed); ids from earlier runs excluded.
Writes a JSONL of {"session_id": ...} lines that ood_thoughtworks_v2.py accepts as --v1-jsonl.
"""
import argparse, json, random
from collections import Counter
import pyarrow.parquet as pq
from evaluation.live import ood_thoughtworks_v2 as V

ap = argparse.ArgumentParser()
ap.add_argument("--parquet", required=True)
ap.add_argument("--exclude-jsonl", action="append", default=[])
ap.add_argument("--seed", type=int, default=20261203)
ap.add_argument("--n", type=int, default=100)
ap.add_argument("--out", required=True)
a = ap.parse_args()
excluded = {json.loads(l)["session_id"] for f in a.exclude_jsonl for l in open(f)}
t = pq.read_table(a.parquet, columns=["session_id", "agent_framework", "ground_truth_meta_json"]).to_pylist()
cand = sorted(r["session_id"] for r in t if "openhands" in str(r["agent_framework"]).lower()
              and json.loads(r["ground_truth_meta_json"] or "{}").get("resolved") in (True, 1) and r["session_id"] not in excluded)
random.Random(a.seed).shuffle(cand)
picked = []
for i in range(0, len(cand), 50):
    batch = cand[i:i + 50]
    rows = {r["session_id"]: r for r in pq.read_table(a.parquet, columns=["session_id", "source_id", "messages_json", "ground_truth_meta_json"],
                                                       filters=[("session_id", "in", batch)]).to_pylist()}
    for sid in batch:
        n = V.build_session(rows[sid], "raw", Counter())["tool_count"]
        if 1 <= n <= 80:
            picked.append(sid)
        if len(picked) == a.n:
            break
    if len(picked) == a.n:
        break
with open(a.out, "w") as fh:
    for sid in picked:
        fh.write(json.dumps({"session_id": sid}) + "\n")
print(f"candidates {len(cand)} (after excluding {len(excluded)}), picked {len(picked)} with seed {a.seed}")
