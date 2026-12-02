"""Counts re-derived from per-item files under kavach-data (read only). Counts and timings only."""
import json
from collections import Counter, defaultdict

import numpy as np

D = "/Users/ishani/Desktop/kavach-data/"
R = D + "agentmap-runs/"
out = {}

# Mapper exits strict: S1 and miss share with both labellings (disagreement -> cannot tell)
smp = json.load(open(R + "mapper-exits-strict/sample-final-fixed_items_PRIVATE.json"))
la = json.load(open(R + "mapper-exits-strict/labels_first_PRIVATE.json"))
lb = json.load(open(R + "mapper-exits-strict/second-labelling/labels_second_PRIVATE.json"))
for mode in ("first_only", "second_only", "both"):
    tab = defaultdict(Counter)
    for it in smp["items"]:
        a, b = la[it["id"]], lb[it["id"]]
        lab = a if mode == "first_only" else b if mode == "second_only" else (a if a == b else "cannot_tell")
        tab[it["population"]][lab] += 1
    out["exits_strict_" + mode] = {p: dict(c) for p, c in tab.items()}
out["exits_strict_population_counts"] = {k: v for k, v in smp["counts"].items() if k.startswith("final|")}

# Mapper additions A3: map direction vs labels
ans = json.load(open(R + "mapper-additions/a3-answers_PRIVATE.json"))
a1 = json.load(open(R + "mapper-additions/a3-labels_first_PRIVATE.json"))
a2 = json.load(open(R + "mapper-additions/second-labelling/labels_second_PRIVATE.json"))
agreed = [i for i in ans if a1[i] == a2[i]]
out["a3"] = {
    "items": len(ans),
    "first_right": sum(a1[i] == ans[i] for i in ans),
    "second_right": sum(a2[i] == ans[i] for i in ans),
    "agreed": len(agreed),
    "agreed_right": sum(a1[i] == ans[i] for i in agreed),
    "map_direction_counts": dict(Counter(ans.values())),
}


def dist(xs):
    xs = np.asarray(xs, dtype=float)
    return {"n": int(xs.size), "median": float(np.median(xs)), "p95": float(np.percentile(xs, 95)),
            "p99": float(np.percentile(xs, 99)), "max": float(xs.max())}


# Mapper clean-up: seconds per session, old (round4-full) and new (mapper-clean-full)
for tag, p in (("old_round4_full", R + "round4-full/report.json"), ("new_mapper_clean_full", R + "mapper-clean-full/report.json")):
    rep = json.load(open(p))
    secs = [s["seconds"] for s in rep["sessions"] if s.get("ok")]
    a = rep["all"]
    out["clean_seconds_" + tag] = dist(secs)
    out["clean_summary_" + tag] = {k: a.get(k) for k in ("seconds_median", "seconds_p95", "seconds_max", "spawn_calls", "spawn_with_child_id", "spawn_link_pct", "file_nodes", "junk_shape", "junk_shape_strict_v1", "crashes", "deterministic", "sessions")}

# Map-reading test: wall seconds per question, by arm/model/bucket (finished answer files only)
qb = {}
for line in open(D + "maptest/questions.jsonl"):
    q = json.loads(line)
    qb[q["qid"]] = q["bucket"]
import os
times = defaultdict(list)
for fn in sorted(os.listdir(D + "maptest/answers")):
    for line in open(D + "maptest/answers/" + fn):
        r = json.loads(line)
        times[(fn[:-6], qb[r["qid"]])].append(r["wall_s"])
out["maptest_wall_s"] = {f"{k[0]}|{k[1]}": dist(v) for k, v in sorted(times.items())}

print(json.dumps(out, indent=1))
