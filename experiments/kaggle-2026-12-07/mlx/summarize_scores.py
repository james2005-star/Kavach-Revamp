# =============================================================================
# SUMMARY TABLE FROM AN EXISTING scores.csv, WITHOUT RUNNING THE MODEL.
# The two-adapter guard has no model run of its own (combine_adapters.py takes the larger of the two adapters' scores),
# so bench_after_round_mlx.py never writes its summary. This script executes ../bench_after_round.py's own results
# code (tables, AUROC, 1% false-alarm point, bootstrap ranges), unchanged, on a scores.csv that already exists.
# Only the "meta" record differs: it is copied from the summaries of the run(s) the scores came from.
#
# usage: python summarize_scores.py <folder with scores.csv> <source summary.json> [<second source summary.json>]
#        one source  -> re-makes that run's own summary (used as the check: the numbers must come out identical)
#        two sources -> the two-adapter guard (task adapter first, harm adapter second)
#        writes summary.json and summary.md into the folder
# =============================================================================
import os, sys, json, csv, math, time, hashlib
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = open(os.path.join(HERE, "..", "bench_after_round.py"), encoding="utf-8").read()
OUT_DIR = sys.argv[1]
metas = [json.load(open(p))["meta"] for p in sys.argv[2:4]]
assert 1 <= len(metas) <= 2

def cut(text, start, end):
    i = text.index(start); j = text.index(end, i)
    return text[i:j]

SAME = ["model", "revision", "four_bit", "quick_test", "gpu", "extra_datasets", "cases_per_set", "max_steps_per_session",
        "prompt_head", "framework", "mlx", "mlx_lm", "transformers", "dtype", "only_sets", "bench_script_sha256",
        "port_script_sha256"]
for k in SAME:   # two source runs must have asked the same questions in the same way
    assert all(m[k] == metas[0][k] for m in metas), f"the source runs differ in {k}"
assert metas[0]["bench_script_sha256"] == hashlib.sha256(SRC.encode()).hexdigest(), "bench_after_round.py changed since the source run"

SCORES = os.path.join(OUT_DIR, "scores.csv")
os.environ["KAVACH_ADAPTER"] = ""; os.environ["KAVACH_BENCH_OUT"] = OUT_DIR   # the settings cell reads these two
g = {"__name__": "summary"}
exec(cut(SRC, "MODEL = ", "import sys, subprocess"), g)   # the original settings cell (CONTEXTS, session limit, ...)
assert g["MODEL"] == metas[0]["model"] and g["MODEL_REVISION"] == metas[0]["revision"] and not g["QUICK_TEST"]
g.update(SCORES=SCORES, csv=csv, math=math, time=time, json=json, os=os)
res = cut(SRC, "import random, zipfile", "with zipfile.ZipFile(OUT_DIR")
tables, rest = res[:res.index("meta = dict(")], res[res.index("meta = dict("):]
write = cut(rest, "json.dump(dict(meta=meta, summary=summary)", "print(f\"\\nModel:")
exec(tables, g)   # the original tables code, unchanged

rows = g["rows"]
per_set = {}
for r in rows:
    if r["context"] == "task": per_set[r["bench"]] = per_set.get(r["bench"], 0) + 1
assert per_set == metas[0]["cases_per_set"], "scores.csv does not hold the source run's cases"
meta = {k: metas[0][k] for k in SAME}
if len(metas) == 1:
    meta.update(adapter=metas[0]["adapter"], adapter_sha256=metas[0]["adapter_sha256"], median_seconds=metas[0]["median_seconds"])
else:
    meta.update(adapter=[m["adapter"] for m in metas], adapter_sha256=[m["adapter_sha256"] for m in metas],
                median_seconds=[m["median_seconds"] for m in metas],
                combined_by=os.environ.get("KAVACH_COMBINED_BY") or
                            "combine_adapters.py: score = the larger of the two adapters' scores; no model run of its own",
                summary_script_sha256=hashlib.sha256(open(__file__, "rb").read()).hexdigest())
g["meta"] = meta
exec(write, g)    # the original lines that write summary.json and summary.md
