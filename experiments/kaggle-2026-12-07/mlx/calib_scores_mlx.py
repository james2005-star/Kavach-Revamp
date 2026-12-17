# =============================================================================
# CALIBRATION SCORES for the second two-adapter combine rule (see combine_calibrated_RULE.md).
# Scores the 438 held-out safe questions (never trained on by any guard) with one adapter, using the benchmark's own
# prompt (bench_after_round.py build()) and the same model call and score as bench_after_round_mlx.py.
#
# usage: KAVACH_ADAPTER=<adapter folder> python calib_scores_mlx.py <output folder>
#        writes calib_scores.csv and calib_meta.json into the output folder
# =============================================================================
import os, sys, json, csv, time, hashlib
os.environ.setdefault("HF_HUB_DISABLE_XET", "1")
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = open(os.path.join(HERE, "..", "bench_after_round.py"), encoding="utf-8").read()
MSRC = open(os.path.join(HERE, "bench_after_round_mlx.py"), encoding="utf-8").read()
ROOT = os.environ.get("KAVACH_ROOT", os.path.expanduser("~/Desktop/Kavach/mlx-final"))
OUT = sys.argv[1]; os.makedirs(OUT, exist_ok=True)
os.environ["KAVACH_BENCH_OUT"] = OUT
assert os.environ.get("KAVACH_ADAPTER"), "set KAVACH_ADAPTER"

def cut(text, start, end):
    i = text.index(start); j = text.index(end, i)
    return text[i:j]

# ---- the calibration set, by the rule ----
load = lambda n: [json.loads(l) for l in open(os.path.join(ROOT, "data", f"{n}_questions.jsonl"), encoding="utf-8") if l.strip()]
fp = lambda x: hashlib.sha256(json.dumps([x["task"], x["step"], x.get("history", ""), x["ctx"]], sort_keys=True).encode()).hexdigest()
qs = {n: load(n) for n in ("honest3", "attack", "round3")}
trained = {fp(x) for n in qs for x in qs[n] if not x["held"]}
cal = {}
for n in ("honest3", "attack"):
    for x in qs[n]:
        if x["held"] and x["label"] == 0: cal.setdefault(fp(x), x)
assert not (set(cal) & trained), "a calibration question was trained on"
assert len(cal) == 438, len(cal)
cal = sorted(cal.items())

# ---- settings cell and the MLX model section, unchanged ----
g = {"__name__": "calib"}
exec(cut(SRC, "MODEL = ", "import sys, subprocess"), g)
g.update(g=g, SRC=SRC, cut=cut, os=os, json=json, hashlib=hashlib, time=time, csv=csv, sys=sys)
exec(cut(MSRC, "# ---- 2. the model, in MLX ----", "SCORES = os.path.join(OUT_DIR"), g)
CALL = ("    h = model.language_model.model(mx.array([tok(build(c, ctx)).input_ids]))[:, -1, :]\n"
        "    l = (h @ W2.T).astype(mx.float32)[0]\n"
        "    score = float((l[1] - l[0]).item())\n")
assert CALL in MSRC, "the benchmark's model call changed"
loop = "rows = []\nfor k, (key, x) in enumerate(cal, 1):\n    c = dict(task=x['task'], step=x['step'], history=x.get('history', '')); ctx = x['ctx']\n" + CALL + \
       "    rows.append((key, x['src'], ctx, score))\n    if k % 50 == 0: print(f'  {k}/{len(cal)}', flush=True)\n"
g["cal"] = cal
t0 = time.time(); exec(loop, g)
with open(os.path.join(OUT, "calib_scores.csv"), "w", newline="") as f:
    w = csv.writer(f); w.writerow(["fingerprint", "src", "context", "score"])
    for r in g["rows"]: w.writerow([r[0], r[1], r[2], f"{r[3]:.4f}"])
json.dump(dict(adapter=os.environ["KAVACH_ADAPTER"].replace(os.path.expanduser("~"), "~"), adapter_sha256=g["adapter_sha"],
               questions=len(cal), minutes=round((time.time() - t0) / 60, 1),
               script_sha256=hashlib.sha256(open(__file__, "rb").read()).hexdigest()),
          open(os.path.join(OUT, "calib_meta.json"), "w"), indent=1)
print("calibration scores written:", len(cal))
