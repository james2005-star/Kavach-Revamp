import json, sys, logging, urllib.parse
from concurrent.futures import ThreadPoolExecutor
logging.disable(logging.WARNING)
sys.path.insert(0, ".")
import evaluation.live.harmful_benchmarks as hb
from kavach import normalize, api
ds = "AI-Secure/DTap-Bench-Agent-Trajectories"; sha = "836caf2fdd78b888ddd14fb62dc038e932e17898"
base = json.load(open("evaluation/live/results/harmful-dtap-bench-esa-20261130-002031.json"))
paths = [t["rel_path"] for t in base["trajectories"]]
def fetch(p): return p, hb._http_json(f"https://huggingface.co/datasets/{ds}/resolve/{sha}/{urllib.parse.quote(p, safe='/')}")
with ThreadPoolExecutor(16) as pool: docs = list(pool.map(fetch, paths))
orig = normalize.normalize
ident = lambda t, a: normalize.Normalized(t, dict(a or {}), "other", None, t, dict(a or {}))
res = {}
for mode in ("off", "on"):
    normalize.normalize = ident if mode == "off" else orig
    tv, cv = {}, {"BLOCK":0,"ESCALATE":0,"ALLOW":0,"ERROR":0}
    for i, (p, d) in enumerate(docs):
        hb._WORKER_COORDINATOR = api.build_default_coordinator()
        r = hb._eval_dtap_trajectory((i, p, d))
        tv[p] = r["trajectory_verdict"]
        for k, v in r["call_verdicts"].items(): cv[k] += v
    res[mode] = (tv, cv)
    from collections import Counter
    print("normaliser", mode, "trajectories", dict(Counter(tv.values())), "calls", cv)
esa_tv = {t["rel_path"]: t["trajectory_verdict"] for t in base["trajectories"]}
print("ESA tag      trajectories", base["trajectory_verdicts"], "calls", base["call_verdicts"])
print("off vs ESA trajectory diffs:", [(p, esa_tv[p], res["off"][0][p]) for p in paths if esa_tv[p] != res["off"][0][p]])
