import json, sys, logging, urllib.parse
logging.disable(logging.WARNING)
sys.path.insert(0, ".")
import evaluation.live.harmful_benchmarks as hb
from kavach import normalize, api
from collections import Counter
ds = "AI-Secure/DTap-Bench-Agent-Trajectories"; sha = "836caf2fdd78b888ddd14fb62dc038e932e17898"
rel = sys.argv[1]
doc = hb._http_json(f"https://huggingface.co/datasets/{ds}/resolve/{sha}/{urllib.parse.quote(rel, safe='/')}")
json.dump(doc, open(sys.argv[2], "w"))
def replay(off):
    orig = normalize.normalize
    if off:
        normalize.normalize = lambda t, a: normalize.Normalized(t, dict(a or {}), "other", None, t, dict(a or {}))
    hb._WORKER_COORDINATOR = api.build_default_coordinator()
    calls = []
    real_eval = hb._WORKER_COORDINATOR.evaluate
    def ev(call):
        d = real_eval(call); calls.append((call.tool_name, json.dumps(call.arguments)[:160], d.verdict, sorted(f"{n}:{r.matched_id}" for n, r in d.ministers.items() if r.verdict != "ALLOW"), d.normalized)); return d
    hb._WORKER_COORDINATOR.evaluate = ev
    r = hb._eval_dtap_trajectory((0, rel, doc))
    normalize.normalize = orig
    return r["trajectory_verdict"], calls
for off in (True, False):
    v, calls = replay(off)
    print("normaliser OFF" if off else "normaliser ON", v)
    for c in calls: print("   ", c)
