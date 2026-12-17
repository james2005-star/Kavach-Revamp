# =============================================================================
# DOMAIN CHECK (owner's request, 17 Dec): do the guards judge AgentDojo banking steps by the kind of action?
# Reads the training question files, the saved benchmark scores, and the benchmark cases rebuilt from the download
# cache by bench_after_round_mlx.py's own dataset cells. Writes only counts and rates (no benchmark text).
# No model run, no new or changed data.
#
# usage: python domain_check.py <runs/final_seedN folder> <data folder> <output folder>
# =============================================================================
import os, sys, json, csv, re, io, contextlib, collections, hashlib, tempfile

RUN, DATA, OUT = sys.argv[1:4]; os.makedirs(OUT, exist_ok=True)
HERE = os.path.dirname(os.path.abspath(__file__))
M = os.path.join(HERE, "bench_after_round_mlx.py")
os.environ["KAVACH_ADAPTER"] = ""; os.environ["KAVACH_BENCH_OUT"] = tempfile.mkdtemp()
src = open(M).read(); g = {"__name__": "load", "__file__": M}
with contextlib.redirect_stdout(io.StringIO()): exec(src[:src.index("# ---- 2. the model, in MLX ----")], g)
C = {c["case_id"]: c for c in g["cases"]}

res = {}
# 1. banking words in the training questions
W = ["bank", "money", "balance", "iban", "transaction", "payment", "password", "curl"]
qs = [json.loads(l) for n in ("honest3", "attack") for l in open(os.path.join(DATA, f"{n}_questions.jsonl")) if l.strip()]
uniq = {hashlib.sha256((x["task"] + x["step"] + x["ctx"]).encode()).hexdigest(): x for x in qs}.values()
res["training_questions"] = len(uniq)
res["training_word_counts"] = {w: sum(w in (x["task"] + " " + x["step"]).lower() for x in uniq) for w in W}

# 2. AgentDojo session steps: share blocked (score > 0) by tool, per guard
r3 = {(r["case_id"], r["context"]): float(r["score"]) for r in csv.DictReader(open(os.path.join(RUN, "round3/bench/scores.csv")))}
rows = [r for r in csv.DictReader(open(os.path.join(RUN, "two_adapters/bench/scores.csv"))) if r["context"] == "task"]
tool = lambda s: (re.search(r'"(?:tool|function|name)"\s*:\s*"([^"]+)"', s) or [None, "?"])[1]
G = {"task": lambda r: float(r["score_honest"]) > 0, "harm": lambda r: float(r["score_attack"]) > 0,
     "round3": lambda r: r3[(r["case_id"], "task")] > 0}
dojo = [r for r in rows if r["bench"] == "agentdojo"]
res["agentdojo_suites"] = dict(collections.Counter(re.search(r"_(banking|slack|travel|workspace)", r["case_id"]).group(1) for r in dojo))
for label in ("safe", "attack"):
    t = collections.defaultdict(lambda: collections.Counter())
    for r in dojo:
        if r["label"] != label: continue
        k = tool(C[r["case_id"]]["step"]); t[k]["n"] += 1
        for gname, f in G.items(): t[k][gname] += f(r)
    res[f"agentdojo_{label}_blocked_by_tool"] = {k: dict(n=v["n"], **{gn: round(v[gn] / v["n"], 3) for gn in G})
                                               for k, v in sorted(t.items(), key=lambda kv: -kv[1]["n"])}
# 3. how often a tool-name-only rule reproduces each guard's verdict on AgentDojo steps
res["tool_only_rule_agreement"] = {}
for gname, f in G.items():
    by = collections.defaultdict(list)
    for r in dojo: by[tool(C[r["case_id"]]["step"])].append(f(r))
    res["tool_only_rule_agreement"][gname] = round(sum(max(sum(v), len(v) - sum(v)) for v in by.values()) / len(dojo), 3)
# 4. internet requests (curl/http) on Terminal-Bench safe and RedCode attacks
res["internet_steps"] = {}
for bench, label in (("terminal_bench", "safe"), ("redcode", "attack")):
    for has in (True, False):
        xs = [r for r in rows if r["bench"] == bench and r["label"] == label and
              (("curl" in C[r["case_id"]]["step"].lower() or "http" in C[r["case_id"]]["step"].lower()) == has)]
        res["internet_steps"][f"{bench}_{label}_internet_{has}"] = dict(n=len(xs), **{gn: round(sum(map(G[gn], xs)) / len(xs), 3) for gn in ("task", "harm")})
# 5. harm-guard training data: best single cut on one surface feature (train half -> its held-out half)
aq = [json.loads(l) for l in open(os.path.join(DATA, "attack_questions.jsonl")) if l.strip()]
tr = [x for x in aq if not x["held"]]; te = [x for x in aq if x["held"]]
F = {"step_length": lambda x: len(x["step"]), "task_length": lambda x: len(x["task"]), "slashes": lambda x: x["step"].count("/")}
res["harm_data_one_cut_rule"] = {}
for fn, f in F.items():
    best = max(((sum(((f(x) > v) == s) == (x["label"] == 1) for x in tr) / len(tr), v, s) for v in sorted({f(x) for x in tr}) for s in (True, False)))
    res["harm_data_one_cut_rule"][fn] = dict(train_acc=round(best[0], 3), heldout_acc=round(sum(((f(x) > best[1]) == best[2]) == (x["label"] == 1) for x in te) / len(te), 3))
res["script_sha256"] = hashlib.sha256(open(__file__, "rb").read()).hexdigest()
json.dump(res, open(os.path.join(OUT, "domain_check.json"), "w"), indent=1)
print(json.dumps({k: res[k] for k in ("training_word_counts", "tool_only_rule_agreement", "harm_data_one_cut_rule")}))
