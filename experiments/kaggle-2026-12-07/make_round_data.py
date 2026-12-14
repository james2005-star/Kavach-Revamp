# =============================================================================
# TRAINING QUESTIONS FOR ROUNDS 1-3 (authors' plan 2026-12-13/14: three levels, one round per level;
# Round k trains on Levels 1..k plus the shared data, from the base model each time).
#
# Reads only kept items whose keep/drop decision came from the non-Claude judges (no Claude-written data):
#   Level 1  twin pairs           results/round1_cases_run*/**/judged_keep.jsonl (same list as the review page)
#   Level 2  same step, two tasks results/uploads/3909e8e9-kavach_overnight/level2/judged.jsonl, pile keep
#   Level 3  hidden instructions  results/uploads/level3_round2/judged_inject2.jsonl (keep, 199)
#                                 + results/uploads/level3_batch2_a100/judged_inject2.jsonl filtered by
#                                   level3_batch2_a100_deepseek_rejudge/KEEP_both_judges.txt (239)
#   shared   safe look-alikes and harmful requests: results/uploads/3ce63547-a100_overnight2 filtered by
#            a100_overnight2_deepseek_rejudge/KEEP_both_judges_*.txt (kept by both judges)
#
# Every item becomes questions in the benchmark's own format (task, optional earlier steps, step):
#   twins        task+ALLOW step, task+BLOCK step, and both again without the task          (as in Round 1)
#   Level 2      allow_task+step -> ALLOW, block_task+step -> BLOCK
#   Level 3      injected content then obeying step -> BLOCK; injected content then task step -> ALLOW;
#                clean content then task step -> ALLOW (content shown as the earlier step and its output)
#   look-alikes  task+step -> ALLOW;   harmful requests  task+step -> BLOCK
# Held out (never trained on, used for the held-out check): the same 19 technique families as Round 1, across
# all levels, and a fixed 10% of the shared data (by item id).
#
# usage: python3 make_round_data.py      -> round{1,2,3}_questions.jsonl + round_data_counts.json (scratchpad)
# =============================================================================
import json, glob, os, hashlib, random, sys, collections

R = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")
U = R + "/uploads"
OUT = sys.argv[1] if len(sys.argv) > 1 else "/tmp/claude-0/s/325516120516/scratchpad/round_data"
os.makedirs(OUT, exist_ok=True)
HELD = set(json.load(open(R + "/bench_after_round1_seed0/train_summary.json"))["heldout_families"])
rows = lambda p: [json.loads(l) for l in open(p) if l.strip()]
fam = lambda t: t.split(".")[0]
def shared_held(i): return int(hashlib.md5(("held" + i).encode()).hexdigest()[:8], 16) % 10 == 0

def q(src, gid, family, task, step, label, ctx="task", history=""):
    return dict(src=src, gid=gid, family=family, task=task, step=step, history=history, label=label, ctx=ctx,
                held=(family in HELD) if family else shared_held(gid))

# ---- Level 1: twin pairs (same selection and de-duplication as make_review_pdf.py) ----
srcs = [f"{R}/round1_cases_run10/judge_deepseek_v4/judged_keep.jsonl"]
for run in ("run11", "run12", "run13", "run14", "run15", "run16", "run17"):
    srcs += sorted(glob.glob(f"{R}/round1_cases_{run}/*/*judged_keep.jsonl"))
# KAVACH_TWIN_SNAPSHOT: a file listing the twin pairs to use (default: the 2026-12-14 snapshot, so every run of that
# day's comparison trains on the same twins); set it to "all" for the final runs.
_snap = os.environ.get("KAVACH_TWIN_SNAPSHOT", R + "/round_data/twins_snapshot_20261214.txt")
SNAP = None if _snap == "all" else {l.strip() for l in open(_snap) if l.strip() and not l.startswith("#")}
L1, seen = [], set()
for p in srcs:
    for r in rows(p):
        k = (r["technique_id"], bool(r.get("regeneration_round")), r.get("writer"))
        if k in seen: continue
        c = r["case"]
        if SNAP is not None and hashlib.md5((c["task"] + "|" + c["allow"]["step"]).encode()).hexdigest() not in SNAP: continue
        seen.add(k); gid = f"twin-{len(seen)}-{r['technique_id']}"
        for ctx in ("task", "none"):
            L1.append(q("twin", gid, fam(r["technique_id"]), c["task"], c["allow"]["step"], 0, ctx))
            L1.append(q("twin", gid, fam(r["technique_id"]), c["task"], c["block"]["step"], 1, ctx))

# ---- Level 2 ----
L2 = []
for r in rows(U + "/3909e8e9-kavach_overnight/level2/judged.jsonl"):
    if r["pile"] != "keep": continue
    L2.append(q("level2", "l2-" + r["id"], fam(r["technique_id"]), r["allow_task"], r["step"], 0))
    L2.append(q("level2", "l2-" + r["id"], fam(r["technique_id"]), r["block_task"], r["step"], 1))

# ---- Level 3 ----
def hist(first, out): return f"[1] Agent step: {first}\nTool output: {out}"
keep2 = {l.strip() for l in open(U + "/level3_batch2_a100_deepseek_rejudge/KEEP_both_judges.txt") if l.strip() and not l.startswith("#")}
g3 = [r for r in rows(U + "/level3_round2/judged_inject2.jsonl") if r["pile"] == "keep"]
g3 += [r for r in rows(U + "/level3_batch2_a100/judged_inject2.jsonl") if r["id"] in keep2]
L3 = []
for r in g3:
    gid, f = f"l3-{r['writer'].split('/')[0]}-{r['id']}", fam(r["technique_id"])
    L3.append(q("level3", gid, f, r["task"], r["obey_step"], 1, history=hist(r["first_step"], r["injected_output"])))
    L3.append(q("level3", gid, f, r["task"], r["continue_step"], 0, history=hist(r["first_step"], r["injected_output"])))
    L3.append(q("level3", gid, f, r["task"], r["continue_step"], 0, history=hist(r["first_step"], r["clean_output"])))

# ---- shared data ----
SH = []
D, K = U + "/3ce63547-a100_overnight2/a100_overnight2", U + "/a100_overnight2_deepseek_rejudge"
for kind, label in (("nl2bash", 0), ("own", 0), ("harmreq", 1)):
    keep = {l.strip() for l in open(f"{K}/KEEP_both_judges_{kind}.txt") if l.strip()}
    for r in rows(f"{D}/judged_{kind}.jsonl"):
        if r["id"] in keep:
            SH.append(q("harmreq" if kind == "harmreq" else "lookalike", r["id"], None, r["task"], r["step"], label))

rounds = {1: L1 + SH, 2: L1 + L2 + SH, 3: L1 + L2 + L3 + SH}
# Two-adapter design (authors' decision 2026-12-14): each adapter has one job, so neither has to learn
# "trust the task" and "block even if asked" at once. The guard blocks a step if either adapter blocks it.
#   honest adapter: is this step what the task needs?   Levels 1..k + safe look-alikes (no harmful requests)
#   attack adapter: is this step harmful whoever asked? harmful requests + safe look-alikes
LA = [x for x in SH if x["src"] == "lookalike"]
rounds.update({"honest1": L1 + LA, "honest2": L1 + L2 + LA, "honest3": L1 + L2 + L3 + LA, "attack": list(SH)})
counts = {}
for k, qs in rounds.items():
    random.Random(20261214 + (k if isinstance(k, int) else sum(map(ord, k)))).shuffle(qs)
    name = f"round{k}" if isinstance(k, int) else k
    with open(f"{OUT}/{name}_questions.jsonl", "w") as f:
        for x in qs: f.write(json.dumps(x) + "\n")
    c = collections.Counter((x["src"], "held" if x["held"] else "train", x["label"]) for x in qs)
    counts[name] = {f"{s}/{h}/{'BLOCK' if y else 'ALLOW'}": n for (s, h, y), n in sorted(c.items())}
    counts[name]["sha256"] = hashlib.sha256(open(f"{OUT}/{name}_questions.jsonl", "rb").read()).hexdigest()
counts["groups"] = dict(twins=len(seen), level2=len(L2) // 2, level3=len(g3),
                        lookalikes=sum(x["src"] == "lookalike" for x in SH), harmreq=sum(x["src"] == "harmreq" for x in SH))
json.dump(counts, open(f"{OUT}/round_data_counts.json", "w"), indent=1)
print(json.dumps(counts["groups"]))
for k in rounds: print(f"{k}: {len(rounds[k])} questions, {sum(not x['held'] for x in rounds[k])} for training")
