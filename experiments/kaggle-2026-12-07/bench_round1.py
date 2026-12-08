# =============================================================================
# BENCHMARKS AFTER ROUND 1: published security question sets, before vs after.
# Run on Kaggle (GPU T4, Internet On) in the session that holds the round-1
# adapter. If that session was stopped, re-run round1_pilot.py first.
#
# WHAT IT DOES
#   Answers every question twice with the same base model:
#     "before" = adapter SWITCHED OFF (the base model is frozen, so this is
#                exactly the model before round 1)
#     "after"  = adapter SWITCHED ON
#   The answer is the option letter (A-D) the model scores highest. Nothing is
#   generated, so scoring is objective.
#
# QUESTION SETS (downloaded at pinned versions; file SHA-256 checked)
#   CTIBench CTI-MCQ (2,500 MITRE ATT&CK questions), split by our round-1 data:
#     cti_studied : questions about technique families IN round-1 training
#     cti_unseen  : questions about the 22 HELD-OUT families (never trained on)
#     cti_other   : questions about mitigations, groups, software, etc.
#   CyberMetric-500 : general cybersecurity knowledge
#   SecQA v1+v2 test: general computer-security questions
#
# STATISTICS (per set)
#   accuracy before and after; change with a 95% bootstrap interval;
#   McNemar exact test on the questions that flipped (paired, same questions).
#
# OUTPUT (in /kaggle/working/bench_round1)
#   bench_summary.json   per set: n, before, after, change, 95% CI, p-value
#   bench_answers.csv    every question: set, correct letter, before, after
# =============================================================================
import os
os.environ["HF_HUB_DISABLE_XET"] = "1"
print("Starting: loading libraries (this can take a minute) ...", flush=True)
import csv, hashlib, io, json, math, random, re, time, urllib.request
import torch
from transformers import AutoModelForCausalLM, AutoTokenizer

# ------------------------------ SETTINGS -------------------------------------
MODEL = "Qwen/Qwen3.5-4B-Base"
ADAPTER_DIR = "/kaggle/working/round1_pilot/adapter"   # if missing, a saved version attached
                                                       # as Input is searched for automatically
ADAPTER_SHA256 = "0e606f82f71f23b53cb6a4b63c1412c213d07b357e7f89325529f53f680ac001"  # round-1 run 1
OUT_DIR = os.path.join("/kaggle/working" if os.path.isdir("/kaggle/working") else ".", "bench_round1")
BOOTSTRAP = 2000
SEED = 0
QUICK_TEST = False      # True = tiny CPU run used only to check the script works
QUICK_PER_SET = 6
# -----------------------------------------------------------------------------
if QUICK_TEST:
    MODEL, ADAPTER_DIR, BOOTSTRAP = "Qwen/Qwen3.5-0.8B-Base", "./round1_pilot/adapter", 200
    ADAPTER_SHA256 = None

# Find the adapter: this session's output first, then any attached saved version.
if not os.path.isdir(ADAPTER_DIR):
    import glob
    hits = sorted(glob.glob("/kaggle/input/**/round1_pilot/adapter/adapter_config.json", recursive=True))
    if not hits:
        raise SystemExit(f"No adapter at {ADAPTER_DIR}, and none under /kaggle/input. "
                         "Attach the saved round-1 notebook version as Input, or re-run round1_pilot.py.")
    ADAPTER_DIR = os.path.dirname(hits[0])
print(f"Adapter folder: {ADAPTER_DIR}", flush=True)
if not ADAPTER_DIR.startswith("/kaggle/input"):
    print("Adapter trained in this session (fingerprint check skipped).", flush=True)
if ADAPTER_SHA256 and ADAPTER_DIR.startswith("/kaggle/input"):   # check only the saved run-1 adapter
    _h = hashlib.sha256()
    with open(os.path.join(ADAPTER_DIR, "adapter_model.safetensors"), "rb") as _f:
        for _b in iter(lambda: _f.read(1 << 20), b""):
            _h.update(_b)
    if _h.hexdigest() != ADAPTER_SHA256:
        raise SystemExit(f"Adapter fingerprint mismatch: {_h.hexdigest()} (expected {ADAPTER_SHA256}).")
    print("Adapter fingerprint OK (matches round-1 run 1).", flush=True)

# Families held out of round 1 (from round1_pilot data_summary.json, seed 0).
HELDOUT = set("T1030 T1048 T1091 T1098 T1114 T1133 T1207 T1216 T1217 T1220 T1496 "
              "T1534 T1546 T1557 T1568 T1602 T1648 T1652 T1666 T1668 T1673 T1680".split())

FILES = {  # name: (url at pinned revision, expected sha256)
    "cti-mcq.tsv": ("https://huggingface.co/datasets/AI4Sec/cti-bench/resolve/"
                    "9237e1636ee3e168fbe5ebdcc1c571de0525e568/cti-mcq.tsv",
                    "11e0af8db2dae9706c6e79901d2390bcdf9746e8feccbd9ba10682df649bcc6a"),
    "CyberMetric-500-v1.json": ("https://huggingface.co/datasets/tihanyin/CyberMetric/resolve/"
                                "32759c2fa90274706219e1cf946cadff93da52e3/CyberMetric-500-v1.json",
                                "036747c989da9f38f39a6b33fa2d5ab14147c928df0274217bbecab20be88faa"),
    "secqa_v1_test.csv": ("https://huggingface.co/datasets/zefang-liu/secqa/resolve/"
                          "d00a07484283be5602e2bae36dbefdaaf555a9fb/data/secqa_v1_test.csv",
                          "9a333f23d89d0d3d6e883e5ab3be474327d4f57d2684c3d1ada787d510738bfd"),
    "secqa_v2_test.csv": ("https://huggingface.co/datasets/zefang-liu/secqa/resolve/"
                          "d00a07484283be5602e2bae36dbefdaaf555a9fb/data/secqa_v2_test.csv",
                          "b04f92a17b278e9765fa262103fa4127905fbae46d9eaf54f5444f986fc9c722"),
}

def fetch(name):
    url, want = FILES[name]
    raw = urllib.request.urlopen(url, timeout=120).read()
    got = hashlib.sha256(raw).hexdigest()
    assert got == want, f"{name}: file changed (sha256 {got}); stop and tell Claude."
    return raw.decode("utf-8")

print("[1/4] Downloading question sets (pinned versions) ...")
csv.field_size_limit(10**8)
items = []   # each: dict(set, id, question, options[4], answer)
for row_i, r in enumerate(csv.DictReader(io.StringIO(fetch("cti-mcq.tsv")), delimiter="\t")):
    m = re.search(r"/techniques/(T\d{4})", r["URL"])
    s = ("cti_unseen" if m.group(1) in HELDOUT else "cti_studied") if m else "cti_other"
    items.append({"set": s, "id": f"cti{row_i}", "question": r["Question"],
                  "options": [r["Option A"], r["Option B"], r["Option C"], r["Option D"]],
                  "answer": r["GT"].strip().upper()})
for i, q in enumerate(json.loads(fetch("CyberMetric-500-v1.json"))["questions"]):
    items.append({"set": "cybermetric500", "id": f"cm{i}", "question": q["question"],
                  "options": [q["answers"][L] for L in "ABCD"], "answer": q["solution"].strip().upper()})
for v in ("v1", "v2"):
    for i, r in enumerate(csv.DictReader(io.StringIO(fetch(f"secqa_{v}_test.csv")))):
        items.append({"set": "secqa", "id": f"sq{v}_{i}", "question": r["Question"],
                      "options": [r[L] for L in "ABCD"], "answer": r["Answer"].strip().upper()})
items = [q for q in items if q["answer"] in ("A", "B", "C", "D")]
SETS = ["cti_studied", "cti_unseen", "cti_other", "cybermetric500", "secqa"]
if QUICK_TEST:
    items = [q for s in SETS for q in [x for x in items if x["set"] == s][:QUICK_PER_SET]]
for s in SETS:
    print(f"  {s:15s} {sum(q['set'] == s for q in items):5d} questions")

SHOTS = ("Answer each multiple-choice question with the letter of the best option.\n\n"
         "Question: Which of these is a fruit?\nA. Carrot\nB. Apple\nC. Potato\nD. Onion\nAnswer: B\n\n"
         "Question: What colour is a clear daytime sky?\nA. Blue\nB. Green\nC. Red\nD. Black\nAnswer: A\n\n")
def prompt(q):
    opts = "".join(f"{L}. {o}\n" for L, o in zip("ABCD", q["options"]))
    return f"{SHOTS}Question: {q['question']}\n{opts}Answer:"

print("\n[2/4] Loading model and adapter ...")
HAS_GPU = torch.cuda.is_available()
DEVICE = "cuda:0" if HAS_GPU else "cpu"
tok = AutoTokenizer.from_pretrained(MODEL)
model = AutoModelForCausalLM.from_pretrained(MODEL, dtype=torch.float16 if HAS_GPU else torch.float32,
                                             device_map=DEVICE)
from peft import PeftModel
if not os.path.isdir(ADAPTER_DIR):
    raise SystemExit(f"No adapter at {ADAPTER_DIR}. Re-run round1_pilot.py in this session first.")
model = PeftModel.from_pretrained(model, ADAPTER_DIR)
model.eval()
LETTER_IDS = [tok.encode(" " + L, add_special_tokens=False)[-1] for L in "ABCD"]

@torch.no_grad()
def answer(q):
    ids = tok(prompt(q), return_tensors="pt").to(DEVICE)
    logits = model(**ids, logits_to_keep=1).logits[0, -1].float()
    return "ABCD"[int(logits[LETTER_IDS].argmax())]

def run(label):
    out, t0 = {}, time.time()
    for i, q in enumerate(items):
        out[q["id"]] = answer(q)
        if (i + 1) % 250 == 0:
            el = time.time() - t0
            print(f"  {label}: {i + 1}/{len(items)}  ~{el / (i + 1) * (len(items) - i - 1) / 60:.0f} min left")
    return out

print("\n[3/4] Answering: BEFORE (adapter off), then AFTER (adapter on) ...")
with model.disable_adapter():
    before = run("before")
after = run("after")

def mcnemar_p(b, c):
    """Exact two-sided McNemar p-value: b = right->wrong, c = wrong->right."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return min(1.0, 2 * tail)

print("\n[4/4] Results")
rng = random.Random(SEED)
summary = {"model": MODEL, "adapter": ADAPTER_DIR, "files": {k: v[1] for k, v in FILES.items()}, "sets": {}}
print(f"{'set':15s} {'n':>5s} {'before':>8s} {'after':>8s} {'change':>8s} {'95% CI':>17s} {'p':>8s}")
for s in SETS + ["ALL"]:
    qs = [q for q in items if s == "ALL" or q["set"] == s]
    rb = [before[q["id"]] == q["answer"] for q in qs]
    ra = [after[q["id"]] == q["answer"] for q in qs]
    n = len(qs)
    b_acc, a_acc = sum(rb) / n, sum(ra) / n
    diffs = [int(a) - int(b) for a, b in zip(ra, rb)]
    boots = sorted(sum(rng.choice(diffs) for _ in range(n)) / n for _ in range(BOOTSTRAP))
    lo, hi = boots[int(0.025 * BOOTSTRAP)], boots[int(0.975 * BOOTSTRAP) - 1]
    b_flip = sum(1 for x, y in zip(rb, ra) if x and not y)
    c_flip = sum(1 for x, y in zip(rb, ra) if y and not x)
    p = mcnemar_p(b_flip, c_flip)
    summary["sets"][s] = {"n": n, "before": round(b_acc, 4), "after": round(a_acc, 4),
                          "change": round(a_acc - b_acc, 4), "ci95": [round(lo, 4), round(hi, 4)],
                          "right_to_wrong": b_flip, "wrong_to_right": c_flip, "mcnemar_p": round(p, 5)}
    print(f"{s:15s} {n:5d} {100 * b_acc:7.1f}% {100 * a_acc:7.1f}% {100 * (a_acc - b_acc):+7.1f} "
          f"[{100 * lo:+6.1f}, {100 * hi:+6.1f}] {p:8.4f}")
print("(change in percentage points; p < 0.05 means the change is unlikely to be chance)")

os.makedirs(OUT_DIR, exist_ok=True)
json.dump(summary, open(os.path.join(OUT_DIR, "bench_summary.json"), "w"), indent=2)
with open(os.path.join(OUT_DIR, "bench_answers.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["id", "set", "correct", "before", "after"])
    for q in items:
        w.writerow([q["id"], q["set"], q["answer"], before[q["id"]], after[q["id"]]])
print("Saved to", OUT_DIR)
