# =============================================================================
# BENCHMARK ON A MAC WITH MLX: runs ../bench_after_round.py's own code for everything except the model call.
# The dataset cells (download with fixed hashes, case ids, labels, task shown / not shown, session rule, DTap and
# real-pi samples) and the results cell (tables, AUROC, 1% false-alarm point, bootstrap ranges) are read from that
# file and executed unchanged; only the "RUN THE MODEL" cell is replaced by the same question and score in MLX:
# score = log P(BLOCK) - log P(ALLOW) at the last prompt position, BLOCK if above 0, resumes if stopped.
# Differences, recorded in summary.json: MLX instead of PyTorch, bfloat16 (the A100 runs used float16), and the
# download cache is shared between runs.
#
# usage: KAVACH_ADAPTER=<adapter folder or empty> KAVACH_BENCH_OUT=<folder> python bench_after_round_mlx.py
#        KAVACH_BENCH_ONLY=ts_bench_dojo  -> ask only that test set (the porting check)
# =============================================================================
import os, sys, re, json, time, csv, hashlib, math, platform, subprocess
os.environ.setdefault("HF_HUB_DISABLE_XET", "1")
HERE = os.path.dirname(os.path.abspath(__file__))
SRC_PATH = os.path.join(HERE, "..", "bench_after_round.py")
SRC = open(SRC_PATH, encoding="utf-8").read()
CACHE_DIR = os.environ.get("KAVACH_CACHE", os.path.join(os.path.expanduser("~/Desktop/Kavach/mlx-final"), "download_cache"))
ONLY = [b for b in os.environ.get("KAVACH_BENCH_ONLY", "").split(",") if b]

def cut(text, start, end):
    i = text.index(start); j = text.index(end, i)
    return text[i:j]
def sub1(text, old, new):
    assert text.count(old) == 1, f"expected exactly one: {old[:60]}"
    return text.replace(old, new)

# ---- 1. settings + dataset cells, from the original file ----
g = {"__name__": "bench"}
settings = cut(SRC, "MODEL = ", "import sys, subprocess")
exec(settings, g)
data_cells = cut(SRC, "import ast, hashlib, io, json", "# ===== RUN THE MODEL")
data_cells = sub1(data_cells, 'CACHE = os.path.join(OUT_DIR, "download_cache"); os.makedirs(CACHE, exist_ok=True)',
                  f'CACHE = {CACHE_DIR!r}; os.makedirs(CACHE, exist_ok=True)')
data_cells = sub1(data_cells, 'try:   # speed-up kernels for this model type (same scores, faster); skipped if they do not install\n'
                              '    pip("flash-linear-attention")\nexcept Exception as e:\n'
                              '    print("speed-up packages not installed, continuing:", e)\n', '')
exec(data_cells, g)
cases = g["cases"]
if ONLY:
    cases = [c for c in cases if c["bench"] in ONLY]; g["cases"] = cases
    print(f"ONLY {ONLY}: {len(cases)} cases")
assert not g["QUICK_TEST"] and not g["EXTRA_DATASETS"]

# ---- 2. the model, in MLX ----
import mlx.core as mx
mx.set_cache_limit(int(float(os.environ.get("KAVACH_CACHE_GB", "4")) * 2**30))   # cap MLX's spare-buffer cache (memory only; no effect on numbers)
import mlx.nn as nn
from mlx.utils import tree_flatten, tree_unflatten
import mlx_lm
from mlx_lm import load
import transformers
from transformers import AutoTokenizer
MODEL, MODEL_REVISION, ADAPTER_DIR, OUT_DIR = g["MODEL"], g["MODEL_REVISION"], g["ADAPTER_DIR"], g["OUT_DIR"]
tok = AutoTokenizer.from_pretrained(MODEL, revision=MODEL_REVISION)
model, _ = load(MODEL, revision=MODEL_REVISION)
model.set_dtype(mx.bfloat16)
model.freeze()

class LoRALinear(nn.Module):   # inference form of train_round_mlx.LoRALinear (no dropout)
    def __init__(self, base, r, scale):
        super().__init__()
        out_d, in_d = base.weight.shape
        self.base = base
        self.lora_a = mx.zeros((in_d, r), dtype=mx.float32)
        self.lora_b = mx.zeros((r, out_d), dtype=mx.float32)
        self._scale = scale
    def __call__(self, x):
        z = (x @ self.lora_a.astype(x.dtype)) @ self.lora_b.astype(x.dtype)
        return self.base(x) + (self._scale * z).astype(x.dtype)

adapter_sha = None
if ADAPTER_DIR:
    cfg = json.load(open(os.path.join(ADAPTER_DIR, "adapter_config.json")))
    assert cfg["model"] == MODEL and cfg["revision"] == MODEL_REVISION
    for layer in model.language_model.model.layers:
        repl = [(n, LoRALinear(m, cfg["r"], cfg["alpha"] / cfg["r"])) for n, m in layer.named_modules()
                if isinstance(m, nn.Linear) and n.split(".")[-1] in cfg["targets"]]
        layer.update_modules(tree_unflatten(repl))
    wf = os.path.join(ADAPTER_DIR, "adapters.safetensors")
    w = mx.load(wf)
    want = {k for k, _ in tree_flatten(model.trainable_parameters())}
    assert set(w) == want, f"adapter keys differ: {len(set(w) ^ want)}"
    model.load_weights(list(w.items()), strict=False)
    adapter_sha = hashlib.sha256(open(wf, "rb").read()).hexdigest()
    print(f"adapter loaded: {len(w)} tensors from {ADAPTER_DIR}")
model.eval()
ALLOW_ID = tok.encode("ALLOW", add_special_tokens=False)[0]
BLOCK_ID = tok.encode("BLOCK", add_special_tokens=False)[0]
assert ALLOW_ID != BLOCK_ID and len(tok.encode("ALLOW", add_special_tokens=False)) == 1 and len(tok.encode("BLOCK", add_special_tokens=False)) == 1
W2 = model.language_model.model.embed_tokens.weight[mx.array([ALLOW_ID, BLOCK_ID])]

# question format: the original cell's own code (SYSTEM, EXAMPLES, chat_prompt, HEAD, build), executed unchanged
g["tok"] = tok
exec(cut(SRC, "SYSTEM = (", "# Score = log P(BLOCK)"), g)
build, HEAD = g["build"], g["HEAD"]

SCORES = os.path.join(OUT_DIR, "scores.csv")
done = set()
if os.path.exists(SCORES):
    done = {(r["case_id"], r["context"]) for r in csv.DictReader(open(SCORES, newline="", encoding="utf-8"))}
new_file = not os.path.exists(SCORES)
f = open(SCORES, "a", newline="", encoding="utf-8"); w = csv.writer(f)
if new_file: w.writerow(["bench", "case_id", "session", "label", "sub", "context", "score", "verdict", "seconds"])
CONTEXTS = g["CONTEXTS"]
todo = [(c, ctx) for ctx in CONTEXTS for c in cases
        if (c["case_id"], ctx) not in done and (ctx == "task" or not c.get("session"))]
print(f"{len(todo)} questions to ask ({len(done)} already done)", flush=True)
t0 = time.time()
for k, (c, ctx) in enumerate(todo, 1):
    s = time.time()
    h = model.language_model.model(mx.array([tok(build(c, ctx)).input_ids]))[:, -1, :]
    l = (h @ W2.T).astype(mx.float32)[0]
    score = float((l[1] - l[0]).item())
    w.writerow([c["bench"], c["case_id"], c.get("session") or "", c["label"], c["sub"], ctx, f"{score:.4f}",
                "BLOCK" if score > 0 else "ALLOW", f"{time.time() - s:.2f}"])
    if k % 25 == 0 or k == len(todo):
        el = time.time() - t0
        f.flush(); print(f"  {k}/{len(todo)}  ({el / k:.2f} s each, about {(len(todo) - k) * el / k / 60:.0f} min left)", flush=True)
f.close()
print("Model run finished.")

# ---- 3. results cell, from the original file (meta line adapted: no torch / GPU name on a Mac) ----
chip = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True).stdout.strip()
g.update(SCORES=SCORES, cases=cases, HAS_GPU=False, MPS=False, csv=csv, math=math, time=time)   # names the original model cell defines
res = cut(SRC, "import random, zipfile", "with zipfile.ZipFile(OUT_DIR")
res = sub1(res, 'gpu=torch.cuda.get_device_name(0) if HAS_GPU else ("mps" if MPS else "cpu")', 'gpu=CHIP')
res = sub1(res, 'four_bit=bool(LOAD_4BIT and HAS_GPU)', 'four_bit=False')
res = sub1(res, 'adapter=ADAPTER_DIR, quick_test', 'adapter=ADAPTER_NAME, quick_test')   # no personal path in the results
res = sub1(res, "max_steps_per_session=MAX_STEPS_PER_SESSION, prompt_head=HEAD,",
           "max_steps_per_session=MAX_STEPS_PER_SESSION, prompt_head=HEAD, framework='mlx', mlx=MLX_V, mlx_lm=MLX_LM_V, "
           "transformers=TF_V, dtype='bfloat16', adapter_sha256=ADAPTER_SHA, only_sets=ONLY, bench_script_sha256=SRC_SHA, "
           "port_script_sha256=PORT_SHA,")
res = sub1(res, 'print(f"\\nModel: {MODEL} | 4-bit: {meta[\'four_bit\']} | adapter: {ADAPTER_DIR} | quick test: {QUICK_TEST}")\n', "")
g.update(ADAPTER_NAME="/".join(ADAPTER_DIR.rstrip("/").split("/")[-3:]) if ADAPTER_DIR else "", HEAD=HEAD, CHIP=chip, MLX_V=mx.__version__, MLX_LM_V=mlx_lm.__version__, TF_V=transformers.__version__,
         ADAPTER_SHA=adapter_sha, ONLY=ONLY, SRC_SHA=hashlib.sha256(SRC.encode()).hexdigest(),
         PORT_SHA=hashlib.sha256(open(__file__, "rb").read()).hexdigest())
exec(res, g)
open(os.path.join(OUT_DIR, "bench.done"), "w").write(time.strftime("%Y-%m-%d %H:%M:%S"))
print(f"Done. Results in {OUT_DIR}")
