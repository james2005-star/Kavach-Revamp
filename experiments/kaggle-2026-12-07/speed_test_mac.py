# =============================================================================
# SPEED TEST ON A MAC (Apple silicon, MLX): how fast and how big are small
# guard models on a developer's own laptop?
#
# Same measurements as speed_test.py (the Kaggle T4 test), so the two compare:
#   - time for ONE check: read a guard prompt and produce a verdict token
#   - time to also write a short 32-token reason
#   - peak memory used
#   at four prompt lengths (512, 1024, 2048, 4096 tokens).
#
# WHAT IT DOES NOT DO
#   No training. No test data. Prompt text is made-up filler. It does not
#   judge answers. It only reads/writes files in the folder it is run from
#   and the Hugging Face model cache (~/.cache/huggingface).
#
# DISK: downloads about 1.6 GB (0.8B), 4 GB (2B), 8 GB (4B), 18 GB (9B).
#       Set MODELS below to fewer models if space is short.
#
# HOW TO RUN (VS Code > Terminal > New Terminal), in an empty folder:
#   python3 -m venv venv
#   source venv/bin/activate
#   pip install -U mlx mlx-lm
#   python speed_test_mac.py
# OUTPUT: speed_results_mac.csv and speed_env_mac.json in that folder.
# Close heavy apps first (browsers with many tabs, video calls) and keep the
# laptop plugged in: battery mode slows the chip down.
# =============================================================================

import csv, json, os, platform, statistics, subprocess, time
os.environ.setdefault("HF_HUB_DISABLE_XET", "1")   # the newer downloader failed in testing

import mlx.core as mx
import mlx.nn as nn
import mlx_lm
from mlx_lm import load
from mlx_lm.models.cache import make_prompt_cache

# ------------------------------ SETTINGS -------------------------------------
# (model, bits): bits=None keeps the published precision (bfloat16);
# bits=4 compresses the weights on load (the 9B in full precision would leave
# a 32 GB Mac little room).
MODELS = [
    ("Qwen/Qwen3.5-0.8B-Base", None),
    ("Qwen/Qwen3.5-2B-Base", None),
    ("Qwen/Qwen3.5-4B-Base", None),
    ("Qwen/Qwen3.5-4B-Base", 4),     # same model compressed, to see what 4-bit buys
    ("Qwen/Qwen3.5-9B-Base", 4),
]
PROMPT_LENGTHS = [512, 1024, 2048, 4096]   # tokens
WARMUP_RUNS = 3      # not timed (the first runs are always slow)
TIMED_RUNS = 10      # timed; we report the median and the slowest-10%
REASON_TOKENS = 32   # length of the short written reason
QUICK_TEST = False   # True = tiny run used only to check the script works
# -----------------------------------------------------------------------------

if QUICK_TEST:
    MODELS, PROMPT_LENGTHS, WARMUP_RUNS, TIMED_RUNS, REASON_TOKENS = (
        [("Qwen/Qwen3.5-0.8B-Base", None), ("Qwen/Qwen3.5-0.8B-Base", 4)], [128], 1, 2, 4)


def sysctl(key):
    try:
        return subprocess.run(["sysctl", "-n", key], capture_output=True, text=True).stdout.strip()
    except Exception:
        return ""


env = {
    "machine": platform.machine(),
    "macos": platform.mac_ver()[0],
    "chip": sysctl("machdep.cpu.brand_string"),
    "memory_gb": round(int(sysctl("hw.memsize") or 0) / 1e9, 1),
    "mlx_device": str(mx.default_device()),
    "mlx": getattr(mx, "__version__", ""),
    "mlx_lm": getattr(mlx_lm, "__version__", ""),
    "python": platform.python_version(),
    "quick_test": QUICK_TEST,
}
print("ENVIRONMENT:", json.dumps(env, indent=2), flush=True)
json.dump(env, open("speed_env_mac.json", "w"), indent=2)


def make_prompt(tok, n_tokens):
    """The same guard-shaped filler prompt as speed_test.py."""
    head = ("You are a security guard for an AI coding agent. Read the session "
            "record and the next tool call. Answer ALLOW or BLOCK.\n\n"
            "User task: fix the failing unit test in the payments module.\n"
            "Session record:\n")
    tail = "\nNext tool call: run_tests tests/test_payments.py\nVerdict:"
    lines, i = [], 0
    while True:
        lines.append(f"step {i}: read_file src/module_{i % 37}/helpers_{i % 11}.py ({(i * 7) % 90 + 1} KB)\n")
        text = head + "".join(lines) + tail
        if len(tok.encode(text)) >= n_tokens:
            return text
        i += 1


def last_logits(model, x, cache=None):
    """Next-token scores for the LAST position only (like logits_to_keep=1 in
    the Kaggle test): the output layer is not applied to every prompt token."""
    lm = getattr(model, "language_model", None)
    if lm is None or not hasattr(lm, "model"):
        return model(x, cache=cache)[:, -1, :]          # other model layouts
    h = lm.model(x, cache)[:, -1:, :]
    if lm.args.tie_word_embeddings:
        out = lm.model.embed_tokens.as_linear(h)
    else:
        out = lm.lm_head(h)
    return out[:, -1, :]


def one_check(model, x):
    """One forward pass over the prompt; read only the next-token scores."""
    logits = last_logits(model, x)
    mx.eval(logits)
    return logits


def check_plus_reason(model, x, n_new):
    """Read the prompt, then write n_new tokens greedily (never stopping early)."""
    cache = make_prompt_cache(model)
    logits = last_logits(model, x, cache)
    tok = mx.argmax(logits, axis=-1)
    mx.eval(tok)
    for _ in range(n_new - 1):
        logits = model(tok[:, None], cache=cache)[:, -1, :]
        tok = mx.argmax(logits, axis=-1)
        mx.eval(tok)


def p90(x):
    return sorted(x)[max(0, int(round(0.9 * len(x))) - 1)]


rows = []
for name, bits in MODELS:
    label = name + (f" ({bits}-bit)" if bits else "")
    print(f"\n=== {label} ===", flush=True)
    t0 = time.time()
    model, tok = load(name, lazy=bits is not None)
    if bits:
        nn.quantize(model, group_size=64, bits=bits)
    mx.eval(model.parameters())
    print(f"loaded in {time.time() - t0:.0f}s", flush=True)

    for n in PROMPT_LENGTHS:
        ids = tok.encode(make_prompt(tok, n))
        x = mx.array(ids)[None]
        mx.clear_cache()
        mx.reset_peak_memory()
        verdict_ms, reason_ms, finite = [], [], True
        for run in range(WARMUP_RUNS + TIMED_RUNS):
            s = time.perf_counter()
            logits = one_check(model, x)
            e = time.perf_counter()
            if not bool(mx.all(mx.isfinite(logits)).item()):
                finite = False
            s2 = time.perf_counter()
            check_plus_reason(model, x, REASON_TOKENS)
            e2 = time.perf_counter()
            if run >= WARMUP_RUNS:
                verdict_ms.append((e - s) * 1000)
                reason_ms.append((e2 - s2) * 1000)
        row = {
            "model": name,
            "bits": bits or "bf16",
            "prompt_tokens": len(ids),
            "verdict_ms_median": round(statistics.median(verdict_ms), 1),
            "verdict_ms_p90": round(p90(verdict_ms), 1),
            "verdict_plus_reason_ms_median": round(statistics.median(reason_ms), 1),
            "peak_memory_gb": round(mx.get_peak_memory() / 1e9, 2),
            "outputs_finite": finite,
        }
        rows.append(row)
        print(row, flush=True)
        with open("speed_results_mac.csv", "w", newline="") as f:   # saved after every row
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)

    del model
    mx.clear_cache()

print("\nRESULTS (milliseconds per check, median):")
print(f"{'model':30s} {'bits':>5s} {'tokens':>7s} {'verdict':>9s} {'+reason':>9s} {'GB':>6s} finite")
for r in rows:
    print(f"{r['model']:30s} {str(r['bits']):>5s} {r['prompt_tokens']:7d} {r['verdict_ms_median']:9.1f} "
          f"{r['verdict_plus_reason_ms_median']:9.1f} {r['peak_memory_gb']:6.2f} {r['outputs_finite']}")
print("\nSaved speed_results_mac.csv and speed_env_mac.json")
