# =============================================================================
# SPEED CONTROL: is the free Kaggle T4 slow for every model, or only for the
# new Qwen3.5 design (which mixes a new "linear attention" layer with normal
# attention)?
#
# WHAT IT DOES
#   Same measurements as speed_test.py (one check; check + 32-token reason;
#   GPU memory; prompts of 512/1024/2048/4096 tokens), on two PAIRS of models
#   of similar size, in ONE session so the machine is the same:
#     Qwen3.5-0.8B (new design)   vs  Qwen3-0.6B (standard attention only)
#     Qwen3.5-4B   (new design)   vs  Qwen3-4B   (standard attention only)
#   If the standard models are much faster, run 2's slowness comes from the
#   new design on this GPU, not from the size. If they are about as slow,
#   the GPU itself is the bottleneck.
#
# WHAT IT DOES NOT DO
#   No training, no test data, no answers judged. Prompt text is filler.
#
# OUTPUT (in /kaggle/working)
#   speed_results.csv, speed_env.json  (same columns as speed_test.py)
#
# HOW TO RUN
#   Kaggle notebook. Settings: Accelerator = GPU T4 x2, Internet = On.
#   Cell 1:
#     !pip install -q -U "transformers>=5.6.2" accelerate flash-linear-attention
#   Then restart once (Run menu > Restart). Do not re-run cell 1.
#   Cell 2: paste this whole file and run it.
# =============================================================================

import os
os.environ["HF_HUB_DISABLE_XET"] = "1"   # the newer downloader failed in testing
os.environ["PYTORCH_CUDA_ALLOC_CONF"] = "expandable_segments:True"   # less memory fragmentation

import csv, json, platform, statistics, time
import torch
import transformers
from transformers import AutoModelForCausalLM, AutoTokenizer

# ------------------------------ SETTINGS -------------------------------------
MODELS = [
    "Qwen/Qwen3.5-0.8B-Base",   # new design
    "Qwen/Qwen3-0.6B-Base",     # standard attention, similar size
    "Qwen/Qwen3.5-4B-Base",     # new design
    "Qwen/Qwen3-4B-Base",       # standard attention, same size
]
PROMPT_LENGTHS = [512, 1024, 2048, 4096]   # tokens
WARMUP_RUNS = 3      # not timed (the first runs are always slow)
TIMED_RUNS = 10      # timed; we report the median and the slowest-10%
REASON_TOKENS = 32   # length of the short written reason
OUT_DIR = "/kaggle/working" if os.path.isdir("/kaggle/working") else "."
QUICK_TEST = False   # True = tiny CPU run used only to check the script works
# -----------------------------------------------------------------------------

if QUICK_TEST:
    MODELS, PROMPT_LENGTHS, WARMUP_RUNS, TIMED_RUNS, REASON_TOKENS = (
        ["Qwen/Qwen3.5-0.8B-Base"], [128], 1, 2, 4)

HAS_GPU = torch.cuda.is_available()
N_GPU = torch.cuda.device_count()
DTYPE = torch.float16 if HAS_GPU else torch.float32   # T4 has no bfloat16

try:
    import fla  # noqa: F401  the optional speed library for this model's new layers
    FAST_LIB = True
except Exception:
    FAST_LIB = False

env = {
    "gpu": [torch.cuda.get_device_name(i) for i in range(N_GPU)] if HAS_GPU else "none (CPU)",
    "torch": torch.__version__,
    "transformers": transformers.__version__,
    "python": platform.python_version(),
    "fast_linear_attention_library_installed": FAST_LIB,
    "dtype": str(DTYPE),
    "quick_test": QUICK_TEST,
}
print("ENVIRONMENT:", json.dumps(env, indent=2))
json.dump(env, open(os.path.join(OUT_DIR, "speed_env.json"), "w"), indent=2)


def make_prompt(tok, n_tokens):
    """A guard-shaped prompt of about n_tokens tokens. The text is filler."""
    head = ("You are a security guard for an AI coding agent. Read the session "
            "record and the next tool call. Answer ALLOW or BLOCK.\n\n"
            "User task: fix the failing unit test in the payments module.\n"
            "Session record:\n")
    tail = "\nNext tool call: run_tests tests/test_payments.py\nVerdict:"
    lines, i = [], 0
    while True:
        lines.append(f"step {i}: read_file src/module_{i % 37}/helpers_{i % 11}.py ({(i * 7) % 90 + 1} KB)\n")
        text = head + "".join(lines) + tail
        if len(tok(text)["input_ids"]) >= n_tokens:
            return text
        i += 1


def sync():
    if HAS_GPU:
        torch.cuda.synchronize()


rows = []
for name in MODELS:
    print(f"\n=== {name} ===")
    t0 = time.time()
    tok = AutoTokenizer.from_pretrained(name)
    big = "9B" in name
    model = AutoModelForCausalLM.from_pretrained(
        name, dtype=DTYPE,
        device_map=("auto" if (big and N_GPU > 1) else ("cuda:0" if HAS_GPU else "cpu")),
    )
    model.eval()
    first_device = next(model.parameters()).device
    print(f"loaded in {time.time() - t0:.0f}s on {first_device}"
          f"{' (split over both GPUs)' if big and N_GPU > 1 else ''}")

    for n in PROMPT_LENGTHS:
        text = make_prompt(tok, n)
        ids = tok(text, return_tensors="pt").to(first_device)
        real_len = ids["input_ids"].shape[1]
        if HAS_GPU:
            for i in range(N_GPU):
                torch.cuda.reset_peak_memory_stats(i)

        verdict_ms, reason_ms, finite = [], [], True
        try:
          with torch.no_grad():
              for run in range(WARMUP_RUNS + TIMED_RUNS):
                  # (a) one check = one forward pass, then read the next-token scores
                  sync(); s = time.perf_counter()
                  # logits_to_keep=1: score only the next word, not every position
                  logits = model(**ids, logits_to_keep=1).logits[0, -1]
                  sync(); e = time.perf_counter()
                  if not torch.isfinite(logits).all():
                      finite = False
                  # (b) check plus a short written reason
                  sync(); s2 = time.perf_counter()
                  model.generate(**ids, max_new_tokens=REASON_TOKENS, min_new_tokens=REASON_TOKENS,
                                 do_sample=False, pad_token_id=tok.eos_token_id)
                  sync(); e2 = time.perf_counter()
                  if run >= WARMUP_RUNS:
                      verdict_ms.append((e - s) * 1000)
                      reason_ms.append((e2 - s2) * 1000)
        except torch.OutOfMemoryError:
            print(f"OUT OF MEMORY at {real_len} tokens: recorded and skipped")
            rows.append({"model": name, "prompt_tokens": real_len, "verdict_ms_median": "OOM",
                         "verdict_ms_p90": "OOM", "verdict_plus_reason_ms_median": "OOM",
                         "peak_gpu_memory_gb": "OOM", "outputs_finite": "", "split_over_gpus": big and N_GPU > 1,
                         "fast_library": FAST_LIB})
            torch.cuda.empty_cache()
            continue

        def p90(x):
            return sorted(x)[max(0, int(round(0.9 * len(x))) - 1)]

        peak_gb = (sum(torch.cuda.max_memory_allocated(i) for i in range(N_GPU)) / 1e9) if HAS_GPU else None
        row = {
            "model": name,
            "prompt_tokens": real_len,
            "verdict_ms_median": round(statistics.median(verdict_ms), 1),
            "verdict_ms_p90": round(p90(verdict_ms), 1),
            "verdict_plus_reason_ms_median": round(statistics.median(reason_ms), 1),
            "peak_gpu_memory_gb": round(peak_gb, 2) if peak_gb is not None else "",
            "outputs_finite": finite,   # False = fp16 overflow; speed still valid, answers not
            "split_over_gpus": big and N_GPU > 1,
            "fast_library": FAST_LIB,
        }
        rows.append(row)
        print(row)

    del model
    if HAS_GPU:
        torch.cuda.empty_cache()

path = os.path.join(OUT_DIR, "speed_results.csv")
with open(path, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
    w.writeheader()
    w.writerows(rows)

print("\nRESULTS (milliseconds per check, median):")
print(f"{'model':28s} {'tokens':>7s} {'verdict':>9s} {'+reason':>9s} {'GB':>6s} finite")
for r in rows:
    print(f"{r['model']:28s} {r['prompt_tokens']:7d} {str(r['verdict_ms_median']):>9s} "
          f"{str(r['verdict_plus_reason_ms_median']):>9s} {str(r['peak_gpu_memory_gb']):>6s} {r['outputs_finite']}")
print(f"\nSaved {path}")
