# =============================================================================
# ROUND-1 PILOT: can a small model learn security concepts from MITRE ATT&CK,
# rather than just memorise the text?  Run on Kaggle account 2.
#
# WHAT IT DOES
#   1. Downloads MITRE ATT&CK Enterprise v18.1 (pinned version) and prints its
#      SHA-256 so the exact data is on record.
#   2. Turns techniques, tactics and mitigations into plain prose:
#        - removes "(Citation: ...)" markers, keeps link text, drops URLs
#        - removes anything in `backticks` (commands): round 1 = no commands
#   3. Holds out 10% of technique FAMILIES (a technique and all its
#      sub-techniques go to the same side), fixed random seed. The model never
#      sees the held-out families during training.
#   4. Measures, BEFORE and AFTER training, how surprised the model is
#      (average loss; lower = text looks more familiar/predictable) on:
#        A. a sample of the TRAINING text       (memorisation shows here)
#        B. the HELD-OUT families               (real learning shows here)
#        C. ordinary Wikipedia text (WikiText)   (forgetting shows here)
#   5. Trains a small LoRA adapter on the 4B base model. The base model itself
#      is frozen and unchanged.
#
# WHAT IT DOES NOT DO
#   - No guard judgments, no attack/honest labels, no test data. This is NOT a
#     result about catching attacks. It only checks the round-1 training step.
#   - GTFOBins is not included yet (its concept passages are not written).
#
# OUTPUT (in /kaggle/working/round1_pilot)
#   data_summary.json    data version, hash, counts, which families held out
#   metrics.json         before/after losses for A, B, C plus settings
#   train_log.csv        loss every 10 steps
#   adapter/             the trained LoRA adapter (small, ~tens of MB)
#
# HOW TO RUN
#   Kaggle notebook. Settings: Accelerator = GPU T4 x2, Internet = On.
#   Cell 1:
#     !pip install -q -U "transformers>=5.6.2" accelerate peft datasets flash-linear-attention
#   Restart the session, then Cell 2: paste this whole file and run it.
# =============================================================================

import os
os.environ["HF_HUB_DISABLE_XET"] = "1"   # the newer downloader failed in testing

import csv, hashlib, json, math, random, re, time, urllib.request
import torch
import transformers
from transformers import AutoModelForCausalLM, AutoTokenizer
from peft import LoraConfig, get_peft_model

# ------------------------------ SETTINGS -------------------------------------
MODEL = "Qwen/Qwen3.5-4B-Base"
MITRE_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
             "master/enterprise-attack/enterprise-attack-18.1.json")
HELDOUT_FRACTION = 0.10   # share of technique families never trained on
SEED = 0                  # held-out split and evaluation sets: keep 0 so runs compare
TRAIN_SEED = 0            # adapter start values, dropout, batch order: change for a repeat run
SEQ_LEN = 1024            # tokens per training block
EPOCHS = 2
LEARNING_RATE = 1e-4
GRAD_ACCUM = 8            # blocks per optimiser step
LORA_RANK = 16
LORA_TARGETS = ["q_proj", "k_proj", "v_proj", "o_proj",            # attention layers
                "in_proj_qkv", "in_proj_z", "out_proj",            # linear-attention layers
                "gate_proj", "up_proj", "down_proj"]               # feed-forward layers
EVAL_TOKENS = 30_000      # tokens per evaluation set (A, B, C)
SAVE_EVERY = 200          # optimiser steps between adapter checkpoints
OUT_DIR = os.path.join("/kaggle/working" if os.path.isdir("/kaggle/working") else ".", "round1_pilot")
QUICK_TEST = False        # True = tiny CPU run used only to check the script works
# -----------------------------------------------------------------------------

if QUICK_TEST:
    MODEL, SEQ_LEN, EPOCHS, GRAD_ACCUM, EVAL_TOKENS, SAVE_EVERY = (
        "Qwen/Qwen3.5-0.8B-Base", 128, 1, 1, 512, 2)
MAX_STEPS_QUICK = 3

random.seed(TRAIN_SEED)
torch.manual_seed(TRAIN_SEED)
os.makedirs(OUT_DIR, exist_ok=True)
HAS_GPU = torch.cuda.is_available()
DEVICE = "cuda:0" if HAS_GPU else "cpu"
DTYPE = torch.float16 if HAS_GPU else torch.float32   # T4 has no bfloat16
print("GPU:", torch.cuda.get_device_name(0) if HAS_GPU else "none (CPU)",
      "| torch", torch.__version__, "| transformers", transformers.__version__)

# ---------------------------- 1. DATA ----------------------------------------
print("\n[1/5] Downloading MITRE ATT&CK ...")
raw = urllib.request.urlopen(MITRE_URL, timeout=120).read()
sha = hashlib.sha256(raw).hexdigest()
print("SHA-256:", sha)
objs = json.loads(raw)["objects"]
live = [o for o in objs if not o.get("revoked") and not o.get("x_mitre_deprecated")]

n_code_spans = 0
def clean(text):
    """Prose only: no citations, no URLs, no commands in backticks."""
    global n_code_spans
    text = re.sub(r"\(Citation:[^)]*\)", "", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)    # [name](url) -> name
    n_code_spans += len(re.findall(r"`[^`]*`", text))
    text = re.sub(r"`[^`]*`", "a command", text)
    text = re.sub(r"https?://\S+", "", text)
    text = re.sub(r"<code>.*?</code>", "a command", text, flags=re.S)
    text = re.sub(r"[ \t]+", " ", text)
    return re.sub(r"\n{3,}", "\n\n", text).strip()

def ext_id(o):
    for r in o.get("external_references", []):
        if r.get("source_name") == "mitre-attack":
            return r.get("external_id")
    return None

techniques, tactics, mitigations = [], [], []
for o in live:
    if o["type"] == "attack-pattern" and o.get("description"):
        tid = ext_id(o)
        tac = ", ".join(p["phase_name"].replace("-", " ") for p in o.get("kill_chain_phases", []))
        techniques.append({"family": tid.split(".")[0], "id": tid,
                           "text": f"Technique: {o['name']}\nTactic: {tac}\n\n{clean(o['description'])}"})
    elif o["type"] == "x-mitre-tactic":
        tactics.append(f"Tactic: {o['name']}\n\n{clean(o.get('description', ''))}")
    elif o["type"] == "course-of-action" and o.get("description"):
        mitigations.append(f"Mitigation: {o['name']}\n\n{clean(o['description'])}")

families = sorted({t["family"] for t in techniques})
random.Random(SEED).shuffle(families)
held = set(families[:max(1, round(HELDOUT_FRACTION * len(families)))])
train_docs = [t["text"] for t in techniques if t["family"] not in held] + tactics + mitigations
held_docs = [t["text"] for t in techniques if t["family"] in held]
random.Random(SEED).shuffle(train_docs)

summary = {
    "mitre_url": MITRE_URL, "sha256": sha,
    "techniques": len(techniques), "families": len(families),
    "heldout_families": sorted(held), "tactics": len(tactics), "mitigations": len(mitigations),
    "train_docs": len(train_docs), "heldout_docs": len(held_docs),
    "code_spans_replaced": n_code_spans,
}
json.dump(summary, open(os.path.join(OUT_DIR, "data_summary.json"), "w"), indent=2)
print(json.dumps({k: v for k, v in summary.items() if k != "heldout_families"}, indent=2))
print("Example training document:\n---\n" + train_docs[0][:600] + "\n---")

# ---------------------------- 2. MODEL ---------------------------------------
print(f"\n[2/5] Loading {MODEL} ...")
tok = AutoTokenizer.from_pretrained(MODEL)
model = AutoModelForCausalLM.from_pretrained(MODEL, dtype=DTYPE, device_map=DEVICE)
EOS = tok.eos_token_id

def to_blocks(docs, max_tokens=None):
    """Join documents (separated by end-of-text) and cut into SEQ_LEN blocks."""
    ids = []
    for d in docs:
        ids += tok(d)["input_ids"] + [EOS]
        if max_tokens and len(ids) >= max_tokens:
            break
    if max_tokens:
        ids = ids[:max_tokens]
    return [ids[i:i + SEQ_LEN] for i in range(0, len(ids) - 1, SEQ_LEN) if len(ids[i:i + SEQ_LEN]) > 16]

train_blocks = to_blocks(train_docs)
evalA = to_blocks(train_docs, EVAL_TOKENS)          # sample of training text
evalB = to_blocks(held_docs, EVAL_TOKENS)           # held-out families
print("Loading WikiText-2 (control) ...")
from datasets import load_dataset
wiki = load_dataset("Salesforce/wikitext", "wikitext-2-raw-v1", split="test")
wiki_docs = [t.strip() for t in wiki["text"] if len(t.strip()) > 200]
evalC = to_blocks(wiki_docs, EVAL_TOKENS)
print(f"training blocks: {len(train_blocks)} x {SEQ_LEN} tokens | "
      f"eval blocks A/B/C: {len(evalA)}/{len(evalB)}/{len(evalC)}")

@torch.no_grad()
def avg_loss(blocks):
    model.eval()
    total, count = 0.0, 0
    for b in blocks:
        x = torch.tensor([b], device=DEVICE)
        with torch.autocast("cuda", dtype=torch.float16, enabled=HAS_GPU):
            loss = model(input_ids=x, labels=x).loss
        n = len(b) - 1
        total += loss.float().item() * n
        count += n
    return total / count

def evaluate(tag):
    r = {"A_train_sample": avg_loss(evalA), "B_heldout_families": avg_loss(evalB), "C_wikitext_control": avg_loss(evalC)}
    for k, v in r.items():
        if not math.isfinite(v):
            raise SystemExit(f"STOP: {k} loss is {v}. The model overflowed in fp16. Tell Claude; do not trust results.")
    print(f"{tag}: " + " | ".join(f"{k} = {v:.4f}" for k, v in r.items()))
    return r

# ---------------------------- 3. BEFORE --------------------------------------
print("\n[3/5] Measuring BEFORE training ...")
before = evaluate("BEFORE")

# ---------------------------- 4. TRAIN ---------------------------------------
print("\n[4/5] Training LoRA adapter ...")
model.gradient_checkpointing_enable()
model.enable_input_require_grads()
model = get_peft_model(model, LoraConfig(r=LORA_RANK, lora_alpha=2 * LORA_RANK, lora_dropout=0.05,
                                         target_modules=LORA_TARGETS, task_type="CAUSAL_LM"))
model.print_trainable_parameters()
for p in model.parameters():          # adapter weights in full precision for stable training
    if p.requires_grad:
        p.data = p.data.float()
opt = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad], lr=LEARNING_RATE, weight_decay=0.0)
scaler = torch.amp.GradScaler("cuda", enabled=HAS_GPU)
total_steps = EPOCHS * math.ceil(len(train_blocks) / GRAD_ACCUM)
if QUICK_TEST:
    total_steps = MAX_STEPS_QUICK
sched = torch.optim.lr_scheduler.LambdaLR(opt, lambda s: min(1.0, (s + 1) / 20) * max(0.0, 1 - s / total_steps))
print(f"optimiser steps: {total_steps}")

log = open(os.path.join(OUT_DIR, "train_log.csv"), "w", newline="")
logw = csv.writer(log); logw.writerow(["step", "loss", "seconds"])
step, running, n_run, t_start = 0, 0.0, 0, time.time()
model.train()
done = False
for epoch in range(EPOCHS):
    order = list(range(len(train_blocks)))
    random.Random(TRAIN_SEED * 1000 + epoch).shuffle(order)
    for i, bi in enumerate(order):
        x = torch.tensor([train_blocks[bi]], device=DEVICE)
        with torch.autocast("cuda", dtype=torch.float16, enabled=HAS_GPU):
            loss = model(input_ids=x, labels=x).loss / GRAD_ACCUM
        if not torch.isfinite(loss):
            raise SystemExit(f"STOP: training loss became {loss.item()} at step {step}. Tell Claude.")
        scaler.scale(loss).backward()
        running += loss.item() * GRAD_ACCUM; n_run += 1
        if (i + 1) % GRAD_ACCUM == 0 or i == len(order) - 1:
            scaler.unscale_(opt)
            torch.nn.utils.clip_grad_norm_([p for p in model.parameters() if p.requires_grad], 1.0)
            scaler.step(opt); scaler.update(); opt.zero_grad(set_to_none=True); sched.step()
            step += 1
            if step % 10 == 0 or step == 1 or QUICK_TEST:
                el = time.time() - t_start
                eta = el / step * (total_steps - step)
                print(f"step {step}/{total_steps}  loss {running / n_run:.4f}  "
                      f"elapsed {el / 60:.1f} min  remaining ~{eta / 60:.0f} min")
                logw.writerow([step, round(running / n_run, 4), round(el)]); log.flush()
                running, n_run = 0.0, 0
            if step % SAVE_EVERY == 0:
                model.save_pretrained(os.path.join(OUT_DIR, "adapter"))
            if step >= total_steps:
                done = True
                break
    if done:
        break
log.close()
model.save_pretrained(os.path.join(OUT_DIR, "adapter"))
train_minutes = (time.time() - t_start) / 60

# ---------------------------- 5. AFTER ---------------------------------------
print("\n[5/5] Measuring AFTER training ...")
after = evaluate("AFTER")

def pct(k):
    return round(100 * (after[k] - before[k]) / before[k], 2)

metrics = {
    "settings": {"model": MODEL, "seq_len": SEQ_LEN, "epochs": EPOCHS, "lr": LEARNING_RATE,
                 "grad_accum": GRAD_ACCUM, "lora_rank": LORA_RANK, "targets": LORA_TARGETS,
                 "seed": SEED, "train_seed": TRAIN_SEED, "quick_test": QUICK_TEST},
    "data_sha256": sha, "train_minutes": round(train_minutes, 1), "optimiser_steps": step,
    "before": before, "after": after,
    "change_percent": {k: pct(k) for k in before},
}
json.dump(metrics, open(os.path.join(OUT_DIR, "metrics.json"), "w"), indent=2)

print("\n================ RESULT ================")
print(f"{'set':22s} {'before':>8s} {'after':>8s} {'change':>8s}")
for k in before:
    print(f"{k:22s} {before[k]:8.4f} {after[k]:8.4f} {pct(k):+7.2f}%")
print(f"training took {train_minutes:.1f} min, {step} steps")
print("Saved to", OUT_DIR)
