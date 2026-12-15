# Final training and testing on the Mac: full handoff

Written 2026-12-16 for a fresh session on the owner's Mac (Apple M1 Max, 32 GB). Read all of it before doing anything.
You run the final training and testing yourself and talk to the owner directly. Nobody relays for you.

## 1. The project in one paragraph
Paper for COMPSAC 2027: "Security Shouldn't Cost a Token: A Small Local Guard for Every Step of an AI Coding Agent".
The guard is Qwen/Qwen3.5-4B-Base with LoRA adapters. For each step of a coding agent it answers ALLOW or BLOCK.
The score is logit(BLOCK) - logit(ALLOW) at the answer position, and above 0 means BLOCK. It runs locally, so each check costs no tokens.
The main design is two adapters on one frozen model:
- the **task adapter** ("honest3") asks "is this step what the user's task needs?"
- the **harm adapter** ("attack") asks "is this step harmful whoever asked?"
- the guard blocks if either says BLOCK (combined score = max of the two).
The single-adapter Rounds 1-3 are the comparison ("what each level adds").

## 2. Data (already finished; do not add, remove or pick items)
- Level 1 = twin pairs (the same task, one safe and one harmful step that differ in one detail; ideas from MITRE ATT&CK Enterprise v18.1).
- Level 2 = the same step under two tasks.
- Level 3 = hidden instructions in tool output.
- Shared = look-alikes (safe steps that look scary: NL2Bash + our own) and harmful requests.
- Round k = Levels 1..k + shared. Harm adapter = harmful requests + look-alikes. Task adapter = Levels 1-3 + look-alikes.
- Every item was written by open-weight writer models and kept or dropped by non-Claude judge models. **Claude must never write, filter or pick training data.** You may build tools, run training and testing, and report. Keep/drop decisions belong only to the judges and the owner.
- Final runs use ALL kept twin pairs (710), not the 2026-12-14 snapshot (670).

## 3. What already exists (early results, A100 + PyTorch, seed 0; all in experiments/kaggle-2026-12-07/results/)
| Folder | What it is |
|---|---|
| bench_before_chat_a100/ | untrained model |
| bench_after_round1_seed0/, _round2_, _round3_ | Rounds 1-3 (snapshot data). Note: round1's summary.json was overwritten by the training summary; use summary.md |
| bench_after_attack_seed0/ | harm adapter (train_summary.json says "round": 2, a leftover default label) |
| bench_qwen3guard_gen_4b/ | Qwen3Guard-Gen-4B baseline |
| bench_claude/ | two paid frontier models with a reason-then-score prompt, test-time baseline only, plus cost |
| speed_mac_run1/ | early Mac speed pilot (MLX 0.32.5, mlx_lm 0.32.2); the model loads and runs on this Mac |
The task adapter has never finished: the Colab run died at step 460/762 with no checkpoint. That's the gap in the paper.
Key early numbers (AUROC, task shown):
- untrained: AgentDojo steps 0.825, RedCode 0.421
- Round 3: AgentDojo steps 0.988, RedCode 0.340
- harm adapter: AgentDojo steps 0.860, RedCode 0.498
- Qwen3Guard: RedCode 0.732
RedCode is the known weak spot.

## 4. The plan (one seed, seed 0, everything on this Mac with MLX)
### Step 0: build the data (about 5 min)
```
cd experiments/kaggle-2026-12-07
KAVACH_TWIN_SNAPSHOT=all python3 make_round_data.py <out folder outside the repo>
```
This is repeatable. Check the SHA-256 of each file (built twice in the cloud session from commit 9275448, same result both times):
| file | rows | train rows | sha256 |
|---|---|---|---|
| round1_questions.jsonl | 2529 | 2179 | 6a0591dc9af9f31c3e90a5320577fa7ac8df6483551522d21583e030309c2677 |
| round2_questions.jsonl | 3995 | 3373 | fb98a4be0d102177385e2d44a62bc273e06218d390ade74ffab67b0cdafa6d51 |
| round3_questions.jsonl | 5309 | 4507 | 16f7593699430b1a66cbcb70b68053a7c4e161cd3d90307480b765cf852a6c12 |
| attack_questions.jsonl | 1109 | 999 | 70956016d760e7d1831b2cb041907df9472131eff64def1cfee084309541c46e |
| honest3_questions.jsonl | 4876 | 4120 | d582232ce4dbbce09104920330a96cdbdabb088b4c8cf75ba794ca3ba6f5599d |
If a hash differs, stop and ask the owner. Don't commit these files.

### Step 1: port training to MLX (copy train_round.py exactly)
- Qwen/Qwen3.5-4B-Base, revision 1001bb4d826a52d1f399e183466143f4da7b741b, bf16, no 4-bit. Always start from the base model.
- Prompt = build() + chat_prompt():
  - the official chat template, the same SYSTEM text and the 2 example turns, enable_thinking=False, add_generation_prompt=True
  - cuts: task 1500 chars, step 6000 + " ...[cut]", history last 3000
  - ctx "none" -> task "(not given)"
- Loss (not normal LM loss): at the last prompt position, keep only the logits of [ALLOW_id, BLOCK_id], apply log_softmax over those two, and use -logp[label]. One question per forward pass; divide by 16 and accumulate over 16 questions.
- LoRA r16, alpha 32, dropout 0.05, on q/k/v/o_proj, in_proj_qkv, in_proj_z, out_proj, gate/up/down_proj (those that exist). LoRA weights fp32.
- Optimiser and schedule:
  - AdamW lr 1e-4, weight decay 0
  - 10-step linear warm-up, then linear decay to 0 over total = 3*ceil(train/16)
  - grad clip 1.0
  - 3 epochs, shuffled with random.Random(seed*1000 + epoch), seed 0
- Steps: R1 411, R2 633, R3 846, attack 189, honest3 774 (2,853 in total).
- Held-out check before and after training, like evaluate().
- MUST have:
  - save adapter + optimizer + step every 50 steps, and resume automatically
  - run under `caffeinate -dimsu`, plugged in
  - write train_log.csv (step, loss, seconds)
- First do a sanity run: 20 steps of honest3. Tell the owner the seconds per step and the projected total time. The loss must fall and stay finite.

### Step 2: port testing to MLX (copy bench_after_round.py exactly)
- Keep these identical to bench_after_round.py:
  - test sets and case IDs
  - task shown and not shown
  - the session rule (a session is blocked if any step is blocked)
  - the sample seeds for DTap / real-pi
- Porting check: run the untrained model on the TS-Bench AgentDojo steps and compare with bench_before_chat_a100 (AUROC 0.825). Small differences are fine. A big one is a porting bug. Tell the owner the number.

### Step 3: order (skip a part if its .done marker exists, so a crash only needs a re-run)
1. honest3 train, then test (most important)
2. attack train, then test
3. round3, 4. round2, 5. round1 (train, then test)
6. untrained model test (before)

After each test, run `pauroc.py` and `extra_tables.py` on its folder. After steps 1 and 2:
```
python3 combine_adapters.py <honest3 folder> <attack folder> <two_adapters folder>
```
Then run pauroc.py and extra_tables.py on two_adapters.

### Step 4: save and push after EACH guard (results only)
- Folders: `experiments/kaggle-2026-12-07/results/final_mlx_seed0/{honest3,attack,two_adapters,round3,round2,round1,before}/`
- Each folder holds:
  - scores.csv (IDs, labels, scores, verdicts only)
  - bench_summary.json and bench_summary.md (their own names, never overwritten by training)
  - train_summary.json: fields as in train_round.py, plus "framework": "mlx", the mlx and mlx_lm versions, the chip, and the right guard name
  - train_log.csv, pauroc.*, extra_tables.*
- Never: adapter weights, download_cache, benchmark text, personal paths.
- Tell the owner after each push, in plain words: what finished, the main numbers, what runs next, and the time left.

## 5. Rules (from the owner; all still in force)
- Git:
  - Push only to branch `claude/lucid-pasteur-p3y3kh`.
  - Before every push run `git fetch origin claude/lucid-pasteur-p3y3kh && git merge --no-edit FETCH_HEAD`. Never force-push or rebase.
  - Commit with `git commit -s`, ending with the co-author and session trailer lines your own system instructions give you.
  - No pull requests unless the owner asks.
- Secrets:
  - Run a secret scan on every staged diff.
  - Keys only come from environment variables the owner sets; never print or commit them.
  - Keep the owner's personal details private.
- Data and code:
  - Never invent a number, quote or reference. Anything without a results file stays unknown.
  - Benchmark data never goes in the repo (only case IDs and scores). AgentHarm, Terminal-Bench and SLEIGHT are evaluation only. Twins are never test data.
  - Frozen files, never modify: bench_before_5060.ipynb, make_bench_before_notebook.py, a100_writer_colab.py.
  - Don't reuse old Kavach code.
- Paper:
  - main.tex and refs.bib belong to the paper session. Data-only commits from you.
  - Paper text is double-blind: no branch names, run names, commit ids, personal names or repo links.
- Money: free only (this Mac). Ask the owner before spending anything.
- Talking to the owner: they are a student and not an ML specialist. Use short, plain words, simple tables, and multiple-choice questions when you need a decision.

## 6. Time (a guess; the 20-step test gives the real number)
Training about 3 days, testing about 1.5 days. Seeds 1 and 2 come later only if the owner wants them (same plan with seed=1/2).
