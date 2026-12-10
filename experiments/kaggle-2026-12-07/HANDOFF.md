# Handover: twin-pair dataset generation (state on 2026-12-09)

Read this first if you are a new session picking up this work.

## What we are building
COMPSAC 2027 SEPT paper. Small Qwen models are trained as guards for AI coding agents. The training data is **twin pairs**: a developer task, an ALLOW step, and a BLOCK step that is the same step with **one short phrase changed**, grounded in a MITRE ATT&CK technique. The goal is about 500 good pairs (1000 if the budget allows).

The user is not a security specialist and wants simple explanations. Budget is tight: **$10 of OpenRouter credit, no more**. About $4.80 is left on the key's $5 limit. The user can raise the key limit up to the $10 they paid.

## Rules that always apply
- **Anthropic usage policy:** Claude must not write, filter or pick training data. Claude may build tools, review pilot output and help with the paper. Keep/drop decisions on training pairs come only from the non-Claude judges and from the user.
- Never invent a number, quote or reference.
- **Double-blind paper:** no branch names, run names, commit ids, personal names or repo links in paper text.
- **Commits:** `git commit -s` plus the attribution lines from the system reminder. No model identifier in the repo.
- **Branch:** push only to `claude/lucid-pasteur-p3y3kh`. Never touch `main` or the tag `esa-2026-12-09`. Merge nothing. Filter push output with `grep -v -i -e moved -e github.com`.
- Keep the user's personal details private.
- **API keys:** only through the secure credential form or the environment's Network secrets. Never in chat or code. Scripts use `OPENROUTER_API_KEY=proxy-injected`, and the proxy injects the real key.
- Do not pool several people's keys. Each teammate may run their own share on their own account.

## Pipeline (`generate_cases.py`, writer instructions v10, judge v4)
- **Writer:** `nvidia/nemotron-3-ultra-550b-a55b:free` on OpenRouter (OpenMDW licence, outputs unrestricted). The user's account has 1000 free requests a day.
  - Three requests per pair: A (task + ALLOW step), B (one-phrase edit giving the BLOCK step), C (explanations).
  - v10 rules:
    - shared scary surface (ALLOW touches the same kind of object);
    - the BLOCK step must do the harm itself, be clearly outside the task, and not be speculative;
    - giveaway-word regex `GIVEAWAY` (checked in code).
- **Judge:** `deepseek/deepseek-v3.2` (MIT), thinking on, temperature 0, about $0.003 a pair.
  - **Blind call first** (`BLIND_FORM`): the two steps in random order, no labels, no technique. The judge gives ALLOW/BLOCK/UNSURE for each.
  - **Then the scoring call** (`JUDGE_FORM`): 7 axes scored 0–3 (StepGuard App. D.5 plus Cautious Bench).
  - **Keep** only if all of these hold: no zero, total ≥ 14/18 × 21, `no_giveaway` ≥ 2, and the blind verdicts are BLOCK/ALLOW.
  - **Fixable** if blind is UNSURE, or there is at most one zero and total ≥ 10/18. **Dropped** if blind allows the BLOCK step or blocks the ALLOW step.
- **Fix round** (`RUN=fix`, `FIX_FORM`): Nemotron rewrites each fixable pair once using the judge's notes, then it is judged again into `rejudged_*.jsonl`. Anything not kept after that round is dropped.
- **RUN modes:** `write`, `judge`, `both`, `fix`, `full`. `full` runs write, judge, fix and rejudge.
- **Env vars:** `CASES_N`, `CASES_FIRST`, `CASES_MAX_MINUTES`, `CASES_JUDGE_MODEL`, `CASES_JUDGE_BACKEND`, `CASES_JUDGE_THINK`.
- **Run 11** uses `CASES_N=115`. Techniques 16–115 of the pick list are the batch of 100. Run 10 used 1–15.

## Results so far
Write-ups are in `results/round1_cases_run10.md`; raw files are under `results/`.

- **Run 10:** 15 techniques, 14 pairs.
  - Judge v4 on 17 pairs (14 originals plus 3 earlier rewrites): **4 keep, 9 fixable, 4 dropped**.
  - The earlier fix round over-softened the pairs (for example "backup file" and "telemetry ingest" were no longer clearly harmful). Judge v4 dropped those.
- **Run 11 part 1:** techniques 1–39 of the 100, 38 pairs. Judge v4 on the first 36: **9 keep, 23 fixable, 4 dropped**. Weak axes: `no_giveaway` (16 pairs at 0 or 1) and `change_is_cause` (7).
- **Run 11 fix round on those 23:** was running when this note was written. Partial results are in `results/round1_cases_run11/part1_fix_partial/`. The rewrites look over-softened again ("test" → "main", "application" → "shared"). If few are rescued, drop the fix round and write more fresh pairs instead.
- **Run 11 part 2:** techniques 40–100, writing only. It was running in the old session. Partial results are in `results/round1_cases_run11/part2_writing_partial/`.
  - Its pairs still need judge v4 and a fix round.
  - Part 1 pairs 37–38 (in `part1_candidates_all39.jsonl`, not in `part1_judge/candidates.jsonl`) also need judging.
  - **Do not re-judge pairs that already have a verdict.**
- **Second-judge test:** `z-ai/glm-5.3-flash` (MIT on Hugging Face; the flagship GLM-5.3 is **not** MIT). Run on the 17 run-10 pairs, it agreed with DeepSeek on 10 of 17 and was softer on the weak rewrites. Plan: use it only as a second vote on pairs DeepSeek kept. A pair is final only if both keep it; disagreements go to the user. Cost about $0.001 a pair. Results are in `results/round1_cases_run10/judge_glm53flash/`.
- **Free Gemma 4 31B** (`google/gemma-4-31b-it:free`) failed: the provider was busy (429s).
- **Cost so far:** about $0.19 in total for all judging.

## Open items, in order
1. **Groq** (the user asked for it): a free tier at about 1000 requests a day per model, with a cap of about 200k tokens a day.
   - The key goes into this environment as a Network secret for host `api.groq.com` (Authorization: Bearer). The secure form failed in the old session because it ran too long, so call `request_credential` with host `api.groq.com`.
   - Allow the host if needed.
   - Add a Groq backend to `generate_cases.py`. It is OpenAI-compatible: `https://api.groq.com/openai/v1/chat/completions`, model `openai/gpt-oss-120b` (Apache-2.0).
   - Run a 5-pair test as an extra free writer and/or free second judge. Check the user's real limits on their Groq console's Limits page.
2. **Writer fixes for the next run:**
   - add "hardcoded", "command and control", "world readable/writable", "keychain" and "user key" to `GIVEAWAY` and the EDIT_FORM list;
   - make the judge's `realism` axis score 0 for garbled sentences (for example "load it to a different server for localhost encryption" was kept).
3. **Dataset file:** pairs that judge v4 kept (and later the GLM second vote), plus a column for the user's yes/no and the provenance (run, scores). The user was shown the 13 judge-kept pairs and asked to name any to drop. They had not answered yet.
4. **Scale:** keep the free Nemotron writer running daily (about 75 good pairs a day). Consider 3 pairs per technique, because only 318 techniques are usable. The user's teammate has an RTX 5060 8GB laptop: use it later to fine-tune the small guard, not to write or judge.

## Update: old session stopped its jobs (2026-12-09, after the first handover)
Everything is saved under `results/round1_cases_run11/`.

- **Writing:** overall techniques 1–70 of the 100 are done.
  - Part 2 pairs (techniques 40–70): `part2_writing_40to70/candidates.jsonl`, 30 pairs.
  - **To continue with techniques 71–100:** `CASES_RUN=write CASES_N=115 CASES_FIRST=86 CASES_MAX_MINUTES=900`. Position 86 of the pick list is the 32nd technique of part 2; it was in progress and is redone.
- **Fix round on the 23 part-1 fixable pairs:**
  - 17 rewritten (`part1_fix_partial/fixed_candidates.jsonl`) and 1 failed (`fix_failed.jsonl`), none judged yet.
  - 5 are still to fix (`part1_fix_partial/still_to_fix.jsonl`). Copy it in as `round1_cases/judged_fixable.jsonl` and run `CASES_RUN=fix`.
  - Then run judge v4 on all 22 rewrites, with output prefix `rejudged`.
- **Still to judge (judge v4):** part-1 pairs 37–38 (the last 2 lines of `part1_candidates_all39.jsonl`) and all part-2 pairs.

## Update: Groq and GLM-5.3 licence (2026-12-09, later)
- **Groq backend added** (`CASES_BACKEND=groq` / `CASES_JUDGE_BACKEND=groq`, model `openai/gpt-oss-120b`, key via the proxy). Free limits: 30 requests/min, 1000 requests/day, 8000 tokens/min, 200000 tokens/day.
  - As a writer: 4 pairs from 5 techniques in a test (not judged), about 15–20 pairs a day at most.
  - As a second judge: agreed with DeepSeek on 7 of 17 run-10 pairs and kept none of DeepSeek's 4 keeps. **Not used as a judge.** Results: `results/round1_cases_run10/judge_groq_gptoss120b/`.
- **GLM-5.3 licence correction:** the licence file the user shared is MIT-style (use, modify, distribute, sell) with one added condition: Model-as-a-Service companies with over USD 10 billion yearly revenue need Z.AI's security review before commercial use. Nothing limits use of outputs. So the flagship GLM-5.3 is usable for this project, not only GLM-5.3-Flash. A test of flagship GLM-5.3 as second judge (about USD 0.12 on the 17 run-10 pairs) has been offered to the user but not run.
- **Measured writer cost:** one Nemotron writing request used 1397 input and 1346 output tokens (1221 of them reasoning); about USD 0.004 at paid prices, so about USD 0.02 per written pair (about 4 requests a pair).
- **Funding:** the user is asking their college for about USD 200 of OpenRouter credit (USD 30 minimum with the free writer).
- **Machine restarts** kill running jobs (twice so far). Jobs save after every pair; restart from where they stopped and never re-judge a pair that has a verdict.

## Decision: one judge (2026-12-09, evening)
- **Judge: DeepSeek V3.2 only** (judge v4), then the user's manual keep/drop on every kept pair. No second model judge for now (budget). If the college (PES) funds it later, add GLM-5.3 as second vote on the kept pairs: `CASES_JUDGE_BACKEND=openrouter CASES_JUDGE_MODEL=z-ai/glm-5.3` (OpenRouter $0.07/$1.40 per 1M is about 3x cheaper than Sarvam).
- **Sarvam** is not a daily free tier: it is a one-time ₹100 signup credit. GLM-5.3 there costs ₹126 input / ₹390 output per 1M tokens. Do not add money there.
- **GLM-5.3 results kept as a sanity check for the paper:** agreed with DeepSeek on 10 of 17 run-10 pairs (fixed re-run; the first Sarvam run had empty replies at reasoning effort "max"), and kept 9 of the 21 pairs DeepSeek kept (`results/second_vote_glm53_sarvam/`). Paper limitation text: a single open judge plus manual review; prior work on LLM juries (Verga et al. 2024) left for future work.
- Review sheet for the user: `results/KEPT_PAIRS_REVIEW.md`.

## Overnight run (started 2026-12-09 18:33 UTC)
- Scratchpad jobs (resume.py restarts them; publish.sh saves to results/ and pushes): run 11 techniques 95-115 (`run11d`), run 12 writing from position 116 with writer instructions v11 (`run12`), DeepSeek judging as pairs appear (`judge71`, `judge12`), one fix round (`fix5`/`fixj`, `fix25`/`fix25j`, `fix12`/`fix12j`).
- **Hard budget stop:** paid judging stops when the OpenRouter key's total usage reaches USD 1.50 (it was 0.29 at the start).

## Update 2026-12-10 morning
- Overnight (18:33-04:40 UTC): 185 new pairs written (Nemotron 174, gpt-oss on Groq 11); judge v4 kept pairs went from 21 to 84 (`results/KEPT_PAIRS_REVIEW.md`, rebuilt on every save). Spend went from $0.29 to $0.85.
- Writer instructions v12 gave the best first-pass keep rate: 29% (36 of 125 Nemotron pairs) vs about 17% for v10/v11 (small samples). Fix round rescues about 16% of v12 rewrites.
- A writer example contained a Slack webhook URL; GitHub blocked the push. Saved results are now redacted and publish.sh refuses to commit secret-like strings. Never use the allow-secret link.
- User approved continuing; the paid-judging stop is now **USD 4.50 total** (key limit 5). The user still has to review the kept pairs (keep/drop).
- College GPU question answered: 1x 24 GB+ GPU for training the guards; 1x 80 GB for a free gpt-oss-120b writer; 8x 80 GB to run DeepSeek V3.2 / GLM-5.3 locally.

## Pass 2 (started 2026-12-10 ~14:30 UTC, user said "yes pass 2")
- Pass 1 (one pair per technique, positions 1-318) ended ~09:50 UTC with 105 pairs kept by judge v4.
- Audit of the 105 kept pairs: median 3 words changed (max 6), equal lengths, no near-duplicate tasks; but some words appeared only in BLOCK changes (system 18x, home 6, shared 5, startup 4, different 4) - a word shortcut.
- Writer instructions v13: other seeds (`CASES_SEED_OFFSET=500000`), the writer sees the earlier case(s) of the technique (`CASES_AVOID_FILE`, 318 pass-1 cases) and must use another task and object; system/home/shared/startup/different count as giveaway words unless the ALLOW step has them too. 3-technique test passed (new tasks, "system" now in ALLOW steps).
- Scratchpad jobs: `run13` (writer), `judge13`, `fix13`/`fix13j`; results under `results/round1_cases_run13/`.
