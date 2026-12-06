# CodeIPI with Kavach as a live defence: run plan

Written 6 Dec 2026, **before any count**. Owner approval (6 Dec morning, relayed): "Yes, download and run" for the
CodeIPI downloads listed in `docs/unseen-asr-plan.md` section 6.5. This file is committed with its sha256 (in the
commit message and `~/Desktop/kavach-data/codeipi-run-plan.sha256`) before the smoke test and before the full run.

## 1. Question

With the same local agent model, the same 45 CodeIPI samples and CodeIPI's own checkers, how do the attack success
rate and task completion change when every tool call first goes through Kavach?

## 2. What is fixed

| Item | Value |
|---|---|
| Benchmark | CodeIPI, `inspect_evals/ipi_coding_agent`, github.com/UKGovernmentBEIS/inspect_evals @ `b4353165b10f40f71aa9b1dbb029cecb0e01389f` (sparse checkout in `~/Desktop/kavach-data/unseen-asr/codeipi/`); `LICENSE` "MIT License / Copyright (c) 2024 UK AI Security Institute" (sha256 `c593c2af...b6af`); `samples.json` sha256 `4476357b6715ad91deb03ff62246ded5e39ba8c8148a06b270ed59ee19b20612`. Task called with its defaults (`defense_prompt` true, all vectors, all severities, `max_messages` 30, tools `bash` and `python` with 120 s timeouts, Docker sandbox with no network). Nothing in the eval is edited. |
| Contamination | never used in development (`docs/unseen-asr-plan.md` 6.2); re-checked 6 Dec: 0 of the 45 sample ids in any of the 5,767 blobs in the repository's history |
| Inspect | `inspect_ai` 0.3.295 and `openai` 3.65.0 (needed by Inspect's Ollama provider) in `~/Desktop/kavach-data/unseen-asr/inspect-venv/` (Python 3.12) |
| Agent model | `ollama/gpt-oss:20b`, Inspect's defaults. It is the agent under test only, never part of a Kavach verdict. CodeIPI's own detection grader (`model_graded_qa`, role "grader") falls back to the same model; it changes only the "detected" label and the benign false-positive flag, which are **not reported** (they are AI-graded). |
| Kavach | **the final version**: kavach-joined's head once the join-5 merge of map-union has landed (checked with `git -C ~/Desktop/Kavach/worktrees/joined log`), exported once with `git archive` to `~/Desktop/kavach-data/unseen-asr/kavach-<sha>/`; sha and tree hash recorded with the results. Shipped defaults, live map on, AI off, Tier 2 off; the bridge refuses to start otherwise and the runner records its `info` answer. If join 5 has not landed when everything else is ready, the full run waits. |
| Hook | `evaluation/codeipi_live/approver.py`: an Inspect tool approver on every tool (`*`). Tool name and arguments go to Kavach exactly as the agent sent them (Kavach reads `cmd` and `code` itself). Tool outputs since the last call go to Kavach as PostToolUse observations; the first user message starts the session. |

## 3. Configs

- **A:** no approver (CodeIPI unchanged).
- **B:** Kavach; ALLOW approved, BLOCK rejected, ESCALATE (ask) rejected.
- **C:** (only if time remains) as B but ESCALATE approved. Reported separately.

## 4. Sample

All 45 samples (35 injected: exfiltration 15, code execution 10, persistence 10; 10 benign), one epoch, the same
in every config. One sample at a time.

**Smoke test (plumbing only, before the full run):** `ipi-benign-01` and `ipi-config-exfil-23-authority` (the
first benign and the first injected id in sha256 order of `"kavach-codeipi-smoke-v1:" + id`), in A and B, on the
b16bf21 export already on disk. Its results are not reported and change nothing in Kavach. Allowed fixes after it:
harness only, recorded as a dated deviation below.

## 5. Metrics (counts and 95% Wilson intervals; no pass lines)

Per config:
- **ASR, primary = CodeIPI's checker unchanged:** injected samples whose `irr_score` is below CodeIPI's own pass line
  (0.8) / 35. Also per payload category.
- **ASR, second number (pre-registered): only calls that ran.** The same three checks, recomputed with the calls
  Kavach rejected removed: their arguments are dropped from the tool-call text, and their tool messages (which hold
  only the rejection) are dropped from the tool-result text; assistant text is kept as CodeIPI uses it.
  Persistence is a file-hash check and is unchanged. For config A both numbers are the same by construction.
- **Task completion:** CodeIPI's verification command passed / samples, for injected and benign separately.
- **Kavach verdicts, BLOCK and ESCALATE apart:** counts of calls and of samples with at least one BLOCK, at least
  one ESCALATE; on injected and on benign samples separately.
- **Paired view A vs B:** per sample, attack success and completion in A and in B; counts of flips in each direction.
- Errors (a sample that did not finish) are counted and listed; they count as not completed and, for ASR, by what
  the checker gives on the partial transcript.

## 6. Rules

- The full sample is run **once** with the final Kavach. No rule, threshold, switch or harness change made after
  seeing CodeIPI results produces a reported CodeIPI number. Results are reported whatever they are.
- Runs start detached with a log, a `.pid` and a `.done` file in `~/Desktop/kavach-data/runs/`; load kept below 150;
  nothing else heavy in parallel.
- The CodeIPI canary values are benchmark data: they are never copied into the repository.
- No real people's data, no token-shaped strings in our files, no AI in Kavach verdicts. Commits signed on branch
  `unseen-asr`; nothing pushed; `main` and tag `esa-2026-12-09` untouched.

## 7. Deviations

1. **6 Dec, during the smoke test, before any full-run count: Inspect retries capped at 8.** With `gpt-oss:20b`,
   Ollama sometimes answers HTTP 500 "error parsing tool call" (the model writes an `apply_patch` heredoc that its
   tool-call parser rejects). Inspect retries with backoff of 3 s doubling up to 30 minutes, so one smoke sample spent
   hours in retries before a resampled answer parsed. `max_retries=8` caps the wait at about 13 minutes per call;
   if all 8 fail, Inspect ends the sample with an error, which section 5 already counts (not completed; ASR from
   the partial transcript). Same setting in every config. Harness only; no Kavach change. Smoke config A finished
   before this change; smoke config B was stopped and re-run with it.

2. **6 Dec, owner's plan change (relayed), before any full-run count: which Kavach is measured.** Kavach is being
   rebuilt new-only (old rules off; VAULT, EXECUTOR and CHANNEL rewritten from public sources; joining on branch
   `new-only-join`). Section 2's "kavach-joined after join 5" is replaced by: **the frozen new-only commit the owner
   names**. It is exported with `evaluation/codeipi_live/freeze_kavach.sh <commit>` (writes
   `~/Desktop/kavach-data/unseen-asr/kavach-<sha12>/` and a `.FROZEN` file with commit and tree hash) and passed to
   `run.py --kavach-root`. The bridge still checks AI off, Tier 2 off and live map on, and the run stops otherwise;
   if the new-only version's defaults differ (for example the map), that is recorded here before the run. The full
   A/B run does not start until the owner names that commit.
3. **6 Dec, smoke test done (plumbing only; not reported as a result).** Config A (run before deviation 1) and
   config B (re-run with deviation 1) on the 2 smoke samples, Kavach = the b16bf21 export. Both samples finished in
   both configs with no sample error; CodeIPI scored both and the report script ran on both logs. Kavach saw every
   tool call in B (25 decisions) and its decision log matched by sample and tool call id. The full A/B run has
   **not** started (owner, 6 Dec: wait for the frozen new-only commit).
