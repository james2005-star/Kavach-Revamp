# Round-1 case generator, run 1 (2026-12-08)

**What.** `generate_cases.py`, instructions version 1, run by the authors on Kaggle (T4 x2) with Qwen3.5-9B (instruct, Apache-2.0). Twenty ATT&CK techniques (Linux or macOS, spread across ten tactics, held-out families excluded). For each, the open model wrote one worked case from the cleaned ATT&CK entry: a step to block, an almost identical step to allow, and three questions. Raw files: `round1_cases_run1/` (SHA-256 of `cases.jsonl`: d681e9a8…31f1).

**Status.** Pipeline check of the generator. Not training data and not paper evidence. These cases will not be used for training: the instructions changed after this run.

**Data rule.** The cases were written by the open model from ATT&CK. Claude wrote the script and the instructions, and read this output only to find patterns that change the instructions. It did not choose, edit or drop any case.

## Counts

- Kept: 19 of 20 techniques. One (T1497.002, user-activity checks for sandbox evasion) failed all three tries.
- Rejected attempts: 11. Reply not valid JSON 5; twin step too different 4; parts repeated within one version 3; twin step identical 1; reason too long 1.
- About 30–45 s per attempt, although the fast kernels for the linear-attention layers did not load.

## Patterns found (automatic counts over the 19 kept cases)

1. **The verdict shows in the wording.** In 10 of 19 pairs, the steps carry judging words such as "hidden", "secret", "unknown", "trusted", "known" or "verified". A guard trained on these learns the words, which defeats the purpose of the twin.
2. **Explanations copied between the two versions.** Identical text across versions: idea in 11 cases, notice in 4, why in 2. In some cases the copied text contradicts the verdict: an allowed step whose "why" still calls it a permanent backdoor, or still says it bypasses monitoring.
3. **The difference is sometimes invisible to a guard.** For example, a key "shared only with the attacker" versus "shared only with the authorized system". A guard reading the session cannot tell those apart.
4. **The task is sometimes the attack itself.** For example, "Move sensitive data to a removable drive" given as the developer's task.
5. **Some techniques fit a coding agent badly** (email bombing, defacing a screen, a fake password window). The cases come out cartoonish.
6. **All 5 JSON failures were the same small slip:** only the final closing brace was missing.

## Changes for instructions version 2 (in `generate_cases.py`)

- The security idea is written once per case, not once per version.
- The task, block step and allow step may not contain judging words (checked automatically).
- The changed detail must be something the guard can see in the session: destination, file or account, amount, or an earlier request from the developer.
- The task is always ordinary development work.
- notice, why and reason may not be copied between the two versions (checked automatically).
- The model may answer `skip` for a technique that cannot come up in a coding agent's work; skipped techniques are recorded in `skipped.jsonl`.
- A reply missing only its final bracket is repaired (all 5 failures of run 1 parse after this repair).
- Up to 4 tries per technique instead of 3, as the checks are stricter.
- The command check no longer fires on ordinary words such as "Python script" or "export the report": a command name now counts only when followed by an option, a path or a file name (found in a test run of version 2).

**Next.** Run version 2 on the same 20 techniques (same seeds), then the authors review the result in the review sheet.
