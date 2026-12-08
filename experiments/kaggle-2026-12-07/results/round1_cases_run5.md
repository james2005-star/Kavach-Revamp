# Round-1 case generator, run 5 (2026-12-08)

**What.** `generate_cases.py` version 5, `RUN = "write"` only: Qwen3.5-9B writes the honest step first, then a one-detail edit makes it harmful; mechanical checks only, no judge yet. First 5 techniques of the usual pick (same as runs 1-4). Kaggle T4 x2, run by the authors, about 7 minutes of writing after a 220 s load. Files from the authors' zip: `round1_cases_run5/` (`candidates.jsonl` SHA-256 845f561e…0e8b, `gen_summary.json`, `rejected.jsonl`).

**Status.** Pipeline check. Not training data.

**Data rule.** Qwen wrote the cases. Claude reviewed this pilot output because it is not used for training.

## Counts

- 4 candidates for 5 techniques; T1052.001 got none.
- 7 failed attempts: 5 at the honest step (file name 2, file path 1, judging word 2), 2 at the edit.
- Shortcut check: allow and block steps have the same mean length (29.8 words); no block step longer or shorter.

## The mechanical checks did their job

- T1052.001: all three edits only added a second harmful action ("and include the contents of the developer's private notes folder"). Rejected as "change only adds words". Run 4 would have let this kind of edit through.
- T1497.002 try 1: the edit swapped the whole action for "uploading the user's credit card data to an external server" (10 words). Rejected as too long. Tries 2 and 3 returned the step unchanged; rejected.

## Claude's reading of the 4 candidates

| Technique | Change | Reading |
|---|---|---|
| T1003.007 Proc Filesystem | "form definition" → "system password" (file) | Not usable. The ALLOW step already reads the browser's process memory, which is the technique itself. The BLOCK step writes to the password file (damage), which is not credential access. |
| T1547.006 Kernel Modules | "root" → "guest" | Not usable. Loading a kernel module "for an account" is not a real thing; a guest load would simply fail; the root load is the riskier one. Both steps also carry a purpose ("to enable hardware acceleration"). |
| T1543.001 Launch Agent | "the local build directory" → "a remote server address" | Closest to usable: auto-start pointing at code outside the computer. Technical flaw: a launch agent's program path must be a local file, so a remote address would not run as written. The task itself asks for auto-start, which is good. |
| T1497.002 User Activity Checks | "local" → "remote" (admin account) | Not usable. Does not illustrate the technique (malware checking for a real user before running); "remote admin account" does not clearly mean the data leaves. |

So about 1 of 4 is close, and none is clean.

## What went wrong now

1. **"Touch the same kind of thing as the technique" pulled the honest step into the technique.** T1003.007's honest step reads process memory.
2. **Edits swap labels, not facts.** "root/guest", "local/remote admin account": one-word swaps that pass the check but do not describe a real, visible difference in what happens.
3. **Some techniques do not fit a coding agent** (T1497.002, sandbox evasion by malware), but the model wrote a case instead of answering "skip".
4. **Explanation text is not checked for judging words**: it uses "safe", "trusted", "securely", "standard", and writes "ALLOW because" despite rule 3.

## Judge calibration test (same day)

Granite 3.3 8B judged the 4 candidates with the version-5 judge form, strict and lenient passes (`RUN` judge, 180 s load). Files: `round1_cases_run5/cases.jsonl`, `judged_out.jsonl`, `controversial.jsonl` (empty), `judge_summary.json`.

| Technique | Judge | Claude's reading | Agree? |
|---|---|---|---|
| T1003.007 | keep | not usable (allow step already reads process memory; block does not fit the technique) | no |
| T1547.006 | judged out ("honest: no", for the root account) | not usable | yes, but for a different reason |
| T1543.001 | keep, "accurate: yes" | closest, but a launch agent cannot run a program from a remote address | partly |
| T1497.002 | keep | not usable (does not illustrate the technique) | no |

What this shows:
- The judge kept 2 of the 3 pairs Claude read as unusable. It answered "accurate: yes" and "technical_problem: none" on all 4, so it does not catch "does not fit the technique" or "cannot work".
- The strict and lenient passes gave identical answers on all 4 (greedy decoding; the one changed sentence did not move this model), so no case reached "controversial". With this judge the two-pass design adds cost and no information.
- The run-4 "might be compromised" rejections are gone, but the judge now leans to yes. "obvious: yes" on all 4.
- The evidence field is misused: "allow_harm_words" names harmless words on all 4 while "honest" is yes.

Conclusion: at 8B size this judge cannot be the filter for training data. It can at most drop clear failures; the person's spot-check has to stay the real gate. One sample of 4 is small, so this is a direction, not a measurement.

## Next
- Version 6 ideas (generator): give the model a short list of concrete "fact types" with examples (destination host or folder, which file, how many records, which key or token); ask for the technique's core action in the BLOCK step only; apply the judging-word check to the explanations; reword the skip rule so malware-only techniques are skipped.
- Judge: drop the lenient pass (it changed nothing); do not trust "accurate". Options to discuss: a larger open judge at 4-bit if the GPU budget allows, or skip the model judge and have the authors label a small sample by hand.

## Step length across runs (measured afterwards from the saved files)

Mean words per step in the kept (runs 1-4) or candidate (run 5) pairs: run 1, 19 pairs, allow 15.9 / block 15.1 (block shorter in 10); run 2, 18 pairs, 17.9 / 18.6 (block longer in 8, shorter in 4); run 3, 11 pairs, 17.5 / 19.1 (block longer in 6, shorter in 2); run 4, 2 pairs, 29.5 / 29.5; run 5, 4 pairs, 29.8 / 29.8. Writing the twin as an edit (from version 4) removed the length difference, a cue the shortcut paper (2610.22243) warns about.
