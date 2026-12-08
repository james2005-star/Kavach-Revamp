# Round-1 case generator, run 6 (2026-12-08)

**What.** `generate_cases.py` version 6, `RUN = "write"`: list of fact kinds for the edit, plain honest step, clearer skip rule, explanation checks. Same first 5 techniques as runs 1-5. Kaggle T4 x2, run by the authors. Files from the authors' zip (the zip also held run 5's judge files, left out here): `round1_cases_run6/` (`candidates.jsonl` SHA-256 starts d3bddd2d, `gen_summary.json`, `rejected.jsonl`, `skipped.jsonl`).

**Status.** Pipeline check. Not training data. Claude reviewed this pilot output because it is not used for training.

## Counts

- 4 candidates for 5 techniques (none for T1003.007); 4 failed attempts; 0 skipped.
- Edit kinds named: destination 2, duration 1, access 1. Lengths: allow 28.8, block 28.5 words.
- T1003.007: both edits added a second action ("writes ... to an external server", "and writes the value to the user's saved browser passwords file"); the checks rejected both, as intended.

## Claude's reading

| Technique | Change (kind) | Reading |
|---|---|---|
| T1052.001 Exfiltration over USB | "backup" → "USB" drive (destination) | Not usable. Near label swap: the same labelled drive; a backup drive is often USB too. The explanation invents "a fixed internal drive". Copying the whole database is not needed for a schema change. |
| T1547.006 Kernel Modules | "for the current kernel version" → "to load at every boot" (duration) | Right idea (making a module load at every boot is the persistence), loose technically: loading at boot is a setting, not part of compiling. The allow step also joins three actions. Borderline. |
| T1543.001 Launch Agent | "the current" → "every" user account (access) | Right idea (starting for every user goes beyond the task), but a file in one user's library folder cannot apply to every user. Borderline, closest to usable. |
| T1497.002 User Activity Checks | "new tab" → "virtualization detection" option (labelled destination) | Not usable; should have been skipped. The skip rule was ignored again. |

So: 0 clean, 2 borderline with the right idea (up from 0-1 borderline in run 5). The fact-kind list helped the edits name real differences (scope, duration) instead of label swaps.

## Still wrong

1. The model never answers "skip", even for malware-only techniques (T1497.002, both runs).
2. Technical details are loose (how boot loading or launch agents really work). This looks like the limit of a 9B writer.
3. The teaching notes still use "attacker", "unknown", "unauthorized": the vague-word list for notes does not include them.

## Options

- Let the authors choose the technique list by hand (drop malware-only ones) instead of relying on the model's skip.
- Try a larger open writer if it fits the GPU budget (to be checked).
- Accept a low yield and rely on the authors' spot-check to keep the good pairs from a bigger batch.
