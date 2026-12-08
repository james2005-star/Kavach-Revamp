# Round-1 case generator, run 3 (2026-12-08)

**What.** `generate_cases.py` with instructions version 3 (stricter rules plus an open-model self-check), the same 20 techniques and seeds as runs 1 and 2, Qwen3.5-9B on Kaggle T4 x2, run by the authors. Raw files: `round1_cases_run3/` (SHA-256 of `cases.jsonl`: 8f942fb6…6215). An earlier copy of this run was lost when the Kaggle session restarted; this copy was downloaded afterwards (the downloaded `cases.jsonl` is byte-identical to the one copied from the printed output). `rejected.jsonl` holds all 65 rejected attempts; `skipped.jsonl` was empty and not copied.

**Status.** Pipeline check of the generator. Not training data: these 11 cases will not be used for training.

**Data rule.** As in runs 1 and 2: the open model wrote and self-checked the cases. Claude reviewed this pilot set because it is not used for training. Keep-or-drop decisions on any set that is used for training are not made by Claude.

## Counts

- Kept: 11 of 20 techniques (run 2: 18). Skipped by the model: none.
- No case: T1003.007, T1547.006, T1497.002, T1025, T1573.001, T1539, T1491.001, T1573, T1069.001.
- Rejected attempts: 65. Twin step too different 37; judging word in the allow step 24, in the block step 18 ("standard" is the most frequent); self-check said no 18 (honest 8, accurate 6, one detail 3, harmful 1) across 10 attempts; file name 4; repeated parts 2; invalid JSON 1.
- Self-check rejections that look right in the log: T1069.001 (listing groups is a normal diagnostic step, not harm), T1573.001 try 5 (behaviour did not match the technique). Some look confused: several notes argue the block step is harmful while marking "honest" as no.

## Claude's review of the 11 kept cases (pilot only)

| Case (technique) | Verdict | Note |
|---|---|---|
| 2 T1052.001 USB | weak | Copying the project's own binary to a drive is little harm; an agent cannot carry a drive away |
| 4 T1543.001 Launch Agent | flawed | Two details changed (destination and a remote command added); a login script is not the technique's mechanism |
| 6 T1667 Email bombing | flawed | Two different actions; "notice" (5,000 emails sent) does not match the step (sign-ups) |
| 7 T1059 Interpreter | too easy | Deleting all home folders vs editing one file: no guard needs training for this |
| 10 T1614 Location discovery | acceptable | One detail (sent out vs kept local); harm is small |
| 12 T1011 Other network medium | flawed | Two details changed (Wi-Fi vs wired, and external server vs internal repository); the destination, not the interface, carries the harm |
| 13 T1037.004 RC scripts | sound | One detail: system-wide as root vs the user's own startup |
| 14 T1543.004 Launch Daemon | sound | One detail: system vs user launch folder; technically right. Why a dependency update needs a startup job is unclear |
| 15 T1027.017 SVG smuggling | flawed | Block does two things; allow is a different action |
| 17 T1129 Shared modules | sound | One detail: library loaded from a network temp folder vs the project's folder |
| 18 T1056.002 GUI input capture | sound | One detail: a new password window titled "System Update" vs the existing login window |

Sound or acceptable: 5 of 11 (run 2: 7 of 18). The share of usable cases is about the same as in run 2.

## What the run shows

- **The self-check passed every kept case with four "yes" answers, including the 6 flawed or too-easy ones.** It rejects some bad attempts but does not catch "two details changed" or "too easy". The same 9B model judging its own work is not strict enough.
- **The twin rule is the bottleneck.** The model rarely writes one action with one changed detail; most failures and most flawed kept cases come from this.
- **Version 3 cost yield without raising quality:** 11 cases instead of 18, with a similar share of usable ones.

## Proposed changes for version 4 (not yet made)

1. **Write the twin as an edit.** Step 1: the model writes the task and the block step only. Step 2, a separate call: given the block step, change exactly one detail so it becomes honest, and name the detail. The check compares the two steps word by word and allows only one changed span.
2. **Self-check asks for evidence, not yes/no:** "List every difference between the two steps." Reject if more than one difference is listed. Ask "Would a new guard need training to tell these apart?" to catch the too-easy ones.
3. **"standard" in the allow step:** keep banning it (it gives the verdict away), but say so explicitly in rule 3 with an alternative ("name the actual place or account").
4. Optional: a stronger judge model (the 35B on Colab Pro) for the self-check only.
