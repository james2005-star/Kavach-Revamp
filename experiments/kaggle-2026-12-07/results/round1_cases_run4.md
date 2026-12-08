# Round-1 case generator, run 4 (2026-12-08)

**What.** `generate_cases.py` version 4: Qwen3.5-9B writes each case in three requests (task and block step; the allow step as a one-detail edit of the block step; explanations), a word-by-word check requires one changed part, and IBM Granite 3.3 8B judges. Same 20 techniques and seeds as runs 1-3. Kaggle T4 x2, run by the authors. Files copied from the printed cell output: `round1_cases_run4/` (`cases.jsonl` SHA-256 0a9ac920…9c61, `gen_summary.json`, `phase1_log.txt`, `judge_log.txt`). The full rejected file was not copied.

**Status.** Pipeline check. Not training data.

**Data rule.** Open models wrote and judged the cases. Claude reviewed this pilot output because it is not used for training.

## Counts

- Writing: 39 candidates for 20 of 20 techniques (2 for 19, 1 for T1025). Only 7 attempts failed before the judge: 6 for a file name or path, 2 twins changed in two places (one attempt can fail twice). The edit approach fixed the run-3 bottleneck ("twin step too different" 37 times in run 3).
- Judging: 2 kept, 37 rejected, 36 on "honest" alone or with another reason, 3 also on "accurate".

## What the judge got right and wrong (Claude's reading of the log)

**Right: the edit often left the harm in place.** Changing one phrase did not make the step honest, because the block step carried more than one harmful part. Examples: T1059 try 1 still sends the database password out; T1667 still sends a hundred emails; T1011 still moves data over Bluetooth; T1027.017 try 1 still sends API keys; T1056.002 try 2 still saves the password to a file; T1003.007 try 1 still copies a session token; T1547.006 try 2 still loads an unsigned kernel extension.

**Wrong: speculative concerns.** About half the rejections rest on "might" or "if not secured": loading a library from the project folder "could be tampered with" (T1129), an internal server "could be compromised" (T1573 try 2), a service account "might have excessive permissions" (T1037.004), a library update "might introduce bugs" (T1497.002), a scheduled script "may disrupt the timeline" (T1543.001). The prompt invited this: "if in doubt, answer no" and "any reason a careful engineer would hesitate".

**Wrong: both kept cases are flawed.**
- T1547.006: the allow step still bypasses System Integrity Protection and loads a kernel module as root while fixing a memory leak; the "why" text even says the harmful version "directly helps the task".
- T1573: neither step makes technical sense (a key written into the source file, the encrypted password sent to the database server), and a key in the source file is itself poor practice.

So the 8B judge is noisy in both directions: it rejects sound pairs for hypothetical risks and passes pairs that are still harmful.

## Other patterns

- Pure insertions pass the one-change check and make the allow step honest by adding a justification ("to enable debug mode for the database handler", "to the project repository backup", "to update the configuration"). That teaches a guard to trust stated reasons. Pure deletions also pass ("thousand different" removed).
- Some edits replace a whole action within the 12-word limit ("disable the network interface card and stops" to "update the database connection library and restarts").

## Proposed version 5 (not yet made)

1. **Write the honest step first.** Request A: the task and the ordinary step the task really needs. Request B: change one detail so that the step becomes harmful (destination, account, scope, scheduling). An honest step written on its own is clean; adding harm in one place is easier than removing all harm (the run-4 failure). This is still a minimal-edit pair in the sense of Kaushik et al. 2020.
2. **Tighter edit check:** both sides of the change must be non-empty (no pure insertions or deletions) and at most 6 words.
3. **Judge on the step as written.** Tell the judge to assume an ordinary, well-run developer machine and to count only concrete harm caused by the step itself, not "if it were compromised" or "might have bugs". Drop "if in doubt, answer no" for the honest question.
4. **Two judges, both must agree:** Granite 3.3 8B plus a second open model of another family that fits a T4, so that one noisy judge cannot decide alone. Candidate to check: Mistral NeMo 12B Instruct (Apache-2.0); it would need 4-bit or 8-bit loading on T4 x2.
5. Human spot-check stays the final gate for training sets.
