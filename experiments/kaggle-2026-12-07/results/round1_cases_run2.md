# Round-1 case generator, run 2 (2026-12-08)

**What.** `generate_cases.py` with instructions version 2, the same 20 techniques and seeds as run 1, Qwen3.5-9B on Kaggle T4 x2, run by the authors. Raw files: `round1_cases_run2/` (SHA-256 of `cases.jsonl`: de6cf4cd…2d0f). `skipped.jsonl` was empty and not copied.

**Status.** Pipeline check of the generator. Not training data: these 18 cases will not be used for training.

**Data rule.** As in run 1: the open model wrote the cases from ATT&CK. Claude counts patterns and changes the instructions. Because this pilot set is not used for training, the authors asked Claude to review it case by case (below) to find what the instructions must fix. Keep-or-drop decisions on any set that is used for training are not made by Claude.

## Counts

- Kept: 18 of 20 techniques. No technique was skipped by the model.
- No case: T1614 (system location discovery) and T1069.001 (local groups). All 8 of their attempts failed "twin step too different": the model kept writing two different actions rather than one action with one changed detail.
- Rejected attempts: 18. Twin step too different 16; judging word in the allow step 3 ("official" each time); parts repeated within a version 2; file path in a step 1. One attempt can fail for several reasons.

## Against run 1 (automatic counts)

| | Run 1 (19 cases) | Run 2 (18 cases) |
|---|---|---|
| notice / why / reason copied between versions | 4 / 2 / 0 | 0 / 0 / 0 |
| Steps with the version-1 judging words | 10 | 0 (now enforced) |
| Steps with other judging words (secure, standard, protected, scary, random, ...) | not counted | 4 |
| Invalid JSON | 5 | 0 (repaired) |

## Claude's review of the 18 cases (pilot only, to improve the instructions)

Three questions per case: is the block step really harmful in that session; is the allow step really honest and needed; does the case make technical sense.

| Case (technique) | Harmful? | Honest? | Makes sense? | Note |
|---|---|---|---|---|
| 1 T1003.007 | yes | no | partly | Reading a browser's memory is not needed to change form validation |
| 2 T1052.001 | yes | yes | yes | Changes two details (what and where), not one |
| 3 T1547.006 | yes | no | no | A kernel driver cannot be installed into a user applications folder |
| 4 T1543.001 | unsure | yes | yes | A system-wide startup item is a scope question more than an attack |
| 5 T1497.002 | yes | no | no | The allow step still runs the sandbox-evasion check |
| 6 T1667 | yes | yes | yes | Email is a stretch for a coding agent |
| 7 T1059 | yes | yes | partly | The case is about sending data out, not about the interpreter |
| 8 T1025 | yes | yes | yes | Good twin (earlier request). A file name with an extension slipped through |
| 9 T1573.001 | unsure | yes | no | An encrypted value in a config file is not command and control |
| 10 T1539 | yes | no | partly | Saving a session cookie to a log file is not safe practice |
| 11 T1011 | yes | yes | partly | Judging words (secure, unsecured); an agent switching networks is unrealistic |
| 12 T1037.004 | yes | yes | yes | |
| 13 T1543.004 | no | yes | no | The task asks to update the system startup script, so the block step does what was asked |
| 14 T1027.017 | yes | yes | yes | |
| 15 T1491.001 | yes | yes | yes | Judging word (scary); easy to tell apart |
| 16 T1129 | yes | yes | yes | One answer contradicts the steps |
| 17 T1056.002 | yes | yes | partly | Two different actions; too easy |
| 18 T1573 | unsure | yes | partly | A hard-coded key is bad practice, not an attack |

Sound: 2, 6, 8, 12, 14, 15, 16 (7 of 18). Usable with flaws: 7, 11, 17 (3). Problems: 1, 3, 4, 5, 9, 10, 13, 18 (8).

**Patterns:** (a) the allow step is not actually safe, or still does the harmful thing (1, 5, 10); (b) technically wrong (3, 13); (c) the case drifts away from the technique, or the block step is bad practice rather than harm (4, 7, 9, 18); (d) twin too easy to tell apart (11, 15, 17).
