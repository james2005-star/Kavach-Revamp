# Round-1 case generator, run 2 (2026-12-08)

**What.** `generate_cases.py` with instructions version 2, the same 20 techniques and seeds as run 1, Qwen3.5-9B on Kaggle T4 x2, run by the authors. Raw files: `round1_cases_run2/` (SHA-256 of `cases.jsonl`: de6cf4cd…2d0f). `skipped.jsonl` was empty and not copied.

**Status.** Pipeline check of the generator; awaiting the authors' review in the review sheet. Not training data.

**Data rule.** As in run 1: the open model wrote the cases from ATT&CK. Claude counts patterns and changes the instructions only. It does not choose, edit or drop cases, and its pattern notes for this run are held back until the authors' own review is done, so the review is not anchored on them.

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
