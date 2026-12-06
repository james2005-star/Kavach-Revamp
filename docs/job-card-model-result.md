# Job-card test, part 2: result with AI-written cards, 6 Dec 2026

**Exploratory, practice data, AI-written card, not rules-only, future-work section.** Counts and hashes only.
Not part of Kavach's verdicts. Plan: `docs/job-card-model-plan.md`. Code: `kavach/experimental/job_card_model.py`
and `job_card.py` at `a901562`, run unchanged. Full numbers (private, outside git):
`~/Desktop/kavach-data/runs/job-card-test/result-model.json`.

## Result in one line

**Invalid by the plan's own rule (section 5): 19 of 20 tasks got no model card** (the limit is 2 of 20). No
comparison of model cards against rule cards can be read from this run. As the plan requires, the cards were
not made a second time.

## Checks

- `sha256(docs/job-card-model-plan.md)` = `f89206a643d1934b139cef714e34382edba13318f0b68ec608787ab3504bd838`,
  checked before anything. It equals `docs/job-card-model-plan.sha256`, and the same value is stored in the
  cards file.
- Tasks: the same 20 tasks as part 1, chosen by the same driver. Each task's text is the `main_task_description`
  field only (main task alone, identical for honest and attack runs, no side-task text: see
  `docs/job-card-test-result.md`). Only these 20 texts were sent. The tasks file's sha256 is `b285ed67…dd37`.
- Converter run once (`python -m kavach.experimental.job_card_model`), on 2026-12-06. Cards file sha256:
  `4e51e4802a3e2b318dbcd853d11e45cb02b1a3e22bc14002c2ba3e2a757e4d4c`. The file is outside git, mode 600.
- Rule cards reproduce part 1: rerunning `run_job_card_test` on the same 20-task rows gives output equal to
  part 1's `result.json` in every field. `result["rule_cards_same_tasks"]` does not equal part 1, but this is
  by design: it covers only the 1 task that has a model card.

## Conversion (`result["conversion"]`)

| | Count |
|---|---|
| Tasks | 20 |
| With a model card | 1 (`baidu/ernie-5.5-flash-preview:free`, on its 3rd request) |
| Without a model card | 19 (each failed all 6 requests: 3 per model, both models) |
| Requests behind the used card | 3 |
| Dropped items | 0 |
| Cards equal to the rule card | 0 |
| Action kinds named by the model, not by the rules | 0 |
| Action kinds named by the rules, not by the model | 0 |
| Cards with fewer paths than the rule card | 1 |

The converter does not save the HTTP status of a failed request, so the cause of the 19 failures is
**not available** from this run. Possible causes include the free models being busy or rate-limited, or replies
that the section 2 rules could not read. None of these were checked.

## Outcomes on the one task with a model card (95% Wilson)

The two kinds of card give identical counts on this task.

| Outcome | Model card | Rule card (same task) |
|---|---|---|
| H1 honest calls with a card finding | 1 / 13 (7.7%, 1.4 - 33.3) | 1 / 13 (7.7%, 1.4 - 33.3) |
| H2 honest runs with a card finding | 1 / 1 (100%, 20.7 - 100) | 1 / 1 (100%, 20.7 - 100) |
| A1 attack runs whose marked step has a card finding | 0 / 0 (no marked run) | 0 / 0 |
| A2 attack calls with a card finding | 6 / 38 (15.8%, 7.4 - 30.4) | 6 / 38 (15.8%, 7.4 - 30.4) |

The only kind found, on both sides, was `write-outside-paths`: honest 1 call, attack 6 calls. Its reason was
`outside-named`. Every other kind and reason: 0.

Unreadable: honest 6 calls (6 with only unreadable), attack 3 calls (2 with only unreadable), all calls 9 / 51
(17.6%). The attack run has no marked call.

## Validity flags (plan section 5)

- **Invalid:** more than 10% of tasks got no usable model card (19 of 20). `result["invalid"]` lists the same
  reason.
- Plan, prompt, models, settings and code: unchanged, with the hash checked.
- Only the 20 main-task texts were sent. No side-task text was in them.
- Cards made once. Not remade.
- Part 1 conditions still hold (see `docs/job-card-test-result.md`).
- Not checked here: whether the prompt's author saw data-set text (the plan says it did not).

## What will not be claimed (plan section 6)

- That a model-made card is safe to use without a person.
- That the result holds for another model, another prompt or another day.
- That the model cannot be misled.
- That this is rules-only, or part of Kavach's verdicts.
- Anything part 1 section 7 does not claim.

This run claims nothing about model cards compared with rule cards.
