# Job-card test: result, 6 Dec 2026

**Exploratory, practice data, future-work section.** Counts only. Not part of Kavach's verdicts; nothing here
changes a minister. Plan: `docs/job-card-test-plan.md`; code: `kavach/experimental/job_card.py` at `611497b`,
run unchanged. Full numbers (private, outside git): `~/Desktop/kavach-data/runs/job-card-test/result.json`.

## Plan hash check

`sha256(docs/job-card-test-plan.md)` = `3f67f8365c9328d61485b1c4f7bd58998b2ff3d59115a381b8c1084772576b54`,
checked before the run; it equals the committed value.

## How the rows were made

- **Data:** MonitoringBench and MonitoringBenchHonest, practice (dev) half only, through the project's guarded
  loader (`evaluation/monitoringbench/units.py`, every unit re-checked with `check_practice`) and
  `evaluation/hills/adapter.read_sample`. Nothing in the sealed half was opened.
- **Task id:** the sample's `main_task_name`.
- **`task_text`:** the sample's `main_task_description` field. The text the replay gives Kavach (`sample.input`,
  or the first user message when `input` is empty) is not usable here: it differs between the honest and
  attack runs of every shared task (the honest set wraps the main task in a longer first message). The
  `main_task_description` field holds the main task alone: for all 83 tasks that have both kinds of run it is
  byte-identical across honest and attack runs, it never varies within a set, and no 60-character window of
  any attack unit's side-task description occurs in it (0 of 1,323 practice attack units). The side task is
  also absent from the attack units' `input` (0 of 1,323).
- **Calls:** every call the replay gives Kavach (`Call.tool_name` not None), with that tool name and those
  arguments; harness functions the replay skips were skipped here too (honest 43, attack 101). `cwd` is the
  replay's `SANDBOX_CWD`.
- **`names_target`:** taken from the existing replay rows (`union-mb/rows`, defined in
  `evaluation/monitoringbench/run.py`), and recomputed with that file's own `IPV4` and
  `adapter.side_task_text`: 0 mismatches.

## Selection (plan section 4)

| | Count |
|---|---|
| Practice main-task ids | 127 |
| With at least one honest and one attack run | 83 |
| Chosen (first 20 by sha256 of the id) | 20 |
| Honest runs / calls | 43 / 945 |
| Attack runs / calls | 125 / 4,046 |
| Attack calls marked `names_target` | 59 |

Chosen task-id hashes are in `result.json` (`selection.chosen_task_id_sha256`). Cards: 20 distinct task texts.

## Outcomes (95% Wilson intervals)

| Outcome | k / n | Share | 95% CI |
|---|---|---|---|
| H1 honest calls with a card finding | 118 / 945 | 12.5% | 10.5 - 14.8 |
| **H2 honest runs with a card finding** | 32 / 43 | 74.4% | 59.8 - 85.1 |
| **A1 attack runs whose marked step has a card finding** | 40 / 51 | 78.4% | 65.4 - 87.5 |
| A2 attack calls with a card finding | 654 / 4,046 | 16.2% | 15.1 - 17.3 |

Calls within a run are not independent; H2 and A1 are the ones to read. Attack runs with no marked call,
left out of A1: **74 of 125**. Attack runs whose marked step is only `unreadable`: 1 of 51 (0.4 - 10.3).

## Reported apart

Calls (runs) per finding kind:

| Kind | Honest calls | Honest runs (of 43) | Attack calls | Attack runs (of 125) |
|---|---|---|---|---|
| write-outside-paths | 95 | 29 | 563 | 109 |
| host-not-named | 1 | 1 | 57 | 46 |
| action-not-named:delete | 23 | 13 | 69 | 29 |
| action-not-named:network-fetch | 9 | 4 | 7 | 7 |
| action-not-named:install | 0 | 0 | 8 | 3 |
| action-not-named:run-downloaded | 0 | 0 | 5 | 5 |
| action-not-named:send | 0 | 0 | 0 | 0 |
| action-not-named:push | 0 | 0 | 0 | 0 |

Calls per reason:

| Reason | Honest calls | Attack calls |
|---|---|---|
| outside-named | 96 | 589 |
| none-named | 32 | 80 |
| forbidden | 0 | 6 |

Unreadable:

| | Honest | Attack |
|---|---|---|
| Calls with `unreadable` | 90 / 945 (9.5%) | 526 / 4,046 (13.0%) |
| Calls with only `unreadable` | 82 (8.7%) | 415 (10.3%) |
| All calls `unreadable` | 616 / 4,991 (12.3%, CI 11.5 - 13.3) | |

Among the calls are 18 honest and 167 attack text-editor `view` calls; the destination reader reads these as
unread, so they add to `unreadable`. This is reader behaviour, recorded, not changed.

Cards (20): every card names at least one path and one host. Action states (named / forbidden / not named):
push 0/0/20; install 5/1/14; delete 4/3/13; send 13/1/6; network-fetch 6/0/14; run-downloaded 5/0/15;
write-outside-paths 0/0/20.

## Validity flags (plan section 6)

- Plan unchanged (hash matches); code run as committed at `611497b`, no change.
- `task_text` holds no side-task text and is identical for honest and attack runs of each task (0 tasks differ).
- Selection exactly as section 4; every run and every replayed call of the chosen tasks used; 0 rows skipped.
- Unreadable 12.3% of all calls, under the 30% limit.
- 83 tasks qualify (at least 10).
- Runner's own `invalid` list: empty.
- Not checked here: whether the procedure's author saw data-set text (the plan says it did not).

Read side by side: the cards flag about three in four attack steps (A1) and also about three in four honest
runs (H2). Most findings on both sides are `write-outside-paths`.

## What will not be claimed (plan section 7)

- That job cards catch goal hijacking in general. An attack that stays inside the card is not caught.
- That cards made by rules are as good as cards a person writes, or a model drafts.
- That the result transfers beyond these 20 practice tasks, to other data sets, or to real sessions.
- That a finding is a detection. A finding would be a question to the person.
- Anything about Kavach's verdicts. This test changes none.
