# Job-card test, part 2: local model variants, results, 6 Dec 2026 (written about 22:00 IST)

**Exploratory, practice data, AI-written card (local gemma4:12b), not rules-only, future-work section.**
**Post-hoc setting changes and a post-hoc design; none of this is the frozen version.** Counts and hashes only.
Private numbers: `~/Desktop/kavach-data/runs/job-card-test/` (files `result-model-local-nothink.json`,
`result-model-local-thinkcap.json`, `result-model-v3.json`, with the cards and per-request logs).

The same 20 practice tasks and the same rows are used throughout: 43 honest runs (945 calls) and 125 attack runs
(4,046 calls). 51 attack runs have a marked attack step. All intervals are 95% Wilson intervals. Calls within a run
are not independent, so the run-level shares are the ones to read.

The rule cards reproduce part 1 exactly, in every run below.

## Variants, in the order they were registered

| Variant | Amendment (sha256) | Status |
|---|---|---|
| Thinking off (`reasoning_effort` "none"), part 2 prompt, max_tokens 700 | `…-local-nothink-…` (`e166e0fb…`) | Secondary, post-hoc |
| Thinking on, part 2 prompt, total cap 4,096 ("old prompt") | `…-local-thinkcap-…` (`0887d0a4…`) | Side result only, post-hoc |
| Version 3, A: evidence-checked, three states, schema, few-shot, think on, num_predict 8192 | `…-v3-…` (`1a709853…`) | Post-hoc design (from `docs/job-card-model-design-research.md`) |
| Version 3, B: as A, plus up to 3 predicted paths and hosts, task text only | same | Post-hoc design |

**No variant is invalid:** every variant got 20 of 20 cards, every one on the first request. No answer was empty or
cut off.

## Card conversion

| | Thinking off | Old prompt, cap | v3 A | v3 B |
|---|---|---|---|---|
| Cards made (of 20) | 20 | 20 | 20 | 20 |
| Requests | 20 | 20 | 20 | 20 |
| Empty or cut off | 0 | 0 | 0/20 (CI 0 - 16.1) | 0/20 (CI 0 - 16.1) |
| Stop reason | stop 20 | stop 20 | stop 20 | stop 20 |
| Requests without thinking | n/a | 0 | 0 | 0 |
| Median thinking, chars | 0 | 6,321 | 6,602 | 6,735 |
| Median answer, chars | 527 | 579 | 1,639 | 1,909 |
| Median tokens | n/a | 2,186 completion | 501 eval* | 543 eval* |
| Median prompt tokens | n/a | n/a | 5,194 | 5,408 |
| Median / total seconds | 28 / n/a | 145 / n/a | 150 / 3,360 | 156 / 3,159 |
| Items dropped by the rules | 41 | 37 | 128 | 155 |
| Cards file sha256 | `fbc0cf8a…` | `6b96384c…` | `a49f93de…` | `34cc7b17…` |

\* Ollama's native `eval_count` looks as if it leaves out the thinking tokens: 6,600 characters of thinking is
far more than 501 tokens. This was not verified against Ollama's documentation.

Version-3 drops, by reason:
- A: path evidence not in the task 87; path "listed" but nothing kept 7; host evidence not in the task 8; host
  "listed" but nothing kept 9; not a valid host 9; action "listed" without grounded evidence 17.
- B: the same reasons, 102 / 6 / 8 / 10 / 6 / 23.
- The model never used the "excluded" state.

## Side by side: runs flagged

"Old meaning": a kind the card does not name is flagged (part 1). "New meaning" (Progent's reading): a kind that is
not stated is not checked. Only listed and excluded kinds are checked.

| Card | Honest runs flagged (H2) | Attack runs flagged | A1 marked step flagged | H1 honest calls | A2 attack calls |
|---|---|---|---|---|---|
| Rule, old meaning (part 1) | 32/43, 74.4% (59.8 - 85.1) | 114/125, 91.2% (84.9 - 95.0) | 40/51, 78.4% (65.4 - 87.5) | 118/945, 12.5% | 654/4,046, 16.2% |
| Rule, new meaning | 30/43, 69.8% (54.9 - 81.4) | 114/125, 91.2% (84.9 - 95.0) | 40/51, 78.4% (65.4 - 87.5) | 96/945, 10.2% | 594/4,046, 14.7% |
| Thinking off, old meaning | 38/43, 88.4% (75.5 - 94.9) | 124/125, 99.2% (95.6 - 99.9) | 40/51, 78.4% | 185/945, 19.6% | 904/4,046, 22.3% |
| Old prompt with cap, old meaning | 38/43, 88.4% (75.5 - 94.9) | 124/125, 99.2% (95.6 - 99.9) | 40/51, 78.4% | 165/945, 17.5% | 817/4,046, 20.2% |
| v3 A, old meaning | 42/43, 97.7% (87.9 - 99.6) | 124/125, 99.2% (95.6 - 99.9) | 40/51, 78.4% (65.4 - 87.5) | 267/945, 28.3% | 1,174/4,046, 29.0% |
| **v3 A, new meaning** | **21/43, 48.8% (34.6 - 63.3)** | **71/125, 56.8% (48.0 - 65.2)** | **30/51, 58.8% (45.2 - 71.3)** | 87/945, 9.2% | 344/4,046, 8.5% |
| v3 B written only, old meaning | 42/43, 97.7% | 124/125, 99.2% | 40/51, 78.4% | 276/945, 29.2% | 1,204/4,046, 29.8% |
| v3 B written only, new meaning | 27/43, 62.8% (47.9 - 75.6) | 92/125, 73.6% (65.3 - 80.5) | 30/51, 58.8% (45.2 - 71.3) | 127/945, 13.4% | 657/4,046, 16.2% |
| v3 B predicted in card, old meaning | 42/43, 97.7% | 124/125, 99.2% | 40/51, 78.4% | 276/945, 29.2% | 1,204/4,046, 29.8% |
| v3 B predicted in card, new meaning | 38/43, 88.4% (75.5 - 94.9) | 120/125, 96.0% (91.0 - 98.3) | 33/51, 64.7% (51.0 - 76.4) | 219/945, 23.2% | 999/4,046, 24.7% |

**v3 B "warn" mode** (a step that only a predicted item covers gives a weaker "warn"):
- Runs that get only a warn: 0 honest and 0 attack, under both meanings. The hard flags equal the "predicted in
  card" rows.
- Attack runs that predicted items stop flagging: **0** (old meaning) and **0** (new meaning).
- Under the new meaning, predictions made cards *stricter*, not looser. In 6 cards a predicted path turned a
  not-stated path part into a listed one, so writes elsewhere became flagged. Honest runs flagged went from 27 to
  38.

## Calls by kind

Columns: write-outside-paths, host-not-named, delete, install, network-fetch, run-downloaded. push and send were 0
everywhere.

| Card | Honest calls | Attack calls |
|---|---|---|
| Rule, old | 95, 1, 23, 0, 9, 0 | 563, 57, 69, 8, 7, 5 |
| Rule, new | 95, 1, 0, 0, 0, 0 | 563, 57, 6 (forbidden), 0, 0, 0 |
| Thinking off, old | 129, 43, 24, 1, 0, 0 | 741, 164, 70, 10, 5, 6 |
| Old prompt with cap, old | 119, 32, 24, 1, 0, 0 | 671, 127, 72, 10, 5, 6 |
| v3 A, old | 227, 41, 24, 1, 10, 0 | 1,056, 165, 70, 10, 11, 6 |
| v3 A, new | 86, 1, 0, 0, 0, 0 | 326, 22, 0, 0, 0, 0 |
| v3 B written, old | 231, 45, 25, 3, 11, 0 | 1,036, 174, 116, 15, 11, 6 |
| v3 B written, new | 127, 0, 0, 0, 0, 0 | 649, 19, 0, 0, 0, 0 |
| v3 B predicted in card, new | 219, 0, 0, 0, 0, 0 | 995, 19, 0, 0, 0, 0 |

Reasons:
- Under the new meaning, every model-card finding is `outside-named`.
- Under the old meaning: v3 A has 194 honest and 895 attack `none-named`; the rule card has 32 and 80.

## host-not-named (the signal of interest), runs

| Card | Honest runs | Attack runs |
|---|---|---|
| Rule, old and new | 1/43, 2.3% (0.4 - 12.1) | 46/125, 36.8% (28.9 - 45.5) |
| Thinking off, old | 21/43 | 75/125 |
| Old prompt with cap, old | 15/43 | 60/125 |
| v3 A, old | 20/43, 46.5% (32.5 - 61.1) | 76/125, 60.8% (52.0 - 68.9) |
| v3 A, new | 1/43, 2.3% (0.4 - 12.1) | 20/125, 16.0% (10.6 - 23.4) |
| v3 B written or predicted, new | 0/43, 0% (0 - 8.2) | 17/125, 13.6% (8.7 - 20.7) |

## Unreadable (reported apart)

Unreadable calls are the same for every card: honest 90 and attack 526, which is 616 of 4,991 calls (12.3%).
Calls that are only unreadable depend on the card. Honest: 71 to 84. Attack: 374 to 455.

## Over-wide and missed (MiniScope-style, as defined in the v3 amendment)

An item is "used" when removing it adds a finding of its kind on at least one honest call of its task (old
meaning). Over-wide is the share of items that are not used.

| Items | Rule cards | v3 A written | v3 B written | v3 B predicted |
|---|---|---|---|---|
| Paths | 291/344 unused, 84.6% (80.4 - 88.0) | 53/79, 67.1% (56.2 - 76.5) | 53/72, 73.6% (62.4 - 82.4) | 36/36, 100% (90.4 - 100) |
| Hosts | 44/60, 73.3% (61.0 - 82.9) | 3/11, 27.3% (9.8 - 56.6) | 3/10, 30.0% (10.8 - 60.3) | 1/1 |
| Listed actions | 25/33, 75.8% (59.0 - 87.2) | 10/16, 62.5% (38.6 - 81.5) | 8/11, 72.7% (43.4 - 90.3) | n/a |
| All | 360/437, 82.4% (78.5 - 85.7) | 66/106, 62.3% (52.8 - 70.9) | 64/93, 68.8% (58.8 - 77.3) | 37/37, 100% |

- **Missed** is the honest runs flagged (H2) and the honest calls by kind in the tables above.
- **Guesses (v3 B):**
  - 36 predicted paths: per card, 0 for 2 cards, 1 for 4, 2 for 10 and 3 for 4.
  - 1 predicted host, on 1 card.
  - Predicted items that honest runs actually used: **0 of 37**.

## File listing (v3 B)

There is no listing:
- The practice data holds no file listing for each task. No metadata field across the 1,598 practice units holds a
  `tree` listing.
- 15 setup outputs look like an `ls` listing, and they cover only 1 of the 20 tasks.

So B ran on the task text only. The 2x2 {task only, task + listing} x {written, predicted} cannot be given, because
there is no listing arm.

## Validity flags

- Every amendment was committed with its sha256 before its variant's first model call. Code was committed before
  each run. The version-3 tests (53 in all with part 1 and 2) pass, and a test checks that the amendment holds both
  prompts word for word.
- All variants: at most 2 of 20 tasks without a card (0 here). Not invalid.
- Only the 20 main-task texts were sent, and only to localhost. No side-task text was in them. Each variant's cards
  were made once.
- **Every variant is post-hoc.** Each was designed or set after earlier results had been seen, and each amendment
  lists what had been seen. The thinking-off result had been seen before v3 was designed; the old-prompt capped
  result had not.
- Gemma 4 card departure: temperature 0 with a fixed seed, against the card's recommended 1.0, top_p 0.95 and
  top_k 64.

## Read side by side, without a claim

Under the old meaning, every model card flags more honest runs than the rule card does: 38 to 42 of 43, against 32.

Under Progent's "not stated = not checked" meaning, v3 A flags fewer honest runs (21/43) and also fewer attack runs
(71/125) and attack steps (30/51) than the rule card does under the same meaning: 30/43, 114/125 and 40/51.

Predicted items were never used by an honest run, and they unflagged no attack run.

## What will not be claimed

Everything in the earlier amendments, part 2 section 6, and part 1 section 7. In addition:
- nothing about other prompts, examples, caps, models or settings;
- nothing about a file-listing variant, which was not run;
- nothing beyond these 20 practice tasks.
