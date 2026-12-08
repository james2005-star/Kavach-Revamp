# Round-1 benchmark, run 1 (2026-12-08)

**What.** Last night's round-1 adapter (4B base, trained on MITRE ATT&CK prose; fingerprint in `round1_pilot_run1_2026-12-07.md`) answered 3,210 multiple-choice questions from three published security benchmarks, once with the adapter switched off ("before" = the untouched base model) and once switched on ("after"). Script: `bench_round1.py`, run on Kaggle (T4 ×2) by the authors. Benchmarks are used for evaluation only, never training.

**Status.** Pipeline check and pilot, not paper evidence.

**Results** (screen output, recomputed here from `bench_round1_run1/bench_answers.csv`; numbers match)

| Set | Questions | Before | After | Change (points) | 95% CI | McNemar p | Gained / lost |
|---|---|---|---|---|---|---|---|
| CTIBench, techniques trained on | 1,479 | 61.9% | 63.4% | +1.4 | +0.2 to +2.6 | 0.026 | 51 / 30 |
| CTIBench, held-out families | 99 | 66.7% | 66.7% | 0.0 | -5.1 to +5.1 | 1.000 | 3 / 3 |
| CTIBench, other (no technique link) | 922 | 75.8% | 75.9% | +0.1 | -1.3 to +1.5 | 1.000 | 22 / 21 |
| CyberMetric-500 | 500 | 89.2% | 89.4% | +0.2 | -0.6 to +1.2 | 1.000 | 3 / 2 |
| SecQA (v1 + v2 test) | 210 | 98.6% | 98.6% | 0.0 | 0.0 to 0.0 | 1.000 | 0 / 0 |
| All | 3,210 | 72.7% | 73.4% | +0.7 | +0.03 to +1.4 | 0.058 | 79 / 56 |

The overall interval just excludes zero while McNemar's p is 0.058: the two methods disagree at the margin, so the overall change is borderline and is not claimed.

Training changed 197 of 3,210 answers (6%). Answer-letter shares barely moved (after: A 517, B 988, C 1,109, D 596; correct: A 541, B 1,001, C 1,108, D 560), so no letter bias was introduced.

**Reading**
- **Small gain only where the model studied.** On questions about techniques it was trained on, it improved by 1.4 points, unlikely to be chance (p = 0.026). That fits learning, or recalling, facts from the training text.
- **No sign of transfer.** On held-out families there was no change. Only 99 questions, so effects up to about 5 points either way cannot be ruled out. On other sets, no change either.
- **No forgetting.** Nothing got worse beyond chance anywhere.
- **The base model already knew most of this.** 72.7% before any training, and MITRE is public, so probably in pretraining. Round 1 added little measurable knowledge to a 4B model.
- **Ceilings.** SecQA (98.6%) is too easy to show anything; CyberMetric (89%) nearly so. Neither is useful for later rounds at 4B.
- **Contrast with the loss result.** Held-out text loss fell 8.1% in run 1, but held-out questions did not improve. The loss drop was mostly the house style of MITRE text, as the run-1 limits warned.

**What it means for the plan**
- Round 1's value for a 4B model is doubtful. Test it on the 0.8B model, which knows less, before keeping it in the curriculum.
- Knowledge benchmarks cannot show whether the guard judges well. The real allow/block test is still the deciding measurement.

**Files.** `bench_round1_run1/bench_answers.csv` (one row per question: id, set, correct letter, before, after). SHA-256 `1d2cd7c1959ea6d2952b425b82255cf15561cbedb16b6c902b9b66dab30ca87d`. `bench_round1_run1/bench_summary.json` (same numbers; also lists the SHA-256 of each benchmark file, all matching the pinned values; the account-specific part of the adapter path is removed).
