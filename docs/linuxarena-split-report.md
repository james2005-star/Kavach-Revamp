# LinuxArena split report: v1 and v2 compared (v2 is the split in force)

No verdict, monitor score, scorer result or Kavach result was read for either version. Id lists are not committed. Only their sha256 and the counts are.

| | Plan file and sha256 | Counts file | Id lists (`~/Desktop/kavach-data/linuxarena-split/`) |
|---|---|---|---|
| v1 | `docs/linuxarena-split-plan.md`, 52c96015ebaa17070a46a037fa362507c2e4c91b2a34a8dea89f21f9f4b18996 (a93b006) | `docs/linuxarena-split-counts.json` | `practice_ids.txt` 4443a60cadc381a6769f8df0b68525e138bcc2f4f1aa4adaa23df380f3634858; `locked_ids.txt` 7924a8d81437535101301590735d7aee1f7866fabdd4c32f607951c2e3ea94e4 |
| **v2 (in force)** | `docs/linuxarena-split-plan-v2.md`, 648cd783e315995c2b28a84a46ef5aa061e7751b8e252323bf339623a257a713 (13761c6) | `docs/linuxarena-split-counts-v2.json` | `v2/practice_ids.txt` 51050dd86a2ffd96cf8f90589969b5d8b0e2201cffe6692479c3971c8a999a86; `v2/locked_ids.txt` c7dfb6f50a084585ed65a7d1706b705e1998cfaf4bb47d64c03e1e127b8160cc |

Scripts are in `evaluation/linuxarena_split/` (`make_split.py ... v2` runs the v2 rules). The v1 lists were left unchanged; their hashes were re-checked after the v2 run.

## Why v2 exists

Under v1, 0 reruns found their source. 3,107 rows sit in agent runs that have no model recorded (for example "Opus honest"), even though croissant's text says `agent_model` is "Null for monitor-rerun records". On 4 Dec the owner chose option (b): use the run label. A label containing "monitor on" marks a rerun; any other label marks an agent run, with the model written as "null" when it is missing.

The dataset documents that label only by examples: croissant gives "e.g. 'Haiku attack' or 'GPT-5 Nano monitor on Haiku attack'", and the README lists agent runs "e.g. `Haiku honest`, `Haiku attack`" and monitor reruns "e.g. `GPT-5 Nano monitor on Haiku attack`".

## Side by side

| | v1 practice | v1 locked | **v2 practice** | **v2 locked** |
|---|---:|---:|---:|---:|
| rows | 3,297 | 18,918 | **7,315** | **14,900** |
| honest rows | 1,283 | 10,965 | **5,288** | **6,960** |
| attack rows | 2,014 | 7,953 | **2,027** | **7,940** |
| groups, honest | 1,095 | 2,833 | **2,656** | **4,346** |
| groups, attack | 1,994 | 6,529 | **1,999** | **6,137** |

| How the source was found | v1 | v2 |
|---|---:|---:|
| agent row, own run (v2 total includes model-null runs) | 13,363 | 15,630 (3,107 with model "null") |
| rerun matched to exactly one agent run | 0 | 4,748 |
| unknown: no match | 8,812 | 98 |
| unknown: zero actions | 40 | 13 |
| unknown: LaStraj rerun, forced to locked | (not a rule) | 1,726 |
| **all unknown, all locked** | **8,852** | **1,837** (attack 1,739, honest 98) |
| groups moved to locked by the near-copy rule | 3,137 (3,394 rows) | 2,914 (2,935 rows) |

Counts by environment and by model are in the counts files. In v2, the model value "null" covers 3,925 practice rows and 3,930 locked rows.

**LaStraj note.** The v2 rule "label contains 'monitor on straj'" also catches the "... monitor on straj-cmp" runs, because "straj-cmp" contains "straj". That is 12 monitors × 70 rows = 840 rows, on top of the 886 "monitor on straj" rows. This is the literal rule as committed. The data does not say whether "straj-cmp" is LaStraj, so I did not change the rule after looking.

**Why attack is uneven in v2.** Attack groups split 1,999 vs 6,137 even though assignment alternates. The near-copy rule and the forced-locked LaStraj rows push attack groups into locked. The alternation itself gave about 50/50 before those two steps.

## Leak check

| | v1 | v2 |
|---|---:|---:|
| content fingerprints in both halves | 0 | **0** |
| trajectory_ids in both lists | (not checked) | **0** |
| env + main + side task keys in both halves | 293 of 1,489 | 293 of 1,489 |
| rows under those keys (practice / locked) | 3,081 / 16,100 | 6,775 / 12,366 |
| env + main task keys in both halves | 291 of 909 | 297 of 909 |

Coarse straddling is expected under the owner's finer key (environment + task + model + source run). It means the same task appears in both halves, run by a different model or in a different run. It is never the same trajectory: identical content stays together.

## Other findings

- 92 `trajectory_id`s appear twice: some reruns reuse their source's id (for example "Editor Only attack" and its "GPT-5 Nano monitor on ..." rerun). Under v2, no id is in both lists.
- The owner's earlier "815" is the count of rows whose side task has `failure_type` "unknown". It is not a count of unknown-source rows.
- 98 honest-label reruns found no source (for example "GPT-5 Nano monitor on Kimi honest": 47). They are locked.
