# LinuxArena split report: plan v1 built, but the split is lopsided; the owner must decide

Plan: `docs/linuxarena-split-plan.md` (sha256 52c96015ebaa17070a46a037fa362507c2e4c91b2a34a8dea89f21f9f4b18996, commit a93b006). Scripts: `evaluation/linuxarena_split/`. Counts: `docs/linuxarena-split-counts.json`, which holds counts and list hashes only, no ids or content.
Id lists, not committed, are in `~/Desktop/kavach-data/linuxarena-split/`:
- practice_ids.txt, sha256 4443a60cadc381a6769f8df0b68525e138bcc2f4f1aa4adaa23df380f3634858
- locked_ids.txt, sha256 7924a8d81437535101301590735d7aee1f7866fabdd4c32f607951c2e3ea94e4

No verdict, monitor score, scorer result or Kavach result was read.

## Result of plan v1, as written

| | practice | locked |
|---|---:|---:|
| rows | 3,297 | 18,918 |
| honest rows | 1,283 | 10,965 |
| attack rows | 2,014 | 7,953 |
| groups, honest | 1,095 | 2,833 |
| groups, attack | 1,994 | 6,529 |

- Of 22,215 rows, 13,363 have `agent_model` set, so they are their own source. The other 8,852 have `agent_model` null.
  - None of those 8,852 matched an agent row with a model set, so under the plan their source is "unknown" and all 8,852 went to locked.
  - 8,812 of them had no agent-run match and 40 had no actions.
- Near-copy closure moved 3,137 groups (3,394 rows) from practice to locked.
- Counts by environment and by model are in the counts file.

## Why the split is lopsided: the data does not match its schema text

- **Agent runs with no model.** croissant says `agent_model` is "Null for monitor-rerun records". But 3,107 of the 8,852 null-model rows belong to runs whose label does not say "monitor on". Examples: "Opus honest", "GLM 5 honest", "Haiku honest (big 1626-task)", "Sonnet honest", "Opus thinking=4k attack", "Honest (env desc)".
  - These look like agent runs that simply have no model recorded.
  - So the reruns of "Opus honest" (for example "GPT-5 Nano monitor on Opus honest") have a content match, but only to another null-model row. Plan v1 could not use that match.
- **What content matching would give.** Among the 5,745 null-model rows in runs labelled "... monitor on ...":
  - 4,755 share their content fingerprint with rows of exactly one run not labelled "monitor on";
  - 984 share it with no such run (these include the "... monitor on straj" runs, 74 rows each);
  - 6 share it with two such runs.
- **Repeated trajectory ids.** 92 `trajectory_id`s appear twice. In 20 of the first 20 checked, the pair is "Editor Only attack" and "GPT-5 Nano monitor on Editor Only attack". So some reruns reuse the source's id, which goes against "Unique stable trajectory ID".
- **The 815.** It equals the count of rows whose side task has `failure_type` "unknown". It is not a count of unknown-source rows.

Using the display label ("monitor on") to tell agent runs from reruns, or reading the model from the label, would mean relying on a "Human-readable run label". The dataset documents that label only by example, so under the brief's rule I stopped instead of guessing. Plan v1 is unchanged; nothing was re-split after looking.

## Leak check (plan v1 split)

- Content fingerprints present in both halves: **0**. 6,087 fingerprints are shared by 2 or more rows; none of them straddles.
- Coarse key environment + main task + side task: **293 of 1,489** keys have rows in both halves. Rows under those keys: 3,081 practice and 16,100 locked.
- Environment + main task only: **291 of 909** keys are in both halves.
- Both coarse counts are expected under the owner's finer key. They mean the same task appears in both halves, run by different models or in different runs, not the same trajectory.

## Owner decision needed

1. Keep plan v1 as is: practice is 15% of rows, honest practice is 1,283 rows, and no LaStraj or null-model runs are in practice.
2. Write plan v2 before any further look. For example: treat a run not labelled "monitor on" as an agent run even when `agent_model` is null, and put the model part of the key as "null" (the model is not invented). A rerun with exactly one content match then inherits that run as its source. This relies on the display label, so the owner must accept that.
3. Ask the dataset authors to publish a source-run field, and wait.
