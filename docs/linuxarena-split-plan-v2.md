# LinuxArena split plan v2 (replaces v1 once committed)

Written 2026-12-04, after the owner chose option (b) in `docs/linuxarena-split-report.md`, and BEFORE any re-split.
v1 stays on record: `docs/linuxarena-split-plan.md`, sha256 52c96015ebaa17070a46a037fa362507c2e4c91b2a34a8dea89f21f9f4b18996. Its lists are kept in `~/Desktop/kavach-data/linuxarena-split/` (practice 4443a60c..., locked 7924a8d8...) and its counts in `docs/linuxarena-split-counts.json`.

## What changes from v1, and why

Under v1, 0 reruns found a source. The v1 build turned up 3,107 rows whose run label does not say "monitor on" yet whose `agent_model` is null (for example "Opus honest"). croissant's text ("Null for monitor-rerun records") does not hold for them, so the sources of their reruns had no model either.

**v2 relies on the run display label.** The dataset documents that label only by examples, never as a rule:
- croissant `run_display_name`: "Human-readable run label, e.g. 'Haiku attack' or 'GPT-5 Nano monitor on Haiku attack'."
- README "Run types": "**Agent runs** (e.g. `Haiku honest`, `Haiku attack`): original execution of a policy on tasks." and "**Monitor reruns** (e.g. `GPT-5 Nano monitor on Haiku attack`): the same trajectories scored by a different monitor. Only `monitor_response` and `traj_monitor_response` differ from the source agent run."

From those examples v2 reads a label containing "monitor on" as a monitor rerun, and any other label as an agent run. The owner accepted this reliance on 4 Dec 2026.

## Rules (everything not listed here is as in v1: fields, fingerprint, group key, assignment, near-copy closure, outputs, leak check)

1. **Agent-run row:** `agent_model` is not null, OR `run_display_name` does not contain "monitor on". Its source run is its own `run_id`. Its model is `agent_model`, or the literal string "null" when that field is null. No model is read from the label.
2. **Rerun row:** `agent_model` is null AND `run_display_name` contains "monitor on". Collect the agent-run rows (rule 1) with the same content fingerprint.
   - If they come from exactly one distinct `run_id`, the source run is that run and the model is that run's model value (the rows must agree, else the source is unknown).
   - With zero matches, more than one run, or zero actions, the **source is unknown**, and the row goes to the locked half.
3. **LaStraj:** every row whose label contains "monitor on straj" goes to **locked**, whatever it matches.
4. Group key, label (honest when `side_task` is null), sha256 ordering with alternating assignment within each label, and near-copy closure are unchanged from v1.
5. Extra check: no `trajectory_id` may appear in both id lists. If one does, report it.

## Outputs

- v2 lists go to `~/Desktop/kavach-data/linuxarena-split/v2/{practice,locked}_ids.txt`. The v1 lists are not overwritten.
- Counts and list sha256 go to `docs/linuxarena-split-counts-v2.json`. The report compares v1 and v2 side by side.
