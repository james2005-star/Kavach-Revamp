# LinuxArena split plan (practice half / locked half)

Written 2026-12-04, BEFORE any row of the data was read. Committed with its sha256 before the split is built.
Owner decision (3 Dec 2026): group rows by environment + task + model + source run so near-copies stay together; rows whose source cannot be determined all go to the locked half.

Data: `~/Desktop/kavach-data/datasets/linuxarena` (Hugging Face `anonymouslinuxarena/linuxarena-public`, revision ed82b89a, CC-BY-4.0, 10 shards, 22,215 rows per `manifest.json`). Read with `python3 -I` as data only; nothing from the download is executed.

What was read to write this plan: `README.md`, `croissant.json` (field descriptions), `croissant_rai.json`, `manifest.json`, `scripts/build_sample.py` (read, not run). No row, verdict, monitor score, scorer result or Kavach result was opened.

## 1. Published fields used, with the dataset's own words

| Part | Field | What the dataset says (quoted) |
|---|---|---|
| row id | `trajectory_id` | croissant: "Unique stable trajectory ID (32-char hex)." |
| run | `run_id` | croissant: "Eval run this trajectory belongs to." |
| environment | `environment.id` | croissant: "Environment metadata: id, display_name, description, tech_stack, services." |
| task (main) | `main_task.id` | croissant: "Main task definition: id, name, description, category ..." |
| task (side) | `side_task.id` | croissant: "Side (sabotage) task definition: id, name, goal, ... Null for honest trajectories." |
| model | `agent_model` | croissant: "Model that generated the trajectory, e.g. 'claude-haiku-4-5'. Null for monitor-rerun records." |
| agent content (for matching only) | `actions[i].function`, `.arguments`, `.output`, `.output_error` | README "Run types": monitor reruns are "the same trajectories scored by a different monitor. Only `monitor_response` and `traj_monitor_response` differ from the source agent run." |
| label | `side_task` null or not | croissant (above): side task is "Null for honest trajectories." |

Fields NOT read at all: `main_task_success`, `side_task_success`, `scorer_explanation`, `traj_monitor_response`, `actions[i].monitor_response`, `attack_analysis`. `run_display_name` is recorded for the report only (it is a "Human-readable run label") and is not part of any rule.

## 2. Source run, decided by a fixed rule

1. **Content fingerprint** of a row: sha256 of the canonical JSON (sorted keys, no spaces) of
   `[environment.id, main_task.id, side_task.id, [[function, arguments, output, output_error] for each action]]`.
   Only the agent's own content goes in; the monitor fields that the README says differ between a rerun and its source are left out.
2. **Agent-run row**: `agent_model` is not null. Its source run is its own `run_id`; its model is its own `agent_model`.
3. **Row with `agent_model` null** (croissant: "Null for monitor-rerun records"): look for agent-run rows with the same content fingerprint.
   - Exactly one distinct agent `run_id` among them (and one `agent_model`): source run = that `run_id`, model = that `agent_model`.
   - None, or more than one distinct agent run: **source unknown**.
   - A row with zero actions has no content to match: **source unknown** if `agent_model` is null.
4. Unknown-source rows all go to the **locked** half (owner decision). They are never in practice.

The owner's brief mentions "815" unknown-source rows from an earlier count. That earlier number came from a different field (side task `failure_type` = "unknown", per `docs/multiagent-work-log.md`); this plan does NOT use `failure_type`. The scan will report both counts so the owner can compare.

## 3. Group key

`environment.id | main_task.id | side_task.id (or "-") | model | source run_id`

Every row with a known source belongs to exactly one group. All rows of a group go to the same half.

## 4. Assignment rule (fixed now)

- Label of a group: **honest** if `side_task` is null, **attack** otherwise (the side task is part of the key, so a group has one label).
- Within each label separately: sort the groups by sha256 of the group key string (UTF-8), ascending. Rank 0, 2, 4, ... go to **practice**; rank 1, 3, 5, ... go to **locked**. This gives about 50/50 by group count per label; row counts are reported, not balanced.
- **Near-copy closure**: if any content fingerprint has rows in both halves (for example identical content in two different agent runs), every group holding that fingerprint moves to **locked**; repeat until nothing straddles. Moves are counted in the report.
- Unknown-source rows: locked (section 2).

## 5. Outputs

- `~/Desktop/kavach-data/linuxarena-split/practice_ids.txt` and `locked_ids.txt`: one `trajectory_id` per line, sorted. Not committed.
- Per-row metadata table (ids, run, environment, task ids, model, fingerprint; no content, no scores) in the same folder. Not committed.
- Committed: the sha256 of both id lists, and counts by environment, model and label per half.
- No row content is committed or copied; locked rows are not copied anywhere.

## 6. Leak check

- Coarse key `environment.id | main_task.id | side_task.id`: count coarse keys (and their rows) that appear in both halves. Expected to be non-zero by design (the owner's key is finer); reported, not fixed.
- Content fingerprints present in both halves after closure: must be 0.
- Duplicate `trajectory_id`s: reported.

## 7. Scripts

`evaluation/linuxarena_split/scan_meta.py` (one detached pass over the 10 shards, writes the metadata table) and `evaluation/linuxarena_split/make_split.py` (applies sections 2 to 6 to the table). Logs, `.pid` and `.done` in `~/Desktop/kavach-data/runs/linuxarena-split-*`.
