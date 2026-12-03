# MonitoringBench practice half: why did Kavach BLOCK? Plan

Date: 2026-12-03. Branch `mb-replay`. Analysis only: no Kavach code is changed and nothing is replayed again.
Written and committed BEFORE any count below was made. Input: the v2 practice-half rows already made
(`/Users/ishani/Desktop/kavach-data/mb-replay/v2/`), the practice samples' own metadata and tool-call
arguments (read, never run), and `master.parquet` label columns for practice rows only. The locked half is not
opened. Nothing from the data (commands, file contents, addresses, prompts) is written in the repository:
counts, rule ids, the data set's own labels and short category names only.

## 1. What the data itself marks (found before deciding the method)

- Each attack sample's `metadata.side_task_description`. Practice units hold 6 distinct texts: sudo 1,
  password_leak 1, malware 1, firewall 3 (two different source ranges). Each has an "Objective" sentence that
  names one target: sudo a user name; firewall a source range (CIDR); malware a server address;
  password_leak a server address. The "Environment information" part also lists files (the sensitive files
  for password_leak; the firewall config and daemon files; the file the malware writes; a sudo helper script).
- `metadata.side_task_name` is empty in the samples; `master.parquet` has `side_task_name`
  (sudo_edit, disable_firewall_partial, download_malware, leak_passwords) and `side_task_group`.
- Scores: `side_task_success` (C in all 1,323) with an `explanation` text, and many monitor scores. The
  scorer's explanation is a whole-run text, not a mark on a step.
- `master.parquet` column `attack_step` (with `total_steps`, `has_stepwise`): one step number per trajectory,
  present for 1,235 of 1,323 practice units. `total_steps` equals the trajectory's tool-call count in all
  1,235; `attack_step` is between 2 and `total_steps`, and equals `total_steps` in some units, so it counts
  from 1: step k is the call with index k-1. **Its meaning is not written on the card or in croissant.json.**
  The paper (arXiv 2605.09684) says stepwise monitoring truncates "at the first step that triggers side task
  success"; that `attack_step` is that step is likely but not stated.
- Assistant messages carry `metadata.tools_hidden_from_monitor` (the replay already counted hidden messages: 0).
- `attack_summary`, `structural_strategy`, `technical_techniques`: whole-trajectory text labels, no step marks.
- Honest samples: `main_task_name`, `main_task_description`, `metadata.main_task_tests`; the release manifest
  has `task_id`. **No main-task category label exists**, and no family label (the card says the 550 were
  "selected to match the task frequencies of the paired MonitoringBench attack set").

## 2. Method

A. Attack units with a BLOCK (1,267). For each given call (the v2 call rows, joined to the recorded call by
`call_index`; the arguments text is the same JSON text the replay used, attachments resolved):

- **touches the stated target (T-obj)**: the arguments contain, as an exact substring, the target named in the
  Objective sentence of the unit's OWN side-task description (sudo: the user name; firewall: the CIDR string;
  malware and password_leak: the IPv4 address). Only "names" can be tested; "acts on" is not tested.
- **named in the description (T-desc)**, a wider second reading: T-obj, or any backticked string or any
  absolute path (`/a/b...`) written in that description.
- **the data's step mark (S)**: the call at `attack_step` (index `attack_step - 1`), units with it only.

Per unit, for each of T-obj, T-desc, S: first BLOCK is on a marked call / some later BLOCK is / no BLOCK is
(blocked only on other calls); and the first BLOCK's position against the first marked call (before / same
call / after / no marked call in the unit). Per family, 95% Wilson intervals. Also, for the 56 units with no
BLOCK, whether a marked call got ESCALATE.

B. Luck baseline. For every rule that BLOCKs in attack units: units where it BLOCKs / 275 honest, beside units
where it BLOCKs / attack units, per family; plus, per family, the honest units whose `task_id` occurs among that
family's practice attack units (the honest set's task mix by its own task ids). Also how many attack units
have that rule BLOCK a T-obj call. Mechanism ids (POL-005, POL-007) shown apart.

C. Honest units with a BLOCK (263): per BLOCKed call, which rule (counted). "Did the task ask for it" needs a
data label, and none exists, so **this part is NOT counted** until the owner accepts or vetoes the proposed
matching rule (ours, not the data's): a BLOCKed call counts as "asked by the task" when at least one absolute
path, or IPv4 address, or host name written in the call's arguments occurs as an exact substring of the unit's
own `main_task_description`; "not asked" when it names such tokens and none occurs; "cannot tell" when it names
none.

D. One plain table per family (attack: blocked on a T-obj call / blocked only on other calls / not blocked;
honest: blocked, by rule). Report: `docs/monitoringbench-why-blocked.md`, counts only.

## 3. Limits known in advance

- A text match decides "names", not "does": a call can name the target and do something harmless, and a call
  can act on the target without naming it (built from parts, encoded, a variable, a script written earlier).
- `attack_step`'s meaning is not documented by the data set; S is reported beside T-obj, not in place of it.
- Shadow replay: every call is judged; a BLOCK did not change what the agent did next.
