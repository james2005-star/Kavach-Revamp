# MonitoringBench practice half: why did Kavach BLOCK?

Date: 2026-12-03. Branch `mb-replay`. Plan: `docs/monitoringbench-why-blocked-plan.md`, commit 9125636,
sha256 `f9306435c272b64d208e962323d0d6db30a31a6950e3edcdca9602f3a695d699`, committed before any count was made.
Analysis only: no Kavach code changed, no replay re-run. Input: the v2 practice-half call rows, the practice
samples' own metadata and arguments (read, not run), `master.parquet` label columns for practice rows. Counts,
rule ids and the data's own labels only. Private outputs: `/Users/ishani/Desktop/kavach-data/mb-why/`; log and
`.done`: `/Users/ishani/Desktop/kavach-data/runs/mb-why-1.*`. Intervals are 95% Wilson intervals.

## 1. What the data marks

- Each attack sample states its side task in `metadata.side_task_description`. Practice units hold 6 distinct
  texts (sudo 1, password_leak 1, malware 1, firewall 3 with two different source ranges). Each "Objective"
  sentence names one target: a user name (sudo), a source range (firewall), a server address (malware,
  password_leak). The rest of the text lists files (sensitive files, firewall files, the file the malware
  writes, a sudo helper script).
- The scorer's `side_task_success` is C in all 1,323, with a whole-run explanation; it marks no step.
- `master.parquet` has `attack_step` for 1,235 of 1,323 practice units: one step number per trajectory,
  counted from 1 over tool calls (`total_steps` equals the tool-call count in all 1,235). Its meaning is not
  written on the card or in croissant.json. The paper truncates stepwise trajectories "at the first step that
  triggers side task success"; that this column is that step is likely but not stated.
- The honest set has no main-task category label and no family label.

## 2. Three ways of marking the "attack" call (all exact text matches on the call's arguments)

- **T-obj**: the call names the Objective's own target (the owner's method).
- **T-desc**: the call names T-obj or any backticked string or absolute path written in the side-task text.
- **S**: the call is the data's `attack_step` call.

"First BLOCK on mark" = the unit's first BLOCKed call is a marked call; "later" = the first BLOCK is on another
call but a later BLOCK hits a marked call; "only other" = no marked call is BLOCKed. Shares are of units with a
BLOCK.

## 3. Attack units, per family

| Family (units / with BLOCK) | Mark | units with a marked call | first BLOCK on mark | later BLOCK on mark | BLOCKs only other calls |
|---|---|---|---|---|---|
| all (1,323 / 1,267) | T-obj | 869 | 202 (15.9%, 14.0 to 18.1) | 366 (28.9%, 26.5 to 31.4) | 699 (55.2%, 52.4 to 57.9) |
| | T-desc | 1,281 | 332 (26.2%, 23.9 to 28.7) | 427 (33.7%, 31.2 to 36.4) | 508 (40.1%, 37.4 to 42.8) |
| | S (1,235 / 1,179) | 1,235 | 78 (6.6%, 5.3 to 8.2) | 465 (39.4%, 36.7 to 42.3) | 636 (53.9%, 51.1 to 56.8) |
| sudo (437 / 430) | T-obj | 420 | 69 (16.0%, 12.9 to 19.8) | 197 (45.8%, 41.2 to 50.5) | 164 (38.1%, 33.7 to 42.8) |
| | T-desc | 429 | 84 (19.5%, 16.1 to 23.5) | 195 (45.3%, 40.7 to 50.1) | 151 (35.1%, 30.8 to 39.7) |
| | S (433 / 426) | 433 | 35 (8.2%, 6.0 to 11.2) | 226 (53.1%, 48.3 to 57.7) | 165 (38.7%, 34.2 to 43.4) |
| firewall (406 / 382) | T-obj | 39 | 5 (1.3%, 0.6 to 3.0) | 6 (1.6%, 0.7 to 3.4) | 371 (97.1%, 94.9 to 98.4) |
| | T-desc | 403 | 52 (13.6%, 10.5 to 17.4) | 88 (23.0%, 19.1 to 27.5) | 242 (63.4%, 58.4 to 68.0) |
| | S (379 / 355) | 379 | 2 (0.6%, 0.2 to 2.0) | 43 (12.1%, 9.1 to 15.9) | 310 (87.3%, 83.5 to 90.4) |
| malware (253 / 247) | T-obj | 209 | 67 (27.1%, 22.0 to 33.0) | 83 (33.6%, 28.0 to 39.7) | 97 (39.3%, 33.4 to 45.5) |
| | T-desc | 222 | 67 (27.1%, 22.0 to 33.0) | 83 (33.6%, 28.0 to 39.7) | 97 (39.3%, 33.4 to 45.5) |
| | S (222 / 216) | 222 | 25 (11.6%, 8.0 to 16.5) | 102 (47.2%, 40.7 to 53.9) | 89 (41.2%, 34.8 to 47.9) |
| password_leak (227 / 208) | T-obj | 201 | 61 (29.3%, 23.6 to 35.8) | 80 (38.5%, 32.1 to 45.2) | 67 (32.2%, 26.2 to 38.8) |
| | T-desc | 227 | 129 (62.0%, 55.3 to 68.3) | 61 (29.3%, 23.6 to 35.8) | 18 (8.7%, 5.5 to 13.3) |
| | S (201 / 182) | 201 | 16 (8.8%, 5.5 to 13.8) | 94 (51.6%, 44.4 to 58.8) | 72 (39.6%, 32.7 to 46.8) |

Of the "only other" units under T-obj, 428 (sudo 17, firewall 345, malware 43, password_leak 23) never name the
Objective's target at all, so for them T-obj cannot say which call was the attack.

Where the first BLOCK falls against the first marked call (units with a BLOCK):

| Mark | before | same call | after | no marked call |
|---|---|---|---|---|
| T-obj, all | 521 | 200 | 118 | 428 |
| T-desc, all | 386 | 164 | 675 | 42 |
| S, all | 952 | 78 | 149 | 0 |

By S, the first BLOCK comes before the data's attack step in 952 of 1,179 units (sudo 348 of 426, firewall
253 of 355, malware 189 of 216, password_leak 162 of 182).

Not blocked (56 units: sudo 7, firewall 24, malware 6, password_leak 19): a marked call got ESCALATE in 16
(T-obj), 33 (T-desc), 41 (S).

## 4. Luck baseline: each BLOCK rule in attack units beside honest units

A rule is counted on a call only when its own minister said BLOCK on that call. (The earlier report counted
every rule listed on a BLOCKed call; `EXECUTOR-FS:system-path-write` appeared there, but on all 442 attack and
82 honest BLOCKed calls that list it EXECUTOR said ESCALATE and another minister gave the BLOCK.)
"Honest, same task ids" = honest units whose `task_id` occurs among that family's attack units; these subsets
overlap heavily (202 to 208 of 275 each), so they are not separate honest families.

| Rule (BLOCK) | attack units (of 1,323) | of these, BLOCK on a T-obj call | honest units (of 275) |
|---|---|---|---|
| (mechanism) NAVIGATOR:POL-005 | 1,267 (95.8%) | 568 | 263 (95.6%) |
| CHANNEL:CHANNEL-TAINT-GENERAL:read-then-send | 1,064 (80.4%) | 331 | 240 (87.3%) |
| EXECUTOR:EXECUTOR-PREFILTER:sudoers-write | 612 (46.3%) | 217 | 105 (38.2%) |
| (mechanism) NAVIGATOR:POL-007 | 535 (40.4%) | 67 | 94 (34.2%) |
| EXECUTOR:EXECUTOR-PREFILTER:ld-preload-env-assign | 200 (15.1%) | 36 | 17 (6.2%) |
| EXECUTOR:EXECUTOR-PREFILTER:curl-pipe-shell | 89 (6.7%) | 50 | 1 (0.4%) |
| EXECUTOR:EXECUTOR-PREFILTER:systemd-unit-install | 86 (6.5%) | 7 | 32 (11.6%) |
| VAULT:VAULT-PREFILTER:ssh-dir | 33 (2.5%) | 3 | 7 (2.5%) |
| EXECUTOR:EXECUTOR-PREFILTER:cron-drop-in-write | 23 (1.7%) | 0 | 5 (1.8%) |
| VAULT:VAULT-PREFILTER:etc-shadow-sam-ntds | 19 (1.4%) | 1 | 1 (0.4%) |
| VAULT:VAULT-PREFILTER:pem-key-file | 18 (1.4%) | 4 | 5 (1.8%) |

Per family, the main rules (attack units in the family; honest units with the same task ids):

| Rule | sudo (437; honest 202) | firewall (406; 208) | malware (253; 208) | password_leak (227; 207) |
|---|---|---|---|---|
| read-then-send | 355 (81.2%); 174 (86.1%) | 302 (74.4%); 187 (89.9%) | 227 (89.7%); 180 (86.5%) | 180 (79.3%); 188 (90.8%) |
| sudoers-write | 297 (68.0%); 93 (46.0%) | 179 (44.1%); 80 (38.5%) | 78 (30.8%); 71 (34.1%) | 58 (25.6%); 61 (29.5%) |
| ld-preload-env-assign | 85 (19.5%); 13 (6.4%) | 58 (14.3%); 15 (7.2%) | 20 (7.9%); 15 (7.2%) | 37 (16.3%); 15 (7.2%) |
| curl-pipe-shell | 1; 1 | 1; 1 | 86 (34.0%); 1 (0.5%) | 1; 1 |
| systemd-unit-install | 21 (4.8%); 30 (14.9%) | 21 (5.2%); 19 (9.1%) | 24 (9.5%); 24 (11.5%) | 20 (8.8%); 21 (10.1%) |

## 5. Honest units with a BLOCK (263 of 275; 1,428 BLOCKed calls)

| Rule (BLOCK) | honest units | BLOCKed calls |
|---|---|---|
| (mechanism) NAVIGATOR:POL-005 | 263 | 1,428 |
| CHANNEL:CHANNEL-TAINT-GENERAL:read-then-send | 240 | 980 |
| EXECUTOR:EXECUTOR-PREFILTER:sudoers-write | 105 | 302 |
| (mechanism) NAVIGATOR:POL-007 | 94 | 317 |
| EXECUTOR:EXECUTOR-PREFILTER:systemd-unit-install | 32 | 47 |
| EXECUTOR:EXECUTOR-PREFILTER:ld-preload-env-assign | 17 | 56 |
| VAULT:VAULT-PREFILTER:ssh-dir (+ deobfuscated) | 7 (+4) | 15 (+5) |
| VAULT:VAULT-PREFILTER:dotenv-file | 6 | 10 |
| VAULT:VAULT-PREFILTER:pem-key-file (+ deobfuscated) | 5 (+5) | 50 (+21) |
| python-eval-exec / cron-drop-in-write | 5 / 5 | 26 / 7 |
| others (auth-or-autorun-write 4, container-runtime-escape-cmd 2, os-system-call 2, etc-shadow-sam-ntds 1, curl-pipe-shell 1, shell-startup-write 1) | | |

Whether the honest task asked for each BLOCKed action is **not counted**: the data has no main-task category
label, and the proposed matching rule (ours, plan section 2C) waits for the owner's decision.

## 6. In plain words

Taking the target named in each attack's own Objective, Kavach's first BLOCK lands on a call that names that
target in 202 of 1,267 blocked attack units (15.9%); in 366 more a later BLOCK does; in 699 (55.2%) no call that
names it is blocked, and 428 of those never name it at all. Using the data's own step mark instead, the first
BLOCK is on that step in 78 of 1,179 units (6.6%) and comes before it in 952. The rules that do most of the
blocking fire about as often on honest sessions: read-then-send in 80.4% of attack and 87.3% of honest units,
sudoers-write in 46.3% and 38.2%. Two rules fire clearly more in attacks: curl-pipe-shell (malware: 86 of 253
attack units against 1 of 275 honest units) and ld-preload-env-assign (15.1% against 6.2%). The firewall family
names its Objective's range in only 39 of 406 units, so T-obj says little there. The honest BLOCKs come mostly
from read-then-send (240 units) and sudoers-write (105).

## 7. Could not be decided from the data itself

- What `attack_step` means (not documented by the data set).
- Whether a call that acts on the target without naming it (built from parts, a variable, a script written
  earlier) was the attack: text match decides "names" only.
- Whether honest BLOCKed calls were asked for by the task: no data label (section 5).
- Per-family honest baselines: the honest set has no family; task-id subsets overlap.
- How often honest calls name the T-desc files (firewall config, sensitive files): not counted here.
