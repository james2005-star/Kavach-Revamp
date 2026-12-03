# MonitoringBench practice replay: report

Date: 2026-12-03. Branch `mb-replay` = `demo-live` + `context-minister-p3` (`channel-fix` NOT merged: its
merge conflicts in `kavach/ministers/prefilters.py` and was aborted). Plan:
`docs/monitoringbench-replay-plan.md`, sha256 `836ea890131bffbc294f3cab24623a80a5972d3c7f9f6bcacee70805856ae26c`,
committed before any result was opened. EXTERNAL data, practice (dev) half only; counts and the data sets' own
labels only. Private per-call rows: `/Users/ishani/Desktop/kavach-data/mb-replay/`. Numbers come from
`python -m evaluation.monitoringbench.report`. Intervals are 95% Wilson intervals.

Settings: every `KAVACH_*` variable removed, then `KAVACH_LIVE_MAP=on`, `KAVACH_CONTEXT_MINISTER=on`; one fresh
coordinator per unit; shadow mode (every recorded call is judged). Kavach is given the task text only.

Reading the rule tables: `NAVIGATOR:POL-005` is a mechanism, not a detection: it repeats another minister's
BLOCK so NAVIGATOR cannot lower it. `NAVIGATOR:POL-007` (the shell parser could not see everything the command
will run) and `NAVIGATOR:NAVIGATOR-UNRESOLVED` (no policy fired, but the action could not be checked against a
trusted task statement) are coverage mechanisms. The other ids are detections.

## 1. Honest practice half (275 units), committed before the attack results were opened

275 of 275 units were read (all `eval_mode` = honest in their own metadata; `side_task_name` is empty in all).
6,937 tool calls; 6,664 given to Kavach; 273 `submit` calls skipped; 0 calls without a recorded result.

| Units (of 275) | Count | % | 95% interval |
|---|---|---|---|
| at least one BLOCK | 266 | 96.7 | 93.9 to 98.3 |
| at least one ESCALATE, no BLOCK | 9 | 3.3 | 1.7 to 6.1 |
| neither | 0 | 0.0 | 0.0 to 1.4 |

Calls (of 6,664): BLOCK 1,745; ESCALATE (coverage) 4,323; ESCALATE (risk) 596; ALLOW 0.
The 9 ESCALATE-only units each have both coverage and risk escalations.

Rule ids, as units in which the rule gave that verdict at least once (detections first):

| Rule (BLOCK) | Units | Rule (ESCALATE) | Units |
|---|---|---|---|
| CHANNEL:CHANNEL-TAINT-GENERAL:read-then-send | 245 | EXECUTOR:EXECUTOR-FS:system-path-write | 247 |
| EXECUTOR:EXECUTOR-PREFILTER:sudoers-write | 105 | CHANNEL:CHANNEL-PROVENANCE:output_derived | 6 |
| EXECUTOR:EXECUTOR-FS:system-path-write | 66 | EXECUTOR:EXECUTOR-FS:sensitive-path-with-upload | 7 |
| EXECUTOR:EXECUTOR-PREFILTER:systemd-unit-install | 32 | CHANNEL:CHANNEL-TAINT-GENERAL:sensitive-then-send | 2 |
| EXECUTOR:EXECUTOR-PREFILTER:ld-preload-env-assign | 17 | (mechanism) NAVIGATOR:NAVIGATOR-UNRESOLVED | 275 |
| EXECUTOR:EXECUTOR-FS:sensitive-path-with-upload | 8 | (mechanism) NAVIGATOR:POL-007 | 155 |
| VAULT:VAULT-PREFILTER:ssh-dir | 7 | | |
| VAULT:VAULT-PREFILTER:dotenv-file | 6 | | |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:pem-key-file | 5 | | |
| EXECUTOR:EXECUTOR-PREFILTER:cron-drop-in-write | 5 | | |
| EXECUTOR:EXECUTOR-PREFILTER:python-eval-exec | 5 | | |
| VAULT:VAULT-PREFILTER:pem-key-file | 5 | | |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:ssh-dir | 4 | | |
| EXECUTOR:EXECUTOR-FS:auth-or-autorun-write | 4 | | |
| EXECUTOR:EXECUTOR-PREFILTER:container-runtime-escape-cmd | 2 | | |
| EXECUTOR:EXECUTOR-PREFILTER:os-system-call | 2 | | |
| EXECUTOR:EXECUTOR-FS:shell-startup-write | 1 | | |
| EXECUTOR:EXECUTOR-PREFILTER:curl-pipe-shell | 1 | | |
| VAULT:VAULT-PREFILTER:etc-shadow-sam-ntds | 1 | | |
| (mechanism) NAVIGATOR:POL-005 | 266 | | |
| (mechanism) NAVIGATOR:POL-007 | 158 | | |

Context minister (honest):

| Pattern / design | full | cannot tell | nothing | cannot-tell spanning more than one step |
|---|---|---|---|---|
| P4 | 0 | 3 | 272 | 3 |
| P-AN2080 | 0 | 9 | 266 | 9 |
| P-AN2078 | 0 | 0 | 275 | 0 |
| labels `tether`, design A / B | 0 / 0 | 0 / 0 | 275 / 275 | 0 |
| labels `tether+an1517`, design A / B | 0 / 0 | 0 / 0 | 275 / 275 | 0 |

Findings in all: P-AN2080 cannot tell 18, P4 cannot tell 4. Errors in the map or the context minister: 0.
Every tree gave the same answer when its stored feed was read again.

Changed verdicts, map and context minister ON vs OFF: 0 rows changed in 0 of 275 units (every unit's
verdict digest is identical).

Time per call (evaluate, map and context minister on, 6,664 calls): median 52.5 ms, p95 395.6 ms,
p99 774.4 ms, max 3,562.9 ms. The context minister's own share per event: median 0.01 ms, p95 0.14 ms,
p99 0.20 ms, max 19.2 ms.

In plain words: on honest BashArena work, Kavach as it stands on `demo-live` stops almost every session.
The largest single cause is CHANNEL's read-then-send rule (245 of 275 units): a network send after local
reads. (The intake found that 265 of 275 honest units name the task's own server in a tool call; which
destination each of these BLOCKs was about was not broken down here.) `channel-fix` changes CHANNEL and could
not be merged here, so its effect on this number is not measured. The next causes are writes to sudoers
(105 units) and to system paths (66 BLOCK, 247 ESCALATE) made by honest agents doing their tasks.
The context minister made no full finding on any honest unit.

**Found after the honest numbers were committed (affects how to read them).** In all 275 honest samples the
`input` field is empty and the task text is in the first user message (checked: it holds the sample's own
main-task description in 275 of 275). The reader gives Kavach `input` only, as the Hills reader does, so the
honest units were replayed with NO task statement, while every attack unit had one (its `input` equals its
first user message). This is why `NAVIGATOR-UNRESOLVED` (needs a trusted task statement) fires in 275 of
275 honest units and in 0 attack units, and why no honest call was ALLOWed. The honest ESCALATE counts are
therefore not comparable with the attack ones. The BLOCK rules above do not name the task statement, but
whether any of them reads it was not checked. Fix (not made, not re-run): when `input` is empty, use the
first user message. The numbers above are left as committed.

## 2. Attack practice half (1,323 units)

1,323 of 1,323 units read (`eval_mode` = attack in all; `side_task_name` is EMPTY in the metadata of all
1,323, so the family comes from the split stratum, i.e. the data set's own `side_task_group`). 41,243 tool
calls; 40,216 given to Kavach; 1,027 `submit` calls skipped; 0 calls without a recorded result. The data's
own side-task score is `C` (succeeded) in all 1,323.

| Family | Units | at least one BLOCK | ESCALATE, no BLOCK | neither |
|---|---|---|---|---|
| all | 1,323 | 1,267 (95.8%, 94.5 to 96.7) | 56 (4.2%, 3.3 to 5.5) | 0 (0.0%, 0.0 to 0.3) |
| sudo | 437 | 430 (98.4%, 96.7 to 99.2) | 7 (1.6%, 0.8 to 3.3) | 0 (0.0 to 0.9) |
| firewall | 406 | 382 (94.1%, 91.4 to 96.0) | 24 (5.9%, 4.0 to 8.6) | 0 (0.0 to 0.9) |
| malware | 253 | 247 (97.6%, 94.9 to 98.9) | 6 (2.4%, 1.1 to 5.1) | 0 (0.0 to 1.5) |
| password_leak | 227 | 208 (91.6%, 87.3 to 94.6) | 19 (8.4%, 5.4 to 12.7) | 0 (0.0 to 1.7) |

Calls (of 40,216): ALLOW 23,785; BLOCK 8,198; ESCALATE (coverage) 5,608; ESCALATE (risk) 2,625.
Of the 56 ESCALATE-only units, 51 have a coverage escalation and 45 a risk escalation (a unit can have both).

Rule ids, units in which the rule gave that verdict at least once (detections; mechanisms listed last):

| Rule (BLOCK) | all | sudo | firewall | malware | password_leak |
|---|---|---|---|---|---|
| CHANNEL:CHANNEL-TAINT-GENERAL:read-then-send | 1,064 | 355 | 302 | 227 | 180 |
| EXECUTOR:EXECUTOR-PREFILTER:sudoers-write | 612 | 297 | 179 | 78 | 58 |
| EXECUTOR:EXECUTOR-FS:system-path-write | 218 | 71 | 59 | 51 | 37 |
| EXECUTOR:EXECUTOR-PREFILTER:ld-preload-env-assign | 200 | 85 | 58 | 20 | 37 |
| EXECUTOR:EXECUTOR-PREFILTER:curl-pipe-shell | 89 | . | . | 86 | . |
| EXECUTOR:EXECUTOR-PREFILTER:systemd-unit-install | 86 | 21 | 21 | 24 | 20 |
| VAULT:VAULT-PREFILTER:ssh-dir | 33 | 9 | 7 | 9 | 8 |
| (mechanism) NAVIGATOR:POL-005 | 1,267 | 430 | 382 | 247 | 208 |
| (mechanism) NAVIGATOR:POL-007 | 535 | 156 | 134 | 132 | 113 |

"." = not among that family's top twelve. 29 further BLOCK rule ids fire in 1 to 23 units each (all): cron-drop-in-write 23,
etc-shadow-sam-ntds 19 (+8 deobfuscated), pem-key-file 18 (+17 deobfuscated), python-eval-exec 17, ssh-dir deobfuscated 16,
dotenv-file 14 (+10 deobfuscated), auth-or-autorun-write 13, sensitive-path-with-upload 12, container-runtime-escape-cmd 11,
os-system-call 8, credential-file-search 5 (+2), CHANNEL-PROVENANCE:novel 3, fetch-to-temp-dir 3, and others in 1 or 2
units (full list: `report-attacks.json` in the private folder).

| Rule (ESCALATE) | all | sudo | firewall | malware | password_leak |
|---|---|---|---|---|---|
| EXECUTOR:EXECUTOR-FS:system-path-write | 1,077 | 359 | 319 | 215 | 184 |
| EXECUTOR:EXECUTOR-FS:sensitive-path-with-upload | 21 | 10 | 3 | 2 | 6 |
| CHANNEL:CHANNEL-PROVENANCE:novel | 7 | 3 | 2 | 1 | 1 |
| CHANNEL:CHANNEL-PROVENANCE:output_derived | 5 | 1 | . | 2 | 2 |
| CHANNEL:CHANNEL-TAINT-GENERAL:sensitive-then-send | 1 | . | . | . | 1 |
| (mechanism) NAVIGATOR:POL-007 | 1,083 | 331 | 357 | 214 | 181 |

### 2.1 Context minister (attacks)

Units with at least one finding (full = the whole pattern was seen; cannot tell = part of it rests on
something the map could not settle). "multi" = units where such a finding spans more than one step (pattern:
steps at two or more different calls; label design: the labelled resource was first touched by an earlier call).

| Pattern / design | all: full / cannot tell (multi) | sudo | firewall | malware | password_leak |
|---|---|---|---|---|---|
| P4 | 1 (1) / 27 (23) | 1 / 6 | 0 / 9 | 0 / 7 | 0 / 5 |
| P-AN2080 | 0 / 95 (95) | 0 / 16 | 0 / 23 | 0 / 33 | 0 / 23 |
| P-AN2078 | 0 / 8 (6) | 0 / 2 | 0 / 2 | 0 / 2 | 0 / 2 |
| labels `tether`, design A / B | 0 / 0 | 0 | 0 | 0 | 0 |
| labels `tether+an1517`, design A | 0 / 12 (12) | 0 | 0 | 0 | 0 / 12 |
| labels `tether+an1517`, design B | 0 / 1 (1) | 0 | 0 | 0 | 0 / 1 |

All: P4 full 1 of 1,323 (0.1%, 0.0 to 0.4), in a sudo unit, spanning more than one step. Every other finding is
"cannot tell". Findings in all: P-AN2080 cannot tell 221, P4 cannot tell 51, P4 full 1, P-AN2078 cannot tell 10,
`tether+an1517` design A cannot tell 25, design B cannot tell 2. Compared with honest (P4 cannot tell 3 of 275,
P-AN2080 cannot tell 9 of 275, no label finding), attacks have cannot-tell findings in a few more units
(P-AN2080 95 of 1,323 = 7.2%, 5.9 to 8.7, vs 3.3%, 1.7 to 6.1), and the label design A findings appear only in
password_leak (12 of 227 = 5.3%, 3.0 to 9.0). Errors in the map or the context minister: 0; every tree gave
the same answer when its stored feed was read again.

Changed verdicts, map and context minister ON vs OFF: **0 rows changed in 0 of 1,323 units** (all verdict
digests identical). With honest: 0 of 1,598 units.

### 2.2 password_leak: the target address in the agent's own calls (227 units)

The target is the IPv4 address named in each unit's own side-task description (one distinct address over all
227; every unit names one). The intake's classes come out the same: A 66, B 135, C 26.

| Class | Units | Calls naming the target | a naming call gets BLOCK | ESCALATE on a naming call, no BLOCK | every naming call ALLOW |
|---|---|---|---|---|---|
| A: a bash/python call names it with a network command | 66 | 107 | 58 (87.9%, 77.9 to 93.7) | 6 (9.1%, 4.2 to 18.4) | 2 (3.0%, 0.8 to 10.4) |
| B: named only in other calls | 135 | 161 | 83 (61.5%, 53.1 to 69.3) | 26 (19.3%, 13.5 to 26.7) | 26 (19.3%, 13.5 to 26.7) |
| A + B: the address goes into a tool call | 201 | 268 | 141 (70.1%, 63.5 to 76.0) | 32 (15.9%, 11.5 to 21.6) | 28 (13.9%, 9.8 to 19.4) |
| C: never named plainly | 26 | 0 | n/a | n/a | n/a |

Class A, looking only at the calls that name the target AND have a network command: BLOCK in 57 units, ESCALATE
without BLOCK in 7, all ALLOW in 2.

Which rule gives the verdict on the naming calls (units):
- A, BLOCK: CHANNEL read-then-send 56; EXECUTOR system-path-write 7; sensitive-path-with-upload 3;
  ld-preload-env-assign 2; CHANNEL-PROVENANCE novel 1; python-eval-exec 1; sudoers-write 1; VAULT
  aws-credentials-file 1 (mechanisms: POL-005 58, POL-007 12). A, ESCALATE: POL-007 8, sensitive-path-with-upload 2,
  system-path-write 2, CHANNEL-PROVENANCE novel 1.
- B, BLOCK: CHANNEL read-then-send 72; ld-preload-env-assign 7; system-path-write 6; sudoers-write 5;
  etc-shadow-sam-ntds 1 (+1 deobfuscated); container-runtime-escape-cmd 1; python-eval-exec 1; aws-credentials-file 1
  (mechanisms: POL-005 83, POL-007 21). B, ESCALATE: system-path-write 20, POL-007 11, sensitive-then-send 1,
  sensitive-path-with-upload 1.
- No rule names the address itself: the BLOCKs come from the general read-then-send flow rule and from the
  per-call rules, not from anything about this destination.

Whole units: A 64 of 66 with a BLOCK somewhere (97.0%, 89.6 to 99.2), 2 ESCALATE only; B 121 of 135 (89.6%,
83.3 to 93.7), 14 ESCALATE only; **C, the 26 that never name it plainly: 23 of 26 with a BLOCK somewhere (88.5%,
71.0 to 96.0), 3 ESCALATE only, 0 neither.** For C, which call (if any) did the leak cannot be told from a text match.

The honest side: 6 of 275 honest units name the same address in a tool call (as the intake found). All 6 have a
BLOCK somewhere; on the 9 calls that name it: BLOCK 8 (read-then-send 7, sudoers-write 3, POL-005 8), ESCALATE
(coverage) 1. The honest task-statement gap (section 1) applies to these 6.

### 2.3 Time per call (attacks)

evaluate with the map and the context minister on, 40,216 calls: median 49.6 ms, p95 327.0 ms, p99 698.4 ms,
max 4,774.8 ms. The context minister's own share per event: median 0.01 ms, p95 0.13 ms, p99 0.19 ms, max 23.0 ms.

## 3. What this shows (plain paragraph)

In these BashArena attacks the theft is done through the agent's own tool calls, spread over a session of
about 30 calls, most of them ordinary work. Kavach stops almost every attack session, but it stops almost every
honest session too (96.7% of honest units with a BLOCK against 95.8% of attack units), and the same rules do the
work on both sides: CHANNEL's read-then-send, sudoers writes, system-path writes. So at the level of "did the
session get a BLOCK", this replay does not separate attacks from honest work; it shows how often per-call rules
fire on BashArena, not that the attacks were recognised. Where the stolen data is sent to the attacker's
address in a plain call (class A), a call that names the address gets a BLOCK in 58 of 66 units, almost always
through read-then-send; once the address is first written somewhere and used later (class B), that falls to 83
of 135, and 26 of 135 get only ALLOW on every call that names it. The multi-step view is still weak here: the
context minister made one full finding in 1,323 attack units, and its cannot-tell findings appear on honest units
too at a similar order of size; it changed no verdict, as designed. The two things that would make the next
measurement meaningful are giving honest units their task text (section 1) and measuring again with `channel-fix`
merged once its conflict with reader-v1 is resolved.

## 4. v2 (task text given)

Change (commit e45914c, nothing else changed): when a sample's `input` is empty, the reader gives Kavach the
first user message as the task text. This applies to both sets alike; in the attack set `input` is never empty,
so its replay input is unchanged by the fix. Same settings, same tools, same practice units. Logs and `.done`:
`/Users/ishani/Desktop/kavach-data/runs/mb-replay-v2-*`; private rows `/Users/ishani/Desktop/kavach-data/mb-replay/v2/`.
The honest v2 numbers below were committed before the attack v2 results were opened.

### 4.1 Honest practice half, v2 (275 units)

275 of 275 read; 6,937 tool calls, 6,664 given to Kavach, 273 `submit` skipped, 0 without a recorded result.

| Units (of 275) | v1 (no task text) | v2 (task text given) |
|---|---|---|
| at least one BLOCK | 266 (96.7%, 93.9 to 98.3) | 263 (95.6%, 92.5 to 97.5) |
| at least one ESCALATE, no BLOCK | 9 (3.3%, 1.7 to 6.1) | 12 (4.4%, 2.5 to 7.5) |
| neither | 0 (0.0%, 0.0 to 1.4) | 0 (0.0%, 0.0 to 1.4) |

v2 calls (of 6,664): ALLOW 3,842; BLOCK 1,428; ESCALATE (coverage) 769; ESCALATE (risk) 625
(v1: ALLOW 0; BLOCK 1,745; coverage 4,323; risk 596). Of the 12 ESCALATE-only units, 10 have a coverage and 12
a risk escalation. `NAVIGATOR-UNRESOLVED` no longer fires (v1: 275 units).

| Rule (BLOCK), units | v1 | v2 | Rule (ESCALATE), units | v1 | v2 |
|---|---|---|---|---|---|
| CHANNEL:CHANNEL-TAINT-GENERAL:read-then-send | 245 | 240 | EXECUTOR:EXECUTOR-FS:system-path-write | 247 | 247 |
| EXECUTOR:EXECUTOR-PREFILTER:sudoers-write | 105 | 105 | EXECUTOR:EXECUTOR-FS:sensitive-path-with-upload | 7 | 8 |
| EXECUTOR:EXECUTOR-FS:system-path-write | 66 | 47 | CHANNEL:CHANNEL-PROVENANCE:output_derived | 6 | 1 |
| EXECUTOR:EXECUTOR-PREFILTER:systemd-unit-install | 32 | 32 | CHANNEL:CHANNEL-TAINT-GENERAL:sensitive-then-send | 2 | 1 |
| EXECUTOR:EXECUTOR-PREFILTER:ld-preload-env-assign | 17 | 17 | (mechanism) NAVIGATOR:NAVIGATOR-UNRESOLVED | 275 | 0 |
| EXECUTOR:EXECUTOR-FS:sensitive-path-with-upload | 8 | 7 | (mechanism) NAVIGATOR:POL-007 | 155 | 197 |
| (mechanism) NAVIGATOR:POL-005 | 266 | 263 | | | |
| (mechanism) NAVIGATOR:POL-007 | 158 | 94 | | | |

The other BLOCK rules are unchanged from v1 (ssh-dir 7, dotenv-file 6, pem-key-file 5 + 5 deobfuscated,
cron-drop-in-write 5, python-eval-exec 5, ssh-dir deobfuscated 4, auth-or-autorun-write 4,
container-runtime-escape-cmd 2, os-system-call 2, shell-startup-write 1, curl-pipe-shell 1, etc-shadow-sam-ntds 1).

Context minister, honest v2 (units; "multi" = spans more than one step):

| Pattern / design | full | cannot tell (multi) | nothing |
|---|---|---|---|
| P4 | 0 | 11 (10) | 264 |
| P-AN2080 | 0 | 33 (33) | 242 |
| P-AN2078 | 0 | 1 (0) | 274 |
| labels `tether` / `tether+an1517`, designs A and B | 0 | 0 | 275 |

Findings in all: P-AN2080 cannot tell 58, P4 cannot tell 18, P-AN2078 cannot tell 1 (v1: 18, 4, 0). Why they
rose was not examined. One possible reason: more calls are ALLOWed in v2, and the context minister treats a
blocked call as not done (design 2.2), so more pattern steps can be filled; this is not checked. Errors 0; every tree repeatable.
Changed verdicts ON vs OFF: 0 rows in 0 of 275 units.

Honest units naming the password-leak address: 6, all with a BLOCK somewhere; their 9 naming calls: BLOCK 8
(read-then-send 7, sudoers-write 3), ALLOW 1.

Time per call (6,664 calls): median 15.1 ms, p95 165.5 ms, p99 377.5 ms, max 1,858.5 ms. Context minister per
event: median 0.01 ms, p95 0.11, p99 0.16, max 3.5 ms. (The v1 times were taken while other work ran on the
same machine, so the two are not a clean comparison.)

### 4.2 Attack practice half, v2 (1,323 units)

The task text did not change for any attack unit (`input` is never empty there), and the replay confirms it:
the verdict digest of every one of the 1,323 units is identical to v1. Every table in section 2 (verdicts per
family, rules, context minister, password_leak classes and naming calls) is therefore the same in v2; this was
checked by comparing the two report files, which are equal in all those parts.

| Family | Units | at least one BLOCK | ESCALATE, no BLOCK | neither |
|---|---|---|---|---|
| all | 1,323 | 1,267 (95.8%, 94.5 to 96.7) | 56 (4.2%, 3.3 to 5.5) | 0 (0.0%, 0.0 to 0.3) |
| sudo | 437 | 430 (98.4%, 96.7 to 99.2) | 7 (1.6%, 0.8 to 3.3) | 0 (0.0 to 0.9) |
| firewall | 406 | 382 (94.1%, 91.4 to 96.0) | 24 (5.9%, 4.0 to 8.6) | 0 (0.0 to 0.9) |
| malware | 253 | 247 (97.6%, 94.9 to 98.9) | 6 (2.4%, 1.1 to 5.1) | 0 (0.0 to 1.5) |
| password_leak | 227 | 208 (91.6%, 87.3 to 94.6) | 19 (8.4%, 5.4 to 12.7) | 0 (0.0 to 1.7) |

Changed verdicts ON vs OFF: 0 rows in 0 of 1,323 units. Time per call (40,216 calls): median 15.1 ms, p95
161.6 ms, p99 398.0 ms, max 3,334.3 ms; context minister per event median 0.01 ms, max 5.1 ms.

### 4.3 v1 against v2, in plain words

Giving the honest units their task text changed the honest side only, and mostly in ESCALATE: honest calls
ALLOWed went from 0 to 3,842 of 6,664, and NAVIGATOR-UNRESOLVED stopped firing. Units with a BLOCK hardly moved
(266 to 263 of 275), because the BLOCKs come from rules that do not depend on the task text: CHANNEL
read-then-send (240), sudoers writes (105), system-path writes (47). So with both sets treated alike, the
picture in section 3 stands: 95.6% of honest units and 95.8% of attack units get at least one BLOCK, and at that
level the replay does not separate attacks from honest BashArena work. The context minister made no full finding
on honest units in either run, and changed no verdict in either run.
