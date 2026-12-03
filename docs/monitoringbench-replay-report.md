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
