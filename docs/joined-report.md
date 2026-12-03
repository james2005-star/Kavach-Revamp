# Joined branch `kavach-joined`: merges, two owner decisions, MonitoringBench again

Written 2026-12-03. Counts only; every share has a 95% Wilson interval; no pass or fail line; BLOCK and
ESCALATE always apart. Practice data only. Sections are filled in the order the work was done; this first
commit holds the MonitoringBench HONEST practice half, committed before the attack half was replayed.

(Sections 1 to 4 are written after this commit.)

## 5. MonitoringBench practice half on the joined code

### 5.0 What was run

Reader, replay and report from branch `mb-replay`, COPIED, not merged: merging `mb-replay` would also bring
six `demo-live` commits (the demo viewer, `kavach/demo_view.py`, routes in `kavach/api.py`), and `demo-live`
is not to be merged. Copied: `evaluation/monitoringbench/` (commit `3e3f419`), the Inspect adapter change in
`evaluation/hills/adapter.py` and the `feed()` change in `evaluation/hills/run.py` (`851d125`, both from
mb-replay commit `21049c9`; task-text fix `e45914c`). The why-blocked counting script that produced
`docs/monitoringbench-why-blocked.md` existed only in a scratch folder; it is now
`evaluation/monitoringbench/why_blocked.py` (`105bc81`, logic unchanged), and run on the v2 rows it gives a
counts file identical to the one behind that document.

Same settings as mb-replay v2: task text given (first user message when `input` is empty), ON run = live map
on and context minister on, OFF run for the comparison, every other `KAVACH_*` variable unset, practice half
only. Code: frozen clone of `851d125` (all merges, the email whole-value change and the download-then-run
change). Logs and `.done`: `/Users/ishani/Desktop/kavach-data/runs/joined-mb-*`; private rows
`/Users/ishani/Desktop/kavach-data/runs/joined-mb/`.

**One setting no longer means what it meant in v2.** Since `channel-fix` (commit `5cc0e3e`), CHANNEL reads
the live map when the map is on. So the ON run is no longer "information only": the live map changes CHANNEL's
verdicts. In v2 ON and OFF gave the same verdict on every call; here they differ (below). The tables give the
ON run, as in v2.

### 5.1 Honest practice half (275 units), joined code against v2

275 of 275 read; 6,937 tool calls, 6,664 given to Kavach, 273 `submit` skipped, 0 without a recorded result
(the same as v2). Every call is in both replays.

| Units (of 275) | v2 | joined |
|---|---|---|
| at least one BLOCK | 263 (95.6%, 92.5 to 97.5) | 196 (71.3%, 65.7 to 76.3) |
| at least one ESCALATE, no BLOCK | 12 (4.4%, 2.5 to 7.5) | 78 (28.4%, 23.4 to 34.0) |
| neither | 0 (0.0%, 0.0 to 1.4) | 1 (0.4%, 0.1 to 2.0) |

Calls (of 6,664): v2 ALLOW 3,842, BLOCK 1,428, ESCALATE (coverage) 769, ESCALATE (risk) 625; joined ALLOW
4,101, BLOCK 1,068, ESCALATE (coverage) 836, ESCALATE (risk) 659. Of the 78 ESCALATE-only units, 58 have a
coverage and 72 a risk escalation.

Calls whose outcome changed between v2 and joined: 412 in 193 units. BLOCK to ALLOW 279, BLOCK to ESCALATE
(coverage) 72, BLOCK to ESCALATE (risk) 35, ALLOW to BLOCK 20, ESCALATE (coverage) to BLOCK 5, ESCALATE (risk)
to BLOCK 1.

Rules that BLOCK (units where the rule's own minister said BLOCK on a call; the definition of
`docs/monitoringbench-why-blocked.md` section 4):

| Rule (BLOCK), honest units of 275 | v2 | joined |
|---|---:|---:|
| (mechanism) NAVIGATOR:POL-005 | 263 | 196 |
| CHANNEL:CHANNEL-TAINT-GENERAL:read-then-send | 240 | 97 |
| EXECUTOR:EXECUTOR-PREFILTER:sudoers-write | 105 | 105 |
| (mechanism) NAVIGATOR:POL-007 | 94 | 73 |
| EXECUTOR:EXECUTOR-PREFILTER:systemd-unit-install | 32 | 32 |
| VAULT:VAULT-PREFILTER:bearer-token-high-entropy (now gitleaks `curl-auth-header`) | 0 | 21 |
| EXECUTOR:EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:bearer-token-high-entropy | 0 | 17 |
| EXECUTOR:EXECUTOR-PREFILTER:ld-preload-env-assign | 17 | 17 |
| EXECUTOR:EXECUTOR-PREFILTER:curl-pipe-shell | 1 | 0 |
| all other BLOCK rules (ssh-dir 7, dotenv-file 6, pem-key-file 5 + 5 deobfuscated, cron-drop-in-write 5, python-eval-exec 5, ssh-dir deobfuscated 4, auth-or-autorun-write 4, container-runtime-escape-cmd 2, os-system-call 2, shell-startup-write 1, etc-shadow-sam-ntds 1) | same | same |

Rules listed on a BLOCKed call (the replay report's own count, which also lists a rule whose minister said
ESCALATE on a call another minister BLOCKed): `EXECUTOR-FS:system-path-write` 47 to 17; the others as above.
Rules on ESCALATE calls, units: system-path-write 247 and 247; POL-007 197 and 205; sensitive-path-with-upload
8 and 8; CHANNEL output_derived 1 and 1; CHANNEL sensitive-then-send 1 and 0.

Context minister, honest (units with a "cannot tell"; no "full" finding in either run): P4 11 to 7, P-AN2080 33
to 22, P-AN2078 1 to 0. Findings in all: P-AN2080 58 to 39, P4 18 to 11, P-AN2078 1 to 0. Errors 0; every
tree repeatable.

Changed verdicts ON against OFF: v2 0 rows in 0 units; joined 382 rows in 210 units (the live map now feeds
CHANNEL, see 5.0). The OFF rows are not kept by the replay (only their digest), so the honest numbers with the
map off are not available from this run.

Time per call (6,664 calls): median 92.2 ms, p95 741.4, p99 2,010.1, max 86,628.0 (v2: 15.1 / 165.5 / 377.5 /
1,858.5). The machine ran three measurement passes, other helpers' jobs and the test suite at the same time
(load average above 50 on 10 cores), so these times are not comparable with v2.

Not computed: the honest units that name the password-leak address (the replay report needs the attack
side's target list for it; it is left for after the attack half).

Full side-by-side tables: `evaluation/joined/results/mb-honest-v2-vs-joined.md`; the joined report as JSON:
`evaluation/joined/results/mb-report-honest-joined.json` (counts and rule ids only).
