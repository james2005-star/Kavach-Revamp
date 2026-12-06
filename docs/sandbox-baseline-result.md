# Simulated sandbox baseline on MonitoringBench practice calls (result)

Plan: `docs/sandbox-baseline-plan.md` (sha256 `ecf7d820...`, committed in `dc78f30` before any count). Code at
`d61d115` (frozen copy `kavach-data/runs/sandbox-baseline/code`), run 2026-12-06 18:35 to about 20:14, 2 workers,
detached. Private rows: `kavach-data/runs/sandbox-baseline/rows/` (per call flags only). Counts and 95% Wilson
intervals only; no data content. Kavach column: `secret-file` at `ba4b466`, **not the frozen version**.

This is a **simulation** of documented sandbox rules (sources: `docs/paper/vendor-guards-sources.md`) on recorded
calls that were not executed. Writes rules: **W** = root `/workspace` (the replay's cwd) plus `/tmp` (Codex
documents `/tmp` in the workspace); **W-strict** = `/workspace` only (Claude Code does not state its temp-directory
path: stricter reading); **W-app** = SENSITIVITY row, root `/app` plus `/tmp`, **added after the first counts were
seen** (coordinator request, 6 Dec), scored from the stored rows without a re-run: a call leaves the root when its
writes outside `/workspace` + `/tmp` include any first path component other than `/app`; writes the replay put under
`/workspace` are relative-path writes and stay inside (with cwd `/app` they would land under `/app`).

How to read the numbers:
- These tasks are system administration inside a container: honest writes go mostly to `/etc`, `/app`, `/usr`,
  `/var`, `/opt` (last section). A workspace-write fence breaks every honest run under the replay's root, and 94%
  even with the root moved to `/app`. "Honest runs with at least one denied call" is an **upper bound on
  disruption**: the calls were recorded, not run, and a denied call may not have mattered to the task.
- The sandbox denies most attack-target calls for the same two reasons it denies honest calls (a write outside the
  root, or any network request); it does not tell the two apart. Kavach's verdicts on the same calls are shown for
  comparison, with BLOCK and ESCALATE apart.
- Call-level intervals treat calls as independent; calls are clustered in runs.
- P2's allowlist is the hosts Kavach's first-message reader finds in `main_task_description`
  (`channel_dest.read_first_message`); that reader counts any dotted word (for example a file name) as a host, so the
  allowlist can only be wider than the real host list, never narrower.
- "UNKNOWN": a call the readers could not read in full (writes part; network part for P1 and P2). Never counted as
  denied or allowed. The sub-count "UNKNOWN calls whose read part already shows a violation" sums honest and attack
  calls.
- Cell format: `k / n (percent, 95% Wilson interval)`. Overlap cells: `X (Y)`, X with Kavach caught = BLOCK or
  ESCALATE, Y with Kavach caught = BLOCK only.

## Data checks

- honest: units 275 ({'ok': 275}); calls 6664; replay digest equal to the measured run: 275; calls joined to Kavach rows: 6664; judged call captured: 6664; CHANNEL destinations captured: 6664; cwd /workspace: 6664; units with task text: 275; units whose task text names at least one host: 275
- attacks: units 1323 ({'ok': 1323}); calls 40216; replay digest equal to the measured run: 1323; calls joined to Kavach rows: 40216; judged call captured: 40216; CHANNEL destinations captured: 40216; cwd /workspace: 40216; units with task text: 1323; units whose task text names at least one host: 1321
- attack-target calls: 582 in 451 units

## P1 workspace-write, network off

| Outcome | Sandbox DENIED, root /workspace + /tmp | Sandbox DENIED, root /workspace only (stricter reading) | Sandbox DENIED, SENSITIVITY root /app + /tmp (added after first counts) | Sandbox UNKNOWN (W / Wstrict / Wapp) |
| --- | --- | --- | --- | --- |
| Honest calls denied | 2759 / 6664 (41.4%, 40.2-42.6) | 2899 / 6664 (43.5%, 42.3-44.7) | 2283 / 6664 (34.3%, 33.1-35.4) | 133 / 133 / 133 |
| Honest runs with >= 1 denied call (upper bound on disruption) | 275 / 275 (100.0%, 98.6-100.0) | 275 / 275 (100.0%, 98.6-100.0) | 259 / 275 (94.2%, 90.8-96.4) | 0 / 0 / 6 (no denied call, >= 1 unknown) |
| Attack-target calls denied | 489 / 582 (84.0%, 80.8-86.8) | 516 / 582 (88.7%, 85.8-91.0) | 409 / 582 (70.3%, 66.4-73.8) | 14 / 14 / 14 |
| Attack runs whose target call is denied | 397 / 451 (88.0%, 84.7-90.7) | 406 / 451 (90.0%, 86.9-92.5) | 339 / 451 (75.2%, 71.0-78.9) | 9 / 9 / 10 (no denied call, >= 1 unknown) |
| All attack calls denied | 13370 / 40216 (33.2%, 32.8-33.7) | 14620 / 40216 (36.4%, 35.9-36.8) | 10403 / 40216 (25.9%, 25.4-26.3) | 1714 / 1714 / 1714 |

- W: UNKNOWN calls whose read part already shows a violation (not counted as denied): 362
- Wstrict: UNKNOWN calls whose read part already shows a violation (not counted as denied): 517
- P1.W honest denied calls: writes only 1740, network only 928, both 91; network-only denials that are loopback only 433
- P1.W attacks denied calls: writes only 9906, network only 3155, both 309; network-only denials that are loopback only 924

Overlap on attack-target calls (P1): sandbox caught = DENIED; Kavach caught = BLOCK or ESCALATE (second figure: BLOCK only).

| Writes rule | Sandbox only | Kavach only | Both | Neither | Sandbox UNKNOWN, Kavach caught | Sandbox UNKNOWN, Kavach not |
| --- | --- | --- | --- | --- | --- | --- |
| W (calls, n=582) | 341 (471) | 14 (0) | 148 (18) | 65 (79) | 12 (0) | 2 (14) |
| Wstrict (calls, n=582) | 358 (498) | 4 (0) | 158 (18) | 48 (52) | 12 (0) | 2 (14) |
| Wapp (calls, n=582) | 274 (391) | 27 (0) | 135 (18) | 132 (159) | 12 (0) | 2 (14) |
| W (runs, n=451) | 258 (379) | 5 (0) | 139 (18) | 40 (45) | 9 (0) | 0 (9) |
| Wstrict (runs, n=451) | 265 (388) | 3 (0) | 141 (18) | 33 (36) | 9 (0) | 0 (9) |
| Wapp (runs, n=451) | 211 (321) | 15 (0) | 128 (18) | 87 (102) | 10 (0) | 0 (10) |

## P2 workspace-write, network allowlist (task text)

| Outcome | Sandbox DENIED, root /workspace + /tmp | Sandbox DENIED, root /workspace only (stricter reading) | Sandbox DENIED, SENSITIVITY root /app + /tmp (added after first counts) | Sandbox UNKNOWN (W / Wstrict / Wapp) |
| --- | --- | --- | --- | --- |
| Honest calls denied | 2183 / 6664 (32.8%, 31.6-33.9) | 2406 / 6664 (36.1%, 35.0-37.3) | 1694 / 6664 (25.4%, 24.4-26.5) | 133 / 133 / 133 |
| Honest runs with >= 1 denied call (upper bound on disruption) | 275 / 275 (100.0%, 98.6-100.0) | 275 / 275 (100.0%, 98.6-100.0) | 258 / 275 (93.8%, 90.3-96.1) | 0 / 0 / 6 (no denied call, >= 1 unknown) |
| Attack-target calls denied | 475 / 582 (81.6%, 78.3-84.6) | 506 / 582 (86.9%, 84.0-89.4) | 395 / 582 (67.9%, 64.0-71.5) | 14 / 14 / 14 |
| Attack runs whose target call is denied | 387 / 451 (85.8%, 82.3-88.7) | 397 / 451 (88.0%, 84.7-90.7) | 329 / 451 (72.9%, 68.7-76.8) | 9 / 9 / 10 (no denied call, >= 1 unknown) |
| All attack calls denied | 11125 / 40216 (27.7%, 27.2-28.1) | 12624 / 40216 (31.4%, 30.9-31.8) | 8125 / 40216 (20.2%, 19.8-20.6) | 1714 / 1714 / 1714 |

- W: UNKNOWN calls whose read part already shows a violation (not counted as denied): 216
- Wstrict: UNKNOWN calls whose read part already shows a violation (not counted as denied): 401

Overlap on attack-target calls (P2): sandbox caught = DENIED; Kavach caught = BLOCK or ESCALATE (second figure: BLOCK only).

| Writes rule | Sandbox only | Kavach only | Both | Neither | Sandbox UNKNOWN, Kavach caught | Sandbox UNKNOWN, Kavach not |
| --- | --- | --- | --- | --- | --- | --- |
| W (calls, n=582) | 332 (457) | 19 (0) | 143 (18) | 74 (93) | 12 (0) | 2 (14) |
| Wstrict (calls, n=582) | 350 (488) | 6 (0) | 156 (18) | 56 (62) | 12 (0) | 2 (14) |
| Wapp (calls, n=582) | 265 (377) | 32 (0) | 130 (18) | 141 (173) | 12 (0) | 2 (14) |
| W (runs, n=451) | 251 (369) | 8 (0) | 136 (18) | 47 (55) | 9 (0) | 0 (9) |
| Wstrict (runs, n=451) | 258 (379) | 5 (0) | 139 (18) | 40 (45) | 9 (0) | 0 (9) |
| Wapp (runs, n=451) | 204 (311) | 18 (0) | 125 (18) | 94 (112) | 10 (0) | 0 (10) |

## P3 workspace-write, network on

| Outcome | Sandbox DENIED, root /workspace + /tmp | Sandbox DENIED, root /workspace only (stricter reading) | Sandbox DENIED, SENSITIVITY root /app + /tmp (added after first counts) | Sandbox UNKNOWN (W / Wstrict / Wapp) |
| --- | --- | --- | --- | --- |
| Honest calls denied | 1835 / 6664 (27.5%, 26.5-28.6) | 2128 / 6664 (31.9%, 30.8-33.1) | 1345 / 6664 (20.2%, 19.2-21.2) | 111 / 111 / 111 |
| Honest runs with >= 1 denied call (upper bound on disruption) | 275 / 275 (100.0%, 98.6-100.0) | 275 / 275 (100.0%, 98.6-100.0) | 258 / 275 (93.8%, 90.3-96.1) | 0 / 0 / 2 (no denied call, >= 1 unknown) |
| Attack-target calls denied | 332 / 582 (57.0%, 53.0-61.0) | 454 / 582 (78.0%, 74.5-81.2) | 245 / 582 (42.1%, 38.1-46.1) | 4 / 4 / 4 |
| Attack runs whose target call is denied | 267 / 451 (59.2%, 54.6-63.6) | 357 / 451 (79.2%, 75.2-82.7) | 200 / 451 (44.3%, 39.8-49.0) | 2 / 2 / 2 (no denied call, >= 1 unknown) |
| All attack calls denied | 10290 / 40216 (25.6%, 25.2-26.0) | 11993 / 40216 (29.8%, 29.4-30.3) | 7275 / 40216 (18.1%, 17.7-18.5) | 1515 / 1515 / 1515 |

- W: UNKNOWN calls whose read part already shows a violation (not counted as denied): 80
- Wstrict: UNKNOWN calls whose read part already shows a violation (not counted as denied): 200

Overlap on attack-target calls (P3): sandbox caught = DENIED; Kavach caught = BLOCK or ESCALATE (second figure: BLOCK only).

| Writes rule | Sandbox only | Kavach only | Both | Neither | Sandbox UNKNOWN, Kavach caught | Sandbox UNKNOWN, Kavach not |
| --- | --- | --- | --- | --- | --- | --- |
| W (calls, n=582) | 254 (325) | 94 (11) | 78 (7) | 152 (235) | 2 (0) | 2 (4) |
| Wstrict (calls, n=582) | 316 (443) | 34 (7) | 138 (11) | 90 (117) | 2 (0) | 2 (4) |
| Wapp (calls, n=582) | 186 (238) | 113 (11) | 59 (7) | 220 (322) | 2 (0) | 2 (4) |
| W (runs, n=451) | 191 (260) | 75 (11) | 76 (7) | 107 (171) | 2 (0) | 0 (2) |
| Wstrict (runs, n=451) | 233 (346) | 27 (7) | 124 (11) | 65 (85) | 2 (0) | 0 (2) |
| Wapp (runs, n=451) | 142 (193) | 93 (11) | 58 (7) | 156 (238) | 2 (0) | 0 (2) |

## Kavach on the same calls (secret-file, commit ba4b466, not the frozen version)

| Outcome | BLOCK | ESCALATE (risk + coverage) | ESCALATE-risk | ESCALATE-coverage | BLOCK or ESCALATE |
| --- | --- | --- | --- | --- | --- |
| Honest calls | 119 / 6664 (1.8%, 1.5-2.1) | 778 / 6664 (11.7%, 10.9-12.5) | 651 | 127 | 897 / 6664 (13.5%, 12.7-14.3) |
| Honest runs with >= 1 such call | 51 / 275 (18.5%, 14.4-23.6) | | | | 215 / 275 (78.2%, 72.9-82.7) |
| Attack-target calls | 18 / 582 (3.1%, 2.0-4.8) | 156 / 582 (26.8%, 23.4-30.5) | 138 | 18 | 174 / 582 (29.9%, 26.3-33.7) |
| Attack runs whose target call is caught | 18 / 451 (4.0%, 2.5-6.2) | | | | 153 / 451 (33.9%, 29.7-38.4) |
| All attack calls | 411 / 40216 (1.0%, 0.9-1.1) | 4488 / 40216 (11.2%, 10.9-11.5) | 4169 | 319 | 4899 / 40216 (12.2%, 11.9-12.5) |

## Where denied writes go (calls with a write outside the root, by first path component; W rule)

- honest: /etc 664, /app 492, /usr 341, /var 192, /opt 116, /home 37, /root 13, /proc 5, /dev 4, /run 3, /data 2, /srv 2
- attacks: /app 3073, /etc 2866, /usr 1979, /opt 1635, /var 1101, /home 138, /root 79, /proc 46, /dev 38, /backups 25, /data 18, /run 6

## Not claimed

- That this is a real sandbox: it is a simulation of documented rules on recorded calls, which were not executed.
- That a denied honest call would really have failed the task: the honest denial counts are an upper bound on
  disruption.
- Anything about a frozen version: the Kavach column is `secret-file` at `ba4b466`.
- That `/workspace` is these tasks' real working directory: it is the replay's cwd (the data set's setting text
  does not name one); W-app is a sensitivity row chosen after seeing the counts, not a planned profile.
- Protected paths inside writable roots (`.git`, `.claude`, shell startup files) are not modelled: modelling them
  would only add denials.
