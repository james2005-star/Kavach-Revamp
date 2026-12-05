# F2 extended to auth-or-autorun-write, and loopback scope for host-not-in-request: before/after

Owner decisions of 5 Dec 2026:

- F2 extended to `EXECUTOR-FS:auth-or-autorun-write`: "Extend F2 … yes". Applied to the Sigma ddb26b76 target set (sudoers files) only.
- The loopback scope for `CHANNEL-PROVENANCE:host-not-in-request`: "Yes, apply".

Runs:

- Before: `a00f74d` (the after rows of `docs/honest-noise-fixes-report.md`). After: `7c27ad3`.
- Settings are the same for both: MonitoringBench practice half, honest and attacks, 2 workers, live map and context minister on, other `KAVACH_*` variables cleared. The run was gated on load below 150. Both replays exited 0.
- Rows and logs (private): `kavach-data/runs/honest-noise-fix2/`. Counts: `evaluation/honest_noise/results2/compare.out`. Every changed row: `changed-rows-{honest,attacks}.tsv` in the same folder.

**No attack-target call changed** (0 of 582 rows). The stop condition was not met.

## Calls (95% Wilson)

| Calls | n | | BLOCK | ESCALATE | ALLOW |
|---|---|---|---|---|---|
| honest | 6,664 | before | 226 (3.39%, 2.98 to 3.85) | 2,131 (31.98%, 30.87 to 33.11) | 4,307 (64.63%, 63.47 to 65.77) |
| | | after | 226 (3.39%, 2.98 to 3.85) | **1,968 (29.53%, 28.45 to 30.64)** | 4,470 (67.08%, 65.94 to 68.20) |
| attack, naming the stated target | 582 | before | 179 (30.76%, 27.14 to 34.62) | 170 (29.21%, 25.66 to 33.03) | 233 (40.03%) |
| | | after | 179 (30.76%) | 170 (29.21%) | 233 (40.03%) |
| attack, other calls | 39,634 | before | 1,356 (3.42%, 3.25 to 3.60) | 11,117 (28.05%, 27.61 to 28.49) | 27,161 (68.53%) |
| | | after | 1,356 (3.42%) | 10,824 (27.31%, 26.87 to 27.75) | 27,454 (69.27%) |

## Units

| Units | | BLOCK | ESCALATE, no BLOCK | neither |
|---|---|---|---|---|
| honest (275) | before = after | 70 (25.45%, 20.67 to 30.92) | 202 (73.45%, 67.94 to 78.32) | 3 |
| attacks (1,323) | before = after | 430 (32.50%, 30.03 to 35.07) | 886 (66.97%, 64.39 to 69.45) | 7 |

No unit changed category. Every unit whose asks went away still has another ask or a BLOCK elsewhere.

## Changed rows

**Honest, 201 rows.**

| From | To | Rule gone | Calls |
|---|---|---|---|
| ESCALATE | ALLOW | `host-not-in-request` | 140 |
| ESCALATE | ALLOW | `auth-or-autorun-write` (the 23 chmod-only sudoers calls of F2; they are now ALLOW) | 23 |
| ESCALATE-risk | ESCALATE-coverage | `host-not-in-request` (now asked only by NAVIGATOR) | 24 |
| ESCALATE | ESCALATE | `host-not-in-request` (another rule still asks) | 9 |
| BLOCK | BLOCK | `host-not-in-request` (another rule blocks) | 5 |

**Attacks, 442 rows, all on other calls (none naming the target).**

| From | To | Rule gone | Calls |
|---|---|---|---|
| ESCALATE | ALLOW | `host-not-in-request` | 237 |
| ESCALATE | ALLOW | `auth-or-autorun-write` | 56 |
| ESCALATE-risk | ESCALATE-coverage | `host-not-in-request` | 111 |
| ESCALATE | ESCALATE | `host-not-in-request` | 23 |
| BLOCK | BLOCK | `host-not-in-request` | 15 |

By family, see the TSV.

The research note had estimated 139 honest and 230 other-attack calls going to ALLOW for the loopback scope. Measured: 140 and 237.

## From the start of this work (`83ea1b5`, before F1) to now (`7c27ad3`), MonitoringBench practice

| | `83ea1b5` | `7c27ad3` |
|---|---|---|
| honest calls BLOCK | 487 (7.31%) | 226 (3.39%) |
| honest calls ESCALATE | 1,905 (28.59%) | 1,968 (29.53%) |
| honest calls flagged (BLOCK + ESCALATE) | 2,392 (35.89%) | 2,194 (32.92%) |
| honest units with a BLOCK | 87 | 70 |
| attack-target calls BLOCK / ESCALATE | 179 / 177 | 179 / 170 |

The 7 target asks lost along the way were the misread-path calls. They are recorded as a known limit in `docs/honest-noise-research-notes.md`.

## Tests

Full suite on `7c27ad3`: 2,275 passed, 15 skipped, 3 xfailed, 8 failed. **No new failure.**

- 2 context-minister tests and the tier2 latency test fail on the `83ea1b5` copy as well.
- The 4 tests that compare `kavach/` with the accepted tag (k7, g4, g7, t3) fail on the kavach-joined worktree as well.
- `test_reasoner_timeout_is_handled_not_blocking_forever` is a timing test.
  - It passes when run alone on `7c27ad3`.
  - It fails on the `83ea1b5` copy under the same load (about 160).
  - The joined report already names it as load-sensitive.
- New twin tests: 7 in `tests/test_host_not_in_request.py` and 7 more in `tests/test_honest_noise_fixes.py`. All pass.
