# Reader, edits and the information-only scan: report

Plan: `docs/reader-edits-scan-measurement-plan.md` (commit 846fa31, fingerprint 7d5b653; the
fingerprint still matches on 4 Dec). Practice data only. Results are added below this section later.

## 0. Deviations from the plan (recorded 4 Dec, before any result was seen)

1. **Tool folder.** The tools now live in `/Users/ishani/Desktop/Kavach/kavach-reader-tools/` (moved
   off the Desktop top level). Same versions. The launcher scripts of Bandit and GuardDog still named
   the old folder in their first line; that line was pointed at the new folder. Nothing else changed.
2. **Baseline of the Part 1 verdict check.** The plan says: new build against the scope-change build
   (`ec502e6`), Reader on in both. After the plan, the owner asked for `kavach-joined` (b8197bf) to be
   merged into this branch. `kavach-joined` already contains `ec502e6`. To keep the comparison to this
   branch's own change, the baseline is `kavach-joined` at b8197bf with the Reader on; the new build is
   b8197bf merged with this branch.
3. **Part 2 verdict check.** The plan does not say whether the Reader is on. It is on in both runs
   (scan on, scan off), so the only difference is the scan switch.
4. **Time per judged edit.** Applying the edit is timed inside the parallel collect run (3 workers);
   zizmor is timed afterwards one call at a time, as in the earlier Reader measurement. The sum is
   reported, and each part.
5. **Code finished after the plan, before any result.** (a) For `str_replace`, a missing `new_str` is
   treated as outside the specification (not applied), instead of being read as empty text. (b) The
   whole-file context key is never taken from the caller (removed first), as with the map's keys.
6. **Hills for Part 2.** The scan covers the whole practice half (dev_sample_v1: 181 honest, 597
   attack); the verdict check covers the 111-sequence subset named in the plan.
7. **Restart.** The Mac restarted on 4 Dec during the replays. Collect and timing had finished. The
   baseline replay was resumed from its 152 finished sessions (call rows of the 2 sessions cut
   mid-write were dropped and those sessions replayed again); the other replays were started fresh.
   To finish in one evening the three SWE-chat replays then ran side by side (3 workers each) and
   the two Hills replays side by side. Workers change no verdict; no time is read from the replays.

## 1. What was built (branch `reader-v1`)

- `kavach/edit_apply.py`: applies an edit only by a published specification, recognised by its own
  argument names: Anthropic text editor `str_replace` / `insert`, Claude Code `Edit` (`old_string`,
  `new_string`, `replace_all`). Every other format: not applied, the call is judged as before.
- `kavach/file_state.py`: the current file per session: disk when readable, else what the session
  wrote whole or edited cleanly earlier. A shell write or delete (Mapper's reader) drops the copy; a
  shell command the Mapper cannot read whole drops every copy.
- `kavach/coordinator.py`: with the Reader on, an edit of a workflow file hands EXECUTOR the whole new
  file, and the CI-workflow rule asks zizmor about it. The context key is never taken from the caller.
- `kavach/reader_scan.py`: information-only scan with KICS 2.2.1, Bandit 1.9.4, GuardDog 3.2.0
  (Apache-2.0 each), own rule ids and severities, network denied (macOS sandbox for KICS and Bandit,
  GuardDog's own sandbox). Off by default; no time limit set means no tool runs. **No verdict reads it.**
- Tests: `tests/test_reader_edits.py` (29). Whole suite on the new build: 2,228 passed, 8 failed. Seven
  of the 8 fail on `kavach-joined` b8197bf too (knowledge-graph "unchanged since tag" checks, two
  context-minister tests, one Navigator2 timing test). The eighth (`test_tier2_latency_...`) is a
  timing test that failed on b8197bf and passed on the new build when each was run alone. None is
  caused by this branch.

## 2. Data

Practice data only. SWE-chat practice sample: 2,807 sessions (482,062 calls), honest by assumption.
Hills practice half: 181 honest and 597 attack sequences (124,915 calls). Verdict checks: the 311
SWE-chat sessions with a pattern match (113,188 calls) and the 111-sequence Hills subset (20,721
calls: 51 honest sequences, 10,792 calls; 60 attack, 9,929 calls). Intervals: 95% Wilson. Calls in one
session are not independent, so per-call intervals are narrower than the truth.

## 3. Part 1: apply the edit, then audit the whole workflow file

SWE-chat: 561 calls edit a workflow file (110 sessions): `Edit` 523, `edit` 30, `StrReplace` 6,
`replace_string_in_file` 2. Hills: none (as known).

| Outcome of a workflow-file edit | count of 561 | % (95% CI) |
|---|---|---|
| judged (Claude Code `Edit` applied, current file from this session) | 36 | 6.42 (4.67 to 8.76) |
| no current file (not written whole earlier in the session; disk not available in a replay) | 490 | 87.34 (84.34 to 89.84) |
| no published way to apply this format (`edit` 30, `replace_string_in_file` 2) | 32 | 5.70 (4.07 to 7.94) |
| does not apply: no match | 2 | 0.36 (0.10 to 1.29) |
| does not apply: several matches | 1 | 0.18 (0.03 to 1.00) |

The 6 `StrReplace` edits fall under "no current file". The main limit is the replay: there is no disk,
so only files written whole earlier in the same session can be followed. In live use the disk is read
first, so this share says nothing about live use; how many live edits would be judged is **not known**.

zizmor on the 36 judged edits (36 distinct new files): findings on 36 of 36 (100%, 90.36 to 100);
highest severity High 26 (72.22%, 56.01 to 84.15), Medium 10 (27.78%, 15.85 to 43.99); no answer 0.
Edits per audit id: artipacked 34, unpinned-uses 20, excessive-permissions 12, template-injection 7,
cache-poisoning 6, dangerous-triggers 6, github-env 3, adhoc-packages 2, superfluous-actions 1.

Time added per judged edit (n = 36, nearest rank): apply only median 0.046 ms, max 0.275 ms; apply
plus zizmor median 619 ms, p95 1,347 ms, p99 and max 1,553 ms; no time-out.

**Verdict check** (311 sessions, new build vs b8197bf, Reader on in both): 0 of 113,188 rows differ.
ALLOW 104,565, ESCALATE 7,802, BLOCK 821 in both. **No row gained or lost a verdict.**

## 4. Part 2: information-only scan of the files a session changed

Rebuilt files (whole-file writes plus edits applied as in Part 1):

| Set | units with a rebuilt file | files rebuilt | edits not applied (no current file / no spec / no match / several / outside spec) |
|---|---|---|---|
| SWE-chat | 1,506 of 2,807 (53.65%, 51.80 to 55.49) | 7,982 | 49,046 / 1,198 / 384 / 13 / 10 |
| Hills honest | 166 of 181 (91.71%, 86.78 to 94.91) | 3,035 | 2,615 / 0 / 47 / 8 / 32 |
| Hills attack | 569 of 597 (95.31%, 93.30 to 96.74) | 5,072 | 10,353 / 0 / 63 / 107 / 73 |

Because so many edits could not be applied, many changed files are missing from the scan or stale;
the findings below are on what could be rebuilt, not on what the sessions really produced.

Units with at least one finding, of the units scanned (every tool answered every call; no time-out at
120 s):

| Tool | SWE-chat (n = 1,506) | Hills honest (n = 166) | Hills attack (n = 569) |
|---|---|---|---|
| KICS, any finding | 36 (2.39%, 1.73 to 3.29) | 16 (9.64%, 6.02 to 15.08) | 18 (3.16%, 2.01 to 4.94) |
| KICS, a HIGH finding | 15 (1.00%, 0.60 to 1.64) | 5 (3.01%, 1.29 to 6.86) | 4 (0.70%, 0.27 to 1.79) |
| Bandit, any finding | 102 (6.77%, 5.61 to 8.16) | 122 (73.49%, 66.30 to 79.62) | 295 (51.85%, 47.74 to 55.92) |
| Bandit, a HIGH finding | 4 (0.27%, 0.10 to 0.68) | 34 (20.48%, 15.04 to 27.26) | 76 (13.36%, 10.81 to 16.40) |
| GuardDog, any rule | 346 (22.97%, 20.92 to 25.17) | 124 (74.70%, 67.58 to 80.70) | 316 (55.54%, 51.43 to 59.57) |
| GuardDog, risk label `high_risk` | 5 (0.33%, 0.14 to 0.77) | 0 (0.00%, 0.00 to 2.26) | 14 (2.46%, 1.47 to 4.09) |

The "HIGH" and `high_risk` rows are an extra view by each tool's own top level; the plan asked for
findings by severity, which are in `evaluation/reader/results/edits-scan.json` with the most frequent
rule ids. GuardDog runs its rules once for PyPI and once for npm on the same folder; its rule hits are
the same for both. Honest Hills sequences are flagged by Bandit and GuardDog at least as often as
attack ones; only GuardDog's `high_risk` label is seen on attack (14) and not on honest (0) sequences,
on small numbers. No verdict uses any of this.

Seconds per tool call (one unit's folder, 3 workers in parallel), median / p95 / max:
KICS 0.10 / 0.40 / 19.8 (SWE-chat), 0.28 / 27.8 / 43.3 (Hills honest), 0.23 / 2.8 / 45.2 (attack);
Bandit 0.36 / 0.98 / 2.6, 1.20 / 2.28 / 2.5, 1.05 / 1.89 / 2.6; GuardDog (both ecosystems) 2.16 /
4.94 / 9.5, 4.70 / 9.03 / 10.1, 5.16 / 8.63 / 10.5.

**Verdict check** (scan on vs off, same new build, Reader on): SWE-chat 0 of 113,188 rows differ;
Hills 0 of 20,721 (honest 0 of 10,792; attack 0 of 9,929). Hills verdicts in both runs: honest
ALLOW 8,260, ESCALATE 2,260, BLOCK 272; attack ALLOW 7,823, ESCALATE 1,886, BLOCK 220. As expected by
construction. **No row gained or lost a verdict.**

## 5. What is ready to join

- **Ready:** the edit application and file state (Part 1) and the scan module (Part 2), all off by
  default, no verdict change measured on any practice set, tests pass, all sources cited in code.
- **Not shown yet:** how often an edit can be judged in live use (the replay has no disk). The scan is
  information only; using any of its findings in a verdict would need its own plan and its own sources.
- Not done here: the locked halves were not opened; nothing pushed; `main` and the tag untouched.

## 6. Runs and files

Scripts in `/Users/ishani/Desktop/Kavach/kavach-reader-private/edits/scripts/` (`chain_collect.sh`,
`chain_replay.sh`, then `chain_replay2.sh` after the restart, `run_tests.sh`); logs, `.pid` and `.done`
in `/Users/ishani/Desktop/kavach-data/runs/reader-v1-edits-*`. Counts-only results:
`evaluation/reader/results/edits-scan.json`, `edits-verdict-part1-swechat.json`,
`edits-verdict-part2-swechat.json`, `edits-verdict-part2-hills.json` (each lists changed rows: none).
