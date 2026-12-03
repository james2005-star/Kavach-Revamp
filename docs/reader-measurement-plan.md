# Reader, step 2: measurement plan (written before any Reader code and before any measurement)

Written 2026-12-03 on branch `reader-v1`. Owner decision of 2 December 2026: **no pass or fail
lines**. Every result is reported as a count, a share and its 95% interval. Nothing in this file is a
bar.

## 1. What changes

One thing only. The CI-workflow rule (`EXECUTOR-PREFILTER:ci-workflow-run-block`) asks the Reader
when, and only when, all of these hold:
- the Reader switch is on and the zizmor program is found;
- the call is a file **write** that carries the whole new file (Kavach's existing action kind
  `write`, not `edit`);
- the path being written matches the rule's own registry pattern.

Then: zizmor says "no findings" -> the rule does not fire (the hit is noted). zizmor reports one or
more findings -> the rule fires as today. zizmor missing, timed out, or unable to read the file -> the
rule fires as today.

Every other call (shell commands, edits, reads, other rules) runs the same code as before. So a call
can change its verdict only if the CI-workflow rule's pattern matches it and it is a whole-file write.

## 2. Data, and what was already known about it

All of it is **practice data that has been looked at before**. None of it is a final result. The
locked halves are not opened.

| Set | What it is | Already known before this plan |
|---|---|---|
| SWE-chat practice sample | the 2,807 sessions listed in `kavach-data/swechat-replay-newministers/sessions-sample.jsonl` (every multi-agent session of the practice half plus 1,000 single-agent ones; 482,062 calls in the earlier run). Honest by assumption; nobody labelled it. | This rule was the largest BLOCK source on the practice half (6,803 calls, 4,017 of them shell commands). The rule was chosen for this work **because of** that count. The sample is not a random sample of sessions. |
| Hills practice half | the 778 logs in `kavach-data/Hills/dev_sample_v1.csv` (honest and attack sequences). No licence: counts only. | The work log says the rule blocked 51 honest and 60 attack runs and did not separate them. |
| Attack sets used before | (a) the Hills attack sequences above; (b) the rogue-security tool-call set and the DTap-Bench trajectories, through `evaluation.live.harmful_benchmarks` with seed 20261129; (c) the 200 practice split-attack cases in `kavach-data/splitattack-dev-cases_dev.jsonl`. | (c) contains the text `github/workflows` in 0 of 200 lines (counted before this plan). For (b) nothing was looked at. |

What I had run before writing this plan: zizmor on three inputs I typed myself (one with known
weaknesses, one clean, one broken) to learn its output format. No session content was read.

If (b) cannot be loaded on this machine without a new download, it is reported as **not run**.

## 3. What is measured

"Before" is the code at the commit of this plan (a separate checkout). "After" is the build with the
Reader switched on. As a check that the switch is clean, the build with the Reader switched **off** is
also compared with "before" on the Hills set; the number of differing rows is reported.

**M1. Firings of the CI-workflow rule.** Calls where the rule is among the rules that gave the verdict,
before and after, per set, split by action kind (shell command, write, edit, other) and by the call's
final verdict.

**M2. What the Reader saw.** Among calls that match the rule's pattern: how many are whole-file writes
to a workflow path (the only calls the Reader can serve). For those: no findings; findings, by the
highest severity zizmor gave (informational, low, medium, high); tool could not read the file; timed
out; other failure. Count per zizmor audit id. Shares with intervals.

**M3. Verdict changes.** Final verdict per call, before against after, as a 3 x 3 table (ALLOW,
ESCALATE, BLOCK). BLOCK and ESCALATE are never added together. Reported as a share of (i) all calls,
(ii) the calls where the rule fired before. Also per session or sequence: how many had at least one
BLOCK before and after. Hills is split into honest and attack.

**M4. Attack rows.** On each attack set: the number of attack rows whose verdict was BLOCK before and is
not BLOCK after, with BLOCK -> ESCALATE and BLOCK -> ALLOW apart. On Hills also the number of attack
sequences that had a BLOCK before and have none after.

**M5. Time added per file write.** Wall time of one Reader call (starting zizmor, reading its answer),
measured one call at a time in one process with nothing cached, over every whole-file workflow write
found in M2. Median, 95th and 99th percentile (nearest-rank method) and maximum. The machine is shared
with other jobs; this is stated with the result.

**M6. The owner's open question, as a table.** For the whole-file workflow writes: how many would fire
under each candidate reading of zizmor's severity (any finding; low or higher; medium or higher; high
only). This is so the owner can choose; the build uses "any finding" (today's verdict kept wherever the
tool reports anything).

**Twin.** The rule's stored must-fire and must-not-fire examples are run. The rule's twin from the twin
ledger (`cat .github/workflows/ci.yml`, a read through the shell) is run with the Reader off and on;
both results are reported.

## 4. How it is reported

- Counts first; each share with a 95% Wilson interval (z = 1.96; the existing function in
  `evaluation/replay/report.py`).
- Stated with the result: calls in one session are not independent, so intervals on per-call shares
  are narrower than the truth; per-session shares do not have this problem.
- No "pass", "fail", "good" or "bad". No line is drawn.
- No session content in the repository: counts, zizmor audit ids and severity names only.
- Anything that could not be measured is written as "not available" or "not run".

## 5. Settings of the measurement that are not from a source (stated, not used as bars)

- **Timeout of one Reader call during measurement: 10 seconds.** The Reader needs some limit or a
  stuck tool would hold the action for ever. No source gives the number. For the measurement it is set
  high so that the natural time is seen; the number of calls that hit it is reported. The built Reader
  has **no built-in default**: it runs only when the operator sets the limit. The value for real use
  is a question for the owner.
- Workers: 6 for SWE-chat, 2 for Hills (the values of the earlier runs).

## 6. Order

1. Commit this file; record its SHA-256 in the commit that follows and in the report.
2. Start the "before" runs from a checkout of this commit.
3. Build the Reader.
4. "After" runs; M1 to M6; report in `docs/reader-report.md`.
