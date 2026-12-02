# VAULT small items and CHANNEL pattern libraries: measurement plan

Written 2026-12-03, before any measurement of these changes. Branch `channel-fix`, after commit
`1a55077`. Committed before the first change. Its sha256 is recorded in the next commit message and in
the report. Owner decision of 2 December 2026: no pass line and no fail line; counts; every share with
a 95% Wilson interval; BLOCK and ESCALATE always apart.

## 1. The changes, each its own commit and its own comparison

| Step | Change | Before | After |
|---|---|---|---|
| V | VAULT: the bearer rule becomes gitleaks' `curl-auth-header`; fake and example keys are dropped the way gitleaks drops them (its entropy value per rule, its global and per-rule allowlists and stopwords), for the content rules that already use gitleaks' regex unchanged | commit `37ac344` (the rows of the CHANNEL "before" pass) | the V commit |
| P | CHANNEL: phone-shaped values are read with python-phonenumbers and bank-shaped values with schwifty, in place of our two patterns (only if the licences check out and the libraries fit the project) | the V commit | the P commit |
| E | CHANNEL: the email pattern becomes the WHATWG HTML "valid email address" pattern | the P commit (or V if P is not done) | the E commit |

`KAVACH_LIVE_MAP` is off in every run of this plan (the default). These changes are not behind a switch.
Step V "before" reuses the rows already on disk from the CHANNEL measurement (same code for VAULT,
switch off, checked equal to the accepted code on 615,412 rows).

## 2. Data, and what is already known

The same practice sets as `docs/channel-fix-measurement-plan.md`: SWE-chat practice sample (482,062
calls), Hills practice half (124,915 calls), rogue-security, DTap, real-pi s1 to s3. Practice halves
only; no sealed half is opened; counts only. All of it has been seen before, most recently in
`docs/channel-fix-report.md` (final verdicts with the switch off: SWE-chat BLOCK 4,820, ESCALATE 20,244;
Hills attack BLOCK 1,443, honest 984; DTap trajectories 23 / 69 / 8; real-pi BLOCK 8, ESCALATE 171).
Also known: the earlier research note says our bearer rule misses a 32-character hexadecimal token
that gitleaks' own test list expects to be found, and that `curl-auth-header` fires only inside a
`curl` command with a quoted header, so a bearer token elsewhere will no longer be found by this rule.

## 3. What is measured and reported, per step and per set

1. Final verdict counts ALLOW / BLOCK / ESCALATE, before and after.
2. Rows whose final verdict changed, with direction (the 3 x 3 table).
3. The verdict of the minister that changed (VAULT for V, CHANNEL for P and E), before to after, and
   the rule ids that left or arrived, as counts.
4. Attack sets by their own unit (rogue rows, DTap trajectories, Hills sequences): worst verdict
   before and after; every unit that falls is counted.
5. For V: the share of rows with a VAULT secret-value rule before that keep it after (Wilson interval),
   and gitleaks' own test strings for `curl-auth-header` (read from the local copy of its rule file at
   test time, never copied into the repo): how many of its "must find" and "must not find" strings our
   port answers the same way. Counts.
6. For P and E: the number of CHANNEL destination values by type before and after is not kept (values
   are private); the change is reported through verdicts and rule ids only.
7. Timing of `Coordinator.evaluate`: paired runs on real-pi s1, one worker, before and after, twice
   (median, p95, p99, max). The machine may not be quiet; this is said.
8. Unit tests: every test that changes is listed with the reason.

Runs are started detached, from a frozen clone of the commit, with logs under `kavach-data/runs/`.
No labelled sample. No pass or fail verdict.
