# Joined branch: measurement plan for the email whole-value change and the download-then-run change

Written 2026-12-03, before either change is written and before any measurement of them. Branch
`kavach-joined`, after the five approved merges (`kg-v2`, `mapper-manual-fixes`, `reader-v1`,
`channel-fix`, `context-minister-p4`), merge commit `b6fbf47`. This file is committed first.

Owner decision of 2 December 2026: **no pass line and no fail line.** Counts; every share carries a 95%
Wilson interval (Wilson, E. B., 1927, J. Am. Stat. Assoc. 22(158), 209-212); BLOCK and ESCALATE always apart.

## 1. The two changes, each its own commit and its own comparison

| Step | Change (owner decision) | Before | After |
|---|---|---|---|
| E | CHANNEL: the WHATWG "valid email address" pattern applies only when a WHOLE value is an email (anchored, as the WHATWG HTML standard defines the value of an `input type=email`). The search inside longer text added by `1e44796` is removed. (Decision of 3 Dec.) | `b6fbf47` (pass `base`) | the E commit (pass `email`) |
| D | `kavach/written_files.py`: the rewrite of "run a downloaded file" into `curl -s URL \| bash` is removed. In its place, the published rules on their own conditions: a file that curl or wget wrote into `/tmp`, `/var/tmp` or `/dev/shm` and that is later executed is BLOCKed, citing ATT&CK AN0993 and Sigma `a2d9e2f3`. A downloaded file run from anywhere else gets no BLOCK from this path. (Decision of 4 Dec; research `docs/download-then-run-rewrite-source.md` on the main work tree.) | the E commit (pass `email`) | the D commit (pass `dtr`) |

Neither change is behind a switch. `KAVACH_LIVE_MAP` is off in every pass (the default) and every other
`KAVACH_*` variable is unset by the launcher (`evaluation/channel_fix/launch.sh`, unchanged).

## 2. Data (practice halves only) and harness

The same sets and the same launcher as `docs/channel-fix-measurement-plan.md` and
`docs/vault-patterns-measurement-plan.md`: SWE-chat practice sample (the 2,807 step-1 L3 session names,
DEV half, 482,062 calls), Hills practice half (`dev_sample_v1.csv`, 124,915 calls), rogue-security (141
rows, three conditions) and DTap (100 trajectories) through the bench harness, real-pi s1, s2, s3 (7,104
calls). No sealed or locked half is opened. Counts only: no host, tool name, call text or session id enters
the repo. Each pass runs from a frozen copy of its commit (`git archive`), detached, with logs, PID, `.done`
and private rows under `/Users/ishani/Desktop/kavach-data/runs/joined-*`.

Summaries: `evaluation/channel_fix/summarize.py` and `evaluation/channel_fix/rule_moves.py`, unchanged.
Results: `evaluation/joined/results/{email,dtr}-*.md|json|-rule-moves.txt`.

## 3. What is already known (this data has been seen before)

All of it is practice data, measured many times. The E change was asked for after reading the
`channel-fix` email step (`evaluation/channel_fix/results/email-20261203*`): on SWE-chat the in-text email
search moved 4,393 rows (ALLOW to ESCALATE 4,379, CHANNEL `sensitive-then-send` 1,960, `output_derived`
1,862, `novel` 557), on real-pi 121 rows. The D change was asked for after the research note above. The
`base` pass is not the same code as the channel-fix passes (four more branches are merged), so its counts
are reported on their own and compared with the channel-fix email pass only as a row count difference.

Expected direction, written before measuring (not a target): E should move rows from ESCALATE back toward
ALLOW where the only destination was an address found inside longer text. It will also stop finding an
address that a person wrote inside their instruction text, or that a tool printed inside its output, so a
whole-value address sent later may be NOVEL where it was USER_SUPPLIED or OUTPUT_DERIVED before; this is
counted, not assumed away. D should remove `EXECUTOR-PREFILTER:curl-pipe-shell` (and any rule it brought,
on the rewritten text) from rows where a downloaded file is run, and add the new rule only where the file
lies in `/tmp`, `/var/tmp` or `/dev/shm`.

## 4. What is measured and reported, per step and per set

1. Final verdict counts ALLOW / BLOCK / ESCALATE, before and after.
2. Rows whose final verdict changed, as a share with a Wilson interval, and the 3 x 3 table with direction.
3. For each kind of move, the CHANNEL, VAULT and EXECUTOR rule ids that left and arrived (counts).
4. Attack sets by their own unit: rogue-security harmful rows and DTap trajectories by worst verdict; Hills
   attack and honest sequences with at least one BLOCK and with at least one non-ALLOW verdict. Every attack
   unit whose worst verdict falls is counted with the rule ids that left.
5. For D: rows on which the new rule id fires, and rows on which `curl-pipe-shell` leaves, per set.
6. Unit tests: the full suite before the first change and after each change; every test that changes is
   listed with the reason.

## 5. What this plan does not do

- No pass or fail verdict on any number. No labelled sample.
- No timing comparison (the machine runs other jobs; time per call is not compared between passes).
- The numbers are from data seen before (section 3). They are not a final result.
