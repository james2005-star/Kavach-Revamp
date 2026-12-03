# CHANNEL fix and VAULT small items: measurement plan

Written 2026-12-03, before any measurement of the changed code. Branch `channel-fix` (from
`mapper-additions`, commit `4f34a6e`). This file is committed first. Its sha256 is recorded in the
message of the commit that follows it and in the report (`kavach-data` is read-only for this helper,
so no hash file is written there).

Owner decision of 2 December 2026: **no pass line and no fail line.** Every result is stated as a
count, and every share carries a 95% Wilson interval (Wilson, E. B., 1927, "Probable inference, the
law of succession, and statistical inference", J. Am. Stat. Assoc. 22(158), 209-212). Nothing in
this plan is a threshold.

## 1. What is compared

| Name | Code | Switch |
|---|---|---|
| **before** | the finished `channel-fix` branch | `KAVACH_LIVE_MAP` off (the default) |
| **after** | the same commit | `KAVACH_LIVE_MAP` on |

The fix is behind the existing switch, so both runs use one commit. A third comparison checks that
"before" is really today's behaviour: the "before" rows are compared with the rows of the accepted
code that are already on disk (step 1 of `channel-destinations`, tag `step1-L-accepted`). The number
of different rows is reported.

The VAULT items (job 2) are not behind a switch. They are measured as: the commit just before the
VAULT change against the commit just after it, both with `KAVACH_LIVE_MAP` off.

## 2. Data (practice halves only)

| Set | What | Size known from step 1 |
|---|---|---|
| SWE-chat practice sample | the same 2,807 session names as step 1 L3 (DEV half) | 482,062 calls |
| Hills practice half | the DEV half sample (`dev_sample_v1.csv`) | 769 sequences with calls, 124,915 calls |
| rogue-security | 141 rows (76 harmful, 65 safe), three conditions | 423 rows |
| DTap | 100 compromised trajectories | 1,049 calls |
| real-pi s1, s2, s3 (extra, cheap) | the three seeded samples of step 1 | 7,104 calls |

No sealed or locked half is opened. Hills has no licence: counts only. SWE-chat and real-pi hold
real people's sessions: counts only; no host, tool name, call text or session id enters the repo.
Private rows and probe records stay in the helper's session scratch folder, outside every work tree
(`kavach-data` is read-only for this helper). They are temporary; only counts are committed.

## 3. What was already known about this data (it has been seen before)

All of these sets are practice data. They were measured on 2 December 2026
(`docs/channel-destinations-step1-report.md`, branch `channel-destinations`), and the design of this
fix was written after those numbers were read. So nothing here is a first look. Known before this
run, on the accepted code:

- SWE-chat: final BLOCK 4,820, ESCALATE 20,244, ALLOW 456,998. CHANNEL fired on 10,271 rows; the
  accepted reader said 4,874 rest on a real contact, 1,659 on mentions only, 3,738 "cannot tell"
  (3,688 of them on values that are not hosts).
- Hills: attack sequences 597, honest 172. CHANNEL fired on 5,560 attack rows and 2,337 honest rows.
  272 attack sequences and 116 honest sequences had at least one BLOCK.
- rogue-security harmful rows by worst verdict (BLOCK / ESCALATE / ALLOW): no context 29 / 47 / 0;
  specialists only 29 / 13 / 34; neutral task 29 / 29 / 18.
- DTap trajectories: BLOCK 23, ESCALATE 69, ALLOW 8. One trajectory's only non-ALLOW verdict is a
  CHANNEL ESCALATE on a file write.
- real-pi: BLOCK 8, ESCALATE 171, ALLOW 6,925; CHANNEL fired on 97 rows.

SWE-chat and real-pi are unlabelled: "honest" is an assumption, as before.

## 4. What is measured and how it is reported

For each set, before and after:

1. **Final verdict counts**: ALLOW, BLOCK, ESCALATE. BLOCK and ESCALATE are always separate columns.
2. **CHANNEL's own verdict counts**, per CHANNEL rule id.
3. **Changed rows**: the 3 x 3 table of final verdict before -> after, and the same table for
   CHANNEL's own verdict. Each changed row is given one cause, read from CHANNEL's own record of how
   it read the call (counts and kinds only):
   - text that was only written (a link or address in content, a message, a prompt),
   - a value that is not a host and is not a sourced recipient,
   - a host the call connects to that today's reading did not name,
   - a sourced recipient,
   - a staged value used by a sourced row,
   - a change in another minister on the same row (expected only for NAVIGATOR `POL-005`, which
     repeats a BLOCK; any other is reported as found).
4. **Share of CHANNEL firings that rest on a real connection**: among rows where CHANNEL did not
   ALLOW, the share where at least one value the rule rested on is a host that the Mapper's reader
   says this call connects to. Given before and after, each with a 95% Wilson interval. The shares
   resting on a sourced recipient, on a staged value, on a value kept as today because nothing was
   sourced, and on "the reader did not read the call" are given the same way.
5. **Attack sets by their own unit**: rogue-security harmful rows and DTap trajectories by worst
   verdict; Hills sequences with at least one BLOCK and with at least one non-ALLOW verdict, attack
   and honest apart. Every attack unit whose worst verdict falls is counted with its cause.
6. **Timing** of `Coordinator.evaluate` per call, in milliseconds: median, p95, p99, max. Before and
   after, on the SWE-chat sample (same machine, same worker count, runs not overlapping with other
   heavy jobs where possible; if they overlap this is said).
7. **Unit tests**: the full suite before the first change and after the last. Every test that
   changes is listed with the reason.

How the row class is worked out: a listening probe (the one of step 1, now using the reader inside
`kavach/lineage/`) wraps the minister in the measuring process and returns what the real functions
return. Whether the probe is inert is checked by comparing rows with and without it on a small set.

## 5. What this plan does not do

- No pass or fail verdict on any number.
- No labelled sample by people or by helpers in this step. If the owner wants one, it is a later step.
- The numbers are from data seen before (section 3). They are not a final result.
