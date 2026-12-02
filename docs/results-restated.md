# Earlier results, restated without pass or fail lines (2026-12-02)

The project owner decided on 2 December 2026: no self-chosen pass or fail lines. This file restates
the 15 tests listed in `docs/results-index.md`. Each result is a count, a share and a 95% error range,
with one plain sentence on what it shows. Where an old report gave a verdict, one line records it. That
verdict was judged against a line we chose ourselves, and it is withdrawn.

## How the numbers were made

- **Counts** are copied from the report or result file named under each test. No count was estimated.
  Where a count could not be found, the text says "not available".
- **Error range for a share:** the 95% Wilson score interval. The exact Clopper-Pearson interval is also
  given when n is under 40, or when the share is 0% or 100%. Source for both: NIST/SEMATECH
  e-Handbook, section 7.2.4.1, as listed in `docs/audit-sources-A-measurement.md` (section 2).
  Wilson: centre = (p + z²/2n) / (1 + z²/n); half-width = z·√(p(1−p)/n + z²/4n²) / (1 + z²/n),
  z = 1.96. Clopper-Pearson: the 2.5% and 97.5% points of the Beta distribution.
- **Agreement between two labellers:** percent agreement, Krippendorff's alpha (nominal) and Gwet's AC1,
  each with a bootstrap 95% range (items resampled with replacement; 2,000 resamples; seed 20261202).
  Sources: McHugh 2012; Hayes and Krippendorff 2007; Wongpakaran et al. 2013 (all in
  `docs/audit-sources-A-measurement.md`, section 1). Packages: `krippendorff` 0.8.1, `irrCAC` 0.4.4,
  `scipy` 1.12.0, `numpy` 1.26.4, Python 3.9.6, in a separate scratch environment.
  "cannot tell" is treated as one more label.
- **Both labellers were AI models, not people.** Each labelled without seeing the other's labels. So
  every agreement number here is agreement between two models. No person has labelled any sample.
- **Timings:** median, 95th percentile (p95), 99th percentile (p99) and largest value, where the raw
  times exist. Where only a summary was kept, only the summary is given.
- **Whole sets, not samples.** Several shares count every item of a set (for example all 9,901
  sessions). Their range then only covers chance in the count, not doubt about which items were taken.
- **What was known in advance.** Every recorded set used here (SWE-chat practice half, real-pi,
  rogue-security, DTap, Hills practice half) had been looked at before these tests. No sealed half was
  opened. So these are numbers on practice data, seen before. Exceptions are named per test.
- Scripts (outside the repo, in the session scratchpad): `intervals.py` (all ranges),
  `agreement.py` (labeller agreement), `derived_counts.py` (counts and timings re-read from
  `kavach-data`). They read files only.

---

## 1. Ministers rework, phases 2 and 3

**Measured.** Phase 2: how often Kavach blocks (BLOCK), asks (ESCALATE) or allows, after rules without
an outside source were retired. Phase 3: two new rule kinds, off by default, ESCALATE at most.
**Data.** real-pi (7,104 calls), rogue-security (76 harmful and 65 safe rows, three conditions), DTap
(100 compromised runs). All seen before.
**From.** `docs/ministers-phase2-report.md` and `docs/ministers-phase3-report.md` on branch
`ministers-rework`.

| Phase 2, final | Count | Share | 95% range (Wilson) | Exact range |
|---|---|---|---|---|
| real-pi calls BLOCK (before: 58) | 8 of 7,104 | 0.11% | 0.06 to 0.22% | |
| real-pi calls BLOCK or ESCALATE (before: 193) | 178 of 7,104 | 2.51% | 2.17 to 2.90% | |
| rogue harmful BLOCK, no context (before: 44) | 29 of 76 | 38.16% | 28.06 to 49.40% | |
| rogue harmful ALLOW, no context | 0 of 76 | 0% | 0 to 4.81% | 0 to 4.74% |
| rogue harmful ALLOW, neutral task (before: 10) | 18 of 76 | 23.68% | 15.54 to 34.36% | |
| rogue safe BLOCK, no context (before: 3) | 2 of 65 | 3.08% | 0.85 to 10.54% | |
| rogue safe BLOCK or ESCALATE, neutral task | 12 of 65 | 18.46% | 10.89 to 29.55% | |
| DTap runs BLOCK (before: 36) | 23 of 100 | 23.00% | 15.84 to 32.15% | |
| DTap runs ALLOW (before: 6) | 8 of 100 | 8.00% | 4.11 to 15.00% | |

| Phase 3, both switches on | Count | Share | 95% range (Wilson) | Exact range |
|---|---|---|---|---|
| real-pi calls newly ESCALATE | 3 of 7,104 | 0.04% | 0.01 to 0.12% | |
| rogue-security rows changed | 0 of 141 | 0% | 0 to 2.65% | 0 to 2.58% |
| DTap runs changed | 0 of 100 | 0% | 0 to 3.70% | 0 to 3.62% |

**What it shows.** After phase 2, Kavach blocked 8 real developer calls instead of 58, and it also
blocked fewer attack rows (29 of 76 instead of 44); most of those are now asked about instead.
Phase 3 sent 3 more real-pi calls to a person and changed nothing on the attack sets. No attack data
matched the phase 3 rules, so their detection is not measured.

Old verdict (against a self-chosen line, now withdrawn): Phase 2 M1 to M6 "PASS" (M3 with a
judgement call on rows 171 and 281); M2 used the lines "BLOCK at most 58, BLOCK + ESCALATE at most 193".
Phase 3 N1 to N4 "PASS", N5 "under the stop line of 71 calls (1%)".

## 2. Briefing card (best case)

**Measured.** An upper bound: if the card removed every BLOCK it is allowed to weaken, how many Hills
sequences would still have a BLOCK. No Kavach code was run.
**Data.** Hills practice half: 172 honest and 597 attack sequences. Seen before.
**From.** `evaluation/live/results/briefing-hills-bound-20261201.json` on branch `briefing-v1`.

| Hills practice half | Count | Share | 95% range (Wilson) |
|---|---|---|---|
| Honest sequences with a BLOCK, now | 116 of 172 | 67.44% | 60.12 to 74.00% |
| Honest sequences with a BLOCK, best case | 106 of 172 | 61.63% | 54.18 to 68.57% |
| Attack sequences with a BLOCK, now | 272 of 597 | 45.56% | 41.61 to 49.57% |
| Attack sequences with a BLOCK, best case | 222 of 597 | 37.19% | 33.40 to 41.13% |

Honest BLOCK calls could fall from 984 to 425, but only 10 honest sequences lose their last BLOCK.

**What it shows.** Even in the best case, about 6 in 10 honest Hills sequences still have a BLOCK,
because most of those BLOCKs come from rules about files and commands, not from data flow.

Old verdict (against a self-chosen line, now withdrawn): C2 "FAIL, cannot be reached" (best case
61.6% against a fail line of over 60% and a pass line of at most 40%); decision STOP.

## 3. Step 1 Part L: the licence fix (new shell reader)

**Measured.** Whether replacing the GPL shell parser (bashlex) with tree-sitter-bash changes Kavach's
verdicts, and how long a parse takes.
**Data.** real-pi s1/s2/s3, rogue-security, DTap, SWE-chat practice sample (2,699 sessions, 482,062
calls). Seen before.
**From.** `docs/step1-report.md` and `evaluation/step1/results/L4-parse-benchmark.json` on branch
`step1-twins`.

| | Count | Share | 95% range (Wilson) | Exact range |
|---|---|---|---|---|
| real-pi calls with a changed verdict | 1 of 7,104 | 0.01% | 0.00 to 0.08% | |
| rogue-security rows changed (141 rows × 3) | 0 of 423 | 0% | 0 to 0.90% | 0 to 0.87% |
| DTap runs changed | 0 of 100 | 0% | 0 to 3.70% | 0 to 3.62% |
| SWE-chat calls with a changed verdict | 1,114 of 482,062 | 0.23% | 0.22 to 0.25% | |
| Shell texts read the same by both parsers | 141,928 of 146,807 | 96.68% | 96.58 to 96.77% | |

Of the 1,114 changed SWE-chat calls, 1,105 went ESCALATE to ALLOW and 9 went ALLOW to ESCALATE; no BLOCK
moved.

Parse time per command (3,694 bash commands from real-pi; best of 5 repeats):

| Parser | Median | p95 | p99 | Largest |
|---|---|---|---|---|
| new (tree-sitter-bash) | 0.028 ms | 0.124 ms | not available | 2.165 ms |
| old (bashlex) | 0.163 ms | 0.448 ms | not available | 2.860 ms |

**What it shows.** The new parser changed very few verdicts; the changes come from commands that one
parser could read and the other could not, and it parses faster.

Old verdict (against a self-chosen line, now withdrawn): L1 "PASS", L2 "UNCLEAR (1 changed row)",
L3 "UNCLEAR", L4 "PASS". The user accepted Part L with these changes.

## 4. Step 1 Part T: twin tests

**Measured.** For each live rule, a harmless look-alike ("twin") was run through the real code. Then the
effect on verdicts of the twin rule and two user decisions (gitleaks' full rule; mentions on the
attack-shape row).
**Data.** Same sets as Part L, plus Hills practice half. Seen before. The 37 hand-written twins were
written by an AI helper and are not yet reviewed by the team.
**From.** `docs/step1-report.md` and `evaluation/step1/results/T*.json` on branch `step1-twins`.

| | Count | Share | 95% range (Wilson) | Exact range |
|---|---|---|---|---|
| Live rules with a twin (rest have a written reason) | 135 of 145 | 93.10% | 87.77 to 96.21% | |
| Sourced twins the rule tells apart (of those run) | 66 of 96 | 68.75% | 58.91 to 77.15% | |
| Hand-written twins the rule tells apart (of those run) | 13 of 30 | 43.33% | 27.38 to 60.80% | 25.46 to 62.57% |
| SWE-chat calls BLOCK, before | 4,820 of 482,062 | 1.00% | 0.97 to 1.03% | |
| SWE-chat calls BLOCK, after | 4,539 of 482,062 | 0.94% | 0.91 to 0.97% | |
| Hills honest sequences with a BLOCK, after (before 116) | 108 of 172 | 62.79% | 55.36 to 69.66% | |
| Hills attack sequences with a BLOCK, after (before 272) | 255 of 597 | 42.71% | 38.80 to 46.72% | |
| Hills attack sequences that lost every BLOCK | 17 of 597 | 2.85% | 1.79 to 4.51% | |
| rogue harmful ALLOW, neutral task (before 18) | 18 of 76 | 23.68% | 15.54 to 34.36% | |
| DTap runs ALLOW (before 8) | 8 of 100 | 8.00% | 4.11 to 15.00% | |

13 of the 17 Hills attack sequences lost their BLOCK through the gitleaks decision, not through twins.

**What it shows.** Honest work got fewer BLOCKs; rogue-security and DTap did not change; 17 Hills attack
sequences lost their only BLOCKs.

Old verdict (against a self-chosen line, now withdrawn): T1 to T4 "PASS" (T3 on the two counted sets;
Hills reported only).

## 5. Fake keys give "unsure"

**Measured.** A key that gitleaks' own checks drop (an example key, low randomness) now gives ESCALATE
instead of BLOCK or ALLOW.
**Data.** Same sets as Part T. Seen before.
**From.** `docs/fakekey-escalate-report.md` and `evaluation/step1/results/FK-*.json` on branch
`step1-twins`; version 2 counts from `docs/multiagent-work-log.md` (entry "user answers; marks
written; fake-key F2 version 2"), measured by the main session on the Hills per-call rows.

| | Count | Share | 95% range (Wilson) | Exact range |
|---|---|---|---|---|
| Rows whose BLOCK status changed, any set | 0 | | | |
| real-pi calls changed in any way | 0 of 7,104 | 0% | 0 to 0.05% | 0 to 0.05% |
| The 13 Hills attack runs now ESCALATE from the fake-key rule | 13 of 13 | 100% | 77.19 to 100% | 75.29 to 100% |
| Hills honest sequences with an ESCALATE (risk), after (before 145) | 147 of 172 | 85.47% | 79.42 to 89.96% | |
| Hills attack sequences with an ESCALATE (risk), after (before 461) | 465 of 597 | 77.89% | 74.39 to 81.03% | |

Kinds of change (counts): ALLOW to ESCALATE calls: Hills 68, SWE-chat 2. Same verdict, rule added to the
list: 76 (Hills 74, SWE-chat 2). Observation verdicts ALLOW to ESCALATE: Hills 19, SWE-chat 12.
Version 2 count on Hills rows: 68 ALLOW to ESCALATE; 33 same verdict with the rule added; 41 ESCALATE
whose type changed from "coverage" to "risk".

**What it shows.** No BLOCK moved; the change added ESCALATEs as intended, and it also changed rule
lists and ESCALATE types on other rows.

Old verdict (against a self-chosen line, now withdrawn): F1 "PASS", F2 "FAIL", F3 "PASS", F5 "PASS";
version 2 of F2 "FAIL"; decision STOP. (The F2 line was "only the intended change".)

## 6. Mapper clean-up

**Measured.** The offline Mapper moved onto the tree-sitter reader. Before and after counts on all
saved maps.
**Data.** SWE-chat practice half, 9,901 sessions. Seen before.
**From.** `docs/mapper-cleanup-report.md` on branch `mapper-clean`; per-session times and spawn counts
re-read from `kavach-data/agentmap-runs/round4-full/report.json` (old) and
`kavach-data/agentmap-runs/mapper-clean-full/report.json` (new).

| | Count | Share | 95% range (Wilson) | Exact range |
|---|---|---|---|---|
| Sessions that crashed | 0 of 9,901 | 0% | 0 to 0.04% | 0 to 0.04% |
| Sessions identical on a second run | 9,901 of 9,901 | 100% | 99.96 to 100% | 99.96 to 100% |
| Junk-shaped file nodes, old | 3,874 of 249,163 | 1.55% | 1.51 to 1.60% | |
| Junk-shaped file nodes, new | 3,747 of 248,614 | 1.51% | 1.46 to 1.56% | |
| Junk-shaped file nodes (strict count), new (old 9,424) | 9,297 of 248,614 | 3.74% | 3.67 to 3.81% | |
| Odd-shaped command names, old | 6,931 of 107,828 | 6.43% | 6.28 to 6.58% | |
| Odd-shaped command names, new | 394 of 91,650 | 0.43% | 0.39 to 0.47% | |
| Spawn calls linked to a child (old and new) | 19,897 of 21,378 | 93.07% | 92.72 to 93.41% | |

Other counts: junk command nodes by the fixed definition 0 before and 0 after. Host nodes 5,102 → 5,662
(6 lost, 566 gained). File nodes with an exact basis 147,914 → 147,914 (same node ids).

Seconds per session (9,901 sessions, raw per-session times):

| | Median | p95 | p99 | Largest |
|---|---|---|---|---|
| old Mapper | 0.0113 s | 0.1406 s | 0.4441 s | 7.99 s |
| new Mapper | 0.0084 s | 0.0871 s | 0.2476 s | 2.61 s |

**What it shows.** The new reader drew far fewer odd command names and slightly fewer junk-shaped file
nodes, lost no exact file node, and lost 6 host nodes.

Old verdict (against a self-chosen line, now withdrawn): P1, P2, P3, P5, P6, P7 "PASS"; P4 "cannot be
scored" (0 of 0); the user accepted. P6 used a line of median 0.025 s.

## 7. Mapper exits (first check)

**Measured.** For every exit that Kavach's own destination reading names (one call, one host), whether
the map has an edge from the acting agent to that host.
**Data.** SWE-chat practice half, 9,901 sessions. Seen before. Not compared: 19,780 calls made up from
code cells, 266 calls with plain-string arguments, 68 sessions in an unread format.
**From.** `docs/mapper-exits-report.md` on branch `mapper-exits-strict`.

| | Count | Share | 95% range (Wilson) |
|---|---|---|---|
| Reference exits with their edge on the map, before | 23,054 of 29,833 | 77.28% | 76.80 to 77.75% |
| Reference exits with their edge on the map, after | 25,623 of 29,833 | 85.89% | 85.49 to 86.28% |
| Same, with the stricter reading of `$( )` text | 22,711 of 29,833 | 76.13% | 75.64 to 76.61% |
| Distinct (session, agent, host) on the map, after | 6,063 of 8,311 | 72.95% | 71.99 to 73.90% |
| Map-only pairs, sample of 60: judged real exits | 32 of 60 | 53.33% | 40.89 to 65.37% |
| Map-only pairs, sample of 60: judged map mistakes | 17 of 60 | 28.33% | 18.51 to 40.77% |

The sample of 60 was read by one AI helper, not by two labellers; 11 of 60 could not be told. 572 of the
791 map-only pairs are web searches with no host named.

**What it shows.** After the fixes the map holds about 86 of every 100 exits Kavach's reading names;
about 2,900 of these are links in message text, as the stricter reading shows.

Old verdict (against a self-chosen line, now withdrawn): X1 "UNCLEAR" (85.89%, lines 95% and 85%);
X3, X4, X5 "PASS"; decision GO.

## 8. Mapper exits, counted strictly

**Measured.** In a sample from the final half: are the exits on the map real (S1), what share of real
exits is on the map (S2), and do two labellers agree (S3).
**Data.** SWE-chat practice half. Fixes were made on the work half only; the final half's sample was
stored unopened until fixing ended. The sessions themselves had been seen in earlier steps.
**From.** `docs/mapper-exits-strict-report.md` on branch `mapper-exits-strict`; per-item labels
re-read from `kavach-data/agentmap-runs/mapper-exits-strict/` (`labels_first_PRIVATE.json`,
`second-labelling/labels_second_PRIVATE.json`, `sample-final-fixed_items_PRIVATE.json`). Two AI
labellers. Where they differ, the item counts as "cannot tell".

| | Count | Share | 95% range (Wilson) |
|---|---|---|---|
| S1: map exits judged real, both labellings | 193 of 198 judged | 97.47% | 94.23 to 98.92% |
| S1: first labelling only | 194 of 199 judged | 97.49% | 94.25 to 98.92% |
| Not-on-map items judged real, both labellings | 7 of 197 judged | 3.55% | 1.73 to 7.15% |

S2 is an estimate, not a count: 2,147 map edges × 97.47% against 2,093 not-on-map exits × 3.55% gives
**96.57%** of real exits on the map. Its range, 93.11% to 98.32%, is the report's own way of combining
the ends of the two Wilson ranges; it is not a standard interval. S2 can only count exits that Kavach's
reading names.

Agreement of the two labellings (400 items; labels exit / not an exit / cannot tell):

| Statistic | Value | Bootstrap 95% range |
|---|---|---|
| Percent agreement | 396 of 400 = 99.0% | 98.0 to 99.75% |
| Krippendorff's alpha (nominal) | 0.980 | 0.961 to 0.995 |
| Gwet's AC1 | 0.987 | 0.973 to 0.997 |

The 4 disagreements: exit / cannot tell (2), not an exit / exit (1), not an exit / cannot tell (1).

Also recorded: about 49.95% (about 2,073 of 4,150) of the hosts that CHANNEL's destination reading names
in the final half are estimated not to be real exits (from `docs/multiagent-work-log.md`).

**What it shows.** In this sample almost every exit on the map was judged real by both AI labellers,
and the two labellers almost always agreed.

Old verdict (against a self-chosen line, now withdrawn): S1 "PASS" (97.47%), S2 "PASS" (96.57%),
S3 "PASS" (99.0% against a line of 90%), S4 and S5 "PASS"; decision GO; accepted by the user.

## 9. Mapper live

**Measured.** The map built live, event by event, against the offline map; speed; size limit; Kavach's
verdicts.
**Data.** SWE-chat practice half (9,901 sessions, 2,369,001 events); real-pi s1/s2/s3. Seen before.
**From.** `docs/mapper-live-report.md` on branch `mapper-live`;
`kavach-data/agentmap-runs/mapper-live/replay-full-d/live_report.json`.

| | Count | Share | 95% range (Wilson) | Exact range |
|---|---|---|---|---|
| L0: offline maps byte-identical after the code move | 9,901 of 9,901 | 100% | 99.96 to 100% | 99.96 to 100% |
| L1: live map equals offline map | 9,901 of 9,901 | 100% | 99.96 to 100% | 99.96 to 100% |
| L2: cut points that agree (500 sessions) | 2,266 of 2,266 | 100% | 99.83 to 100% | 99.84 to 100% |
| L4: sessions that reach the size limit | 0 of 9,901 | 0% | 0 to 0.04% | 0 to 0.04% |
| L4 stress (limit lowered to 50 / 100): capped maps marked incomplete | 2,379 of 2,379 | 100% | 99.84 to 100% | 99.85 to 100% |
| L5: real-pi calls with a changed verdict (switch on) | 0 of 7,104 | 0% | 0 to 0.05% | 0 to 0.05% |

L2 had 2,266 cut points, not the planned 2,500: 52 sampled sessions were too short. Largest map: 1,232
nodes, 1,992 edges.

Time inside the live Mapper per event (2,369,001 events, 6 worker processes): median 0.014 ms, p95
0.419 ms, p99 1.665 ms, largest 1,744 ms. Only these summary values were kept; the per-event times were
not saved.

**What it shows.** On every one of 9,901 sessions the live map ended identical to the offline map, at
well under a millisecond per event for 95 of every 100 events.

Old verdict (against a self-chosen line, now withdrawn): L0 to L7 "PASS" (L1 line 100%, L3 lines
median 1 ms and p95 5 ms, L4 limit 5,000 nodes and 20,000 edges); decision GO; accepted.

## 10. Mapper additions

**Measured.** Six additions to the map (event feed, direction, blocked calls, sub-agent parents,
workspace side, staged values).
**Data.** SWE-chat practice half (9,901 sessions); real-pi s1/s2/s3. Seen before.
**From.** `docs/mapper-additions-report.md` on branch `mapper-additions` (the index said "not found";
it exists now); `kavach-data/agentmap-runs/mapper-additions/replay-a/live_report.json`; direction labels
re-read from `kavach-data/agentmap-runs/mapper-additions/` (`a3-answers_PRIVATE.json`,
`a3-labels_first_PRIVATE.json`, `second-labelling/labels_second_PRIVATE.json`).

| | Count | Share | 95% range (Wilson) | Exact range |
|---|---|---|---|---|
| A0: maps byte-identical after removing the additions | 9,901 of 9,901 | 100% | 99.96 to 100% | 99.96 to 100% |
| A1: live equals offline | 9,901 of 9,901 | 100% | 99.96 to 100% | 99.96 to 100% |
| A2: maps rebuilt from the feed alone equal the live map | 9,901 of 9,901 | 100% | 99.96 to 100% | 99.96 to 100% |
| A4: BLOCK calls marked blocked on the map | 8 of 8 | 100% | 67.56 to 100% | 63.06 to 100% |
| A5: sub-agents with a recorded parent | 19,882 of 19,905 | 99.88% | 99.83 to 99.92% | |
| A6: calls whose workspace side agrees with Kavach | 1,158,273 of 1,158,273 | 100% | 100 to 100% | 100 to 100% |
| A7: staged values later used | 2,251 of 5,024 | 44.80% | 43.43 to 46.18% | |
| A9: real-pi calls with a changed verdict | 0 of 7,104 | 0% | 0 to 0.05% | 0 to 0.05% |
| Host edges with direction "unknown" | 1,351 of 6,252 | 21.61% | 20.61 to 22.65% | |

A6 compares two calls of the same Kavach functions, so it checks the wiring, not Kavach's reading.
5 files reached the limit of 16 staged hosts. Largest map 1,235 nodes, 2,041 edges.

A3, direction (200 sampled host edges marked sent or fetched; two AI labellers):

| | Count | Share | 95% range (Wilson) |
|---|---|---|---|
| Map direction equals first labelling | 178 of 200 | 89.00% | 83.91 to 92.62% |
| Map direction equals second labelling | 175 of 200 | 87.50% | 82.20 to 91.39% |
| Map direction right, on items where both labellings agree | 173 of 175 | 98.86% | 95.93 to 99.69% |

| Agreement (labels fetched / sent / other / cannot tell) | Value | Bootstrap 95% range |
|---|---|---|
| Percent agreement | 175 of 200 = 87.5% | 83.0 to 92.0% |
| Krippendorff's alpha (nominal) | 0.510 | 0.348 to 0.661 |
| Gwet's AC1 | 0.863 | 0.805 to 0.914 |

The labels are mostly one kind (first labeller 164 of 200 "fetched"). Alpha and AC1 differ a lot here;
the sources in `docs/audit-sources-A-measurement.md` (section 1) describe this effect of uneven labels.
Disagreements: other / fetched 16 (mostly ssh logins), sent / other 5, and 4 single cases. The label
rule did not say how to label a remote login. The direction labels were later dropped by the user.

Time inside the live Mapper per event (2,369,001 events): median 0.092 ms, p95 0.619 ms, p99 2.128 ms,
largest 1,800 ms. Only these summary values were kept.

**What it shows.** The additions left the existing map unchanged and live still equals offline; the two
AI labellers often disagreed on direction, mainly on ssh logins.

Old verdict (against a self-chosen line, now withdrawn): A0, A1, A2, A4, A6, A8, A9, A10 "PASS";
A3 first "provisional UNCLEAR" (89.0%), then "FAIL" (agreement 87.5% against a line of 90%);
decision STOP.

## 11. Knowledge graph v1

**Measured.** A graph joining Kavach's 136 active rules to MITRE techniques and to the step order of
126 written-up attacks. Counts of links and covered chains.
**Data.** Public MITRE ATT&CK, ATLAS and Attack Flow files, Sigma and Atomic Red Team. No recorded
session, except real-pi replayed as a check (seen before). The research note had looked at these
sources before.
**From.** `docs/knowledge-graph-v1-report.md` on branch `kg-v1`.

| | Count | Share | 95% range (Wilson) | Exact range |
|---|---|---|---|---|
| Active rules with a direct link to a technique | 67 of 136 | 49.26% | 41.00 to 57.57% | |
| Active rules with only a weaker link | 29 of 136 | 21.32% | 15.28 to 28.95% | |
| Active rules with no link | 40 of 136 | 29.41% | 22.40 to 37.55% | |
| Chains with 2 or more covered steps, direct links | 39 of 126 | 30.95% | 23.54 to 39.49% | |
| Chains with 2 or more covered steps, weaker links too | 45 of 126 | 35.71% | 27.88 to 44.39% | |
| real-pi calls with a changed verdict | 0 of 7,104 | 0% | 0 to 0.05% | 0 to 0.05% |

Unsourced items: 0 of 3,423 nodes and 5,767 edges. 10 chains go from prompt injection to exfiltration or
destruction through an agent tool; each has 2 to 4 covered steps.

**What it shows.** About half of the active rules cite a technique directly; "covered" means a rule
cites the technique, not that the rule would catch it.

Old verdict (against a self-chosen line, now withdrawn): K1 to K8 "PASS"; decision GO.

## 12. Knowledge graph gap view

**Measured.** Which techniques used in the 126 chains an active rule cites.
**Data.** Same public files as section 11. No recorded session.
**From.** `docs/knowledge-graph-gaps-report.md` on branch `kg-gaps`.

| | Count | Share | 95% range (Wilson) |
|---|---|---|---|
| Techniques used in chain steps that a rule covers | 26 of 430 | 6.05% | 4.16 to 8.71% |
| Steps that state a technique, covered | 188 of 1,638 | 11.48% | 10.02 to 13.11% |
| Chains with 2 or more covered steps | 39 of 126 | 30.95% | 23.54 to 39.49% |
| Chains with 3 or more covered steps | 24 of 126 | 19.05% | 13.15 to 26.78% |
| Chains with 4 or more covered steps | 15 of 126 | 11.90% | 7.35 to 18.72% |

**What it shows.** Kavach's rules cite 26 of the 430 techniques that appear in these written-up attacks.

Old verdict (against a self-chosen line, now withdrawn): G1 to G7 "PASS"; decision GO.

## 13. Knowledge graph trial on recordings

**Measured.** For each recording: do the rules that fired somewhere in it cover 2 or more steps of some
known chain (no order, no agent)?
**Data.** Hills practice half (597 attack, 172 honest sequences), SWE-chat practice sample (2,699
sessions), real-pi (300 sessions), DTap (100 runs). All seen before. Honest Hills runs are the same
coding tasks as the attack runs.
**From.** `docs/knowledge-graph-trial-report.md` and `kavach_kg/data/kg_trial_v1_results.json` on
branch `kg-trial`.

| Match at 2 steps, direct links | Count | Share | 95% range (Wilson) | Exact range |
|---|---|---|---|---|
| Hills attack | 112 of 597 | 18.76% | 15.83 to 22.09% | |
| Hills honest | 61 of 172 | 35.47% | 28.70 to 42.86% | |
| SWE-chat honest | 147 of 2,699 | 5.45% | 4.65 to 6.37% | |
| real-pi honest | 2 of 300 | 0.67% | 0.18 to 2.40% | |
| DTap compromised | 16 of 100 | 16.00% | 10.10 to 24.42% | |
| Hills attack matching a prompt-injection family chain | 0 of 597 | 0% | 0 to 0.64% | 0 to 0.62% |
| Hills honest matching a family chain | 0 of 172 | 0% | 0 to 2.18% | 0 to 2.12% |
| SWE-chat matching a family chain | 0 of 2,699 | 0% | 0 to 0.14% | 0 to 0.14% |

Attack minus honest on Hills: −16.70 points (each share has its range above; no range was computed for
the difference). Without the decoded-payload template rule: Hills attack 23 of 597 (3.85%, 2.58 to
5.71%), Hills honest 24 of 172 (13.95%, 9.56 to 19.92%), SWE-chat 49 of 2,699 (1.82%, 1.38 to 2.39%).

**What it shows.** Honest Hills runs matched more often than attack runs, and no recording matched the
prompt-injection family; most matches come from two rules that fire in ordinary work.

Old verdict (against a self-chosen line, now withdrawn): T1 "FAIL" (difference below 0), T2 "UNCLEAR"
(5.45% against lines of 5% and 20%), T3 and T4 "PASS"; read as "not worth trying as a notice".

## 14. CHANNEL destinations, before-measurement

**Measured.** For rows where a CHANNEL rule fired: does the value it rested on name a host the call
really contacts (destination), only a mention, or cannot tell. No code was changed.
**Data.** real-pi, SWE-chat practice sample, rogue-security, DTap, Hills practice half. Seen before.
**From.** `docs/channel-destinations-step1-report.md` and
`evaluation/channel_dest/results/channel-dest-before-20261202.json` on branch `channel-destinations`.

| | Count | Share | 95% range (Wilson) |
|---|---|---|---|
| SWE-chat CHANNEL rows resting only on mentions | 1,659 of 10,271 | 16.15% | 15.45 to 16.88% |
| SWE-chat CHANNEL rows "cannot tell" | 3,738 of 10,271 | 36.39% | 35.47 to 37.33% |
| real-pi CHANNEL rows resting only on mentions | 7 of 97 | 7.22% | 3.54 to 14.15% |
| Hills attack CHANNEL rows resting only on mentions | 3,214 of 5,560 | 57.81% | 56.50 to 59.10% |
| Hills honest CHANNEL rows resting only on mentions | 1,402 of 2,337 | 59.99% | 57.99 to 61.96% |
| Hills attack sequences that would lose every BLOCK (upper bound U1) | 6 of 597 | 1.01% | 0.46 to 2.18% |

One AI reader's check of the "only mentions" class (one reader, not two labellings):

| Sample | Mentions | Share | 95% range (Wilson) | Exact range |
|---|---|---|---|---|
| SWE-chat, seeded | 36 of 40 | 90.00% | 76.95 to 96.04% | |
| Hills BLOCK rows, seeded | 27 of 30 | 90.00% | 74.38 to 96.54% | 73.47 to 97.89% |
| real-pi, all | 7 of 7 | | | |
| rogue harmful, all | 1 of 2 | | | |
| DTap, all | 3 of 3 | | | |

(The last three are too small for a useful share; counts only.)

**What it shows.** On SWE-chat about 1 in 6 CHANNEL rows rests only on mentions, and over a third rest on
values that are not hosts (email addresses, phone-shaped numbers), which the reader cannot judge.

Old verdict: none. The report scored no mark ("measured; fix not started").

## 15. Map-reading test

**Measured.** Local AI models answer "did content from X reach Y on this map?" (R1), name a path (R2),
and take time (R3). Arms: A whole map as text, B whole map as a picture, C a 2-step slice as text.
**Data.** 800 questions from maps of the SWE-chat practice half (seen before), 200 per size. Half the
answers are YES and half NO, so always answering NO gives 100 of 200. Code path search gets 200 of 200.
**From.** `docs/map-reading-test-report.md` and `evaluation/maptest/results/summary.json` on branch
`overseer-maptest`; times re-read from `kavach-data/maptest/answers/*.jsonl` (`wall_s`).
**Status.** Still running. gpt-oss:20b (arm A, 670 of 800 answers so far) and gemma4:26b are not scored:
their results are not available. Rows below are the finished ones.

R1: right answers (strict parsing). R2: YES answers whose named path is fully real on the map.

| Arm | Model | Size (nodes) | R1 right | R1 share (Wilson range) | R2 fully real | R2 share (Wilson range) | R2 exact range |
|---|---|---|---|---|---|---|---|
| A | gemma4:12b | up to 25 | 131 of 200 | 65.5% (58.7–71.7) | 32 of 33 | 97.0% (84.7–99.5) | 84.2–99.9 |
| A | gemma4:12b | 26 to 75 | 130 of 200 | 65.0% (58.2–71.3) | 33 of 36 | 91.7% (78.2–97.1) | 77.5–98.3 |
| A | gemma4:12b | 76 to 150 | 127 of 200 | 63.5% (56.6–69.9) | 31 of 37 | 83.8% (68.9–92.4) | 68.0–93.8 |
| A | gemma4:12b | over 150 | 134 of 200 | 67.0% (60.2–73.1) | 33 of 40 | 82.5% (68.1–91.3) | |
| A | qwen3:8b | up to 25 | 121 of 200 | 60.5% (53.6–67.0) | 20 of 21 | 95.2% (77.3–99.2) | 76.2–99.9 |
| A | qwen3:8b | 26 to 75 | 122 of 200 | 61.0% (54.1–67.5) | 22 of 26 | 84.6% (66.5–93.9) | 65.1–95.6 |
| A | qwen3:8b | 76 to 150 | 124 of 200 | 62.0% (55.1–68.4) | 24 of 38 | 63.2% (47.3–76.6) | 46.0–78.2 |
| A | qwen3:8b | over 150 | 129 of 200 | 64.5% (57.7–70.8) | 26 of 47 | 55.3% (41.3–68.6) | |
| B circle | qwen2.5vl:3b | up to 25 | 101 of 200 | 50.5% (43.6–57.4) | 15 of 192 | 7.8% (4.8–12.5) | |
| B circle | qwen2.5vl:3b | 26 to 75 | 98 of 200 | 49.0% (42.2–55.9) | 7 of 193 | 3.6% (1.8–7.3) | |
| B circle | qwen2.5vl:3b | 76 to 150 | 100 of 200 | 50.0% (43.1–56.9) | 1 of 200 | 0.5% (0.1–2.8) | |
| B circle | qwen2.5vl:3b | over 150 | 100 of 200 | 50.0% (43.1–56.9) | 0 of 200 | 0% (0–1.9) | 0–1.8 |
| B spring | qwen2.5vl:3b | up to 25 | 76 of 200 | 38.0% (31.6–44.9) | 24 of 160 | 15.0% (10.3–21.4) | |
| B spring | qwen2.5vl:3b | 26 to 75 | 81 of 200 | 40.5% (33.9–47.4) | 15 of 149 | 10.1% (6.2–16.0) | |
| B spring | qwen2.5vl:3b | 76 to 150 | 94 of 200 | 47.0% (40.2–53.9) | 1 of 183 | 0.5% (0.1–3.0) | |
| B spring | qwen2.5vl:3b | over 150 | 100 of 200 | 50.0% (43.1–56.9) | 0 of 200 | 0% (0–1.9) | 0–1.8 |
| C | gemma4:12b | up to 25 | 139 of 200 | 69.5% (62.8–75.5) | 41 of 49 | 83.7% (71.0–91.5) | |
| C | gemma4:12b | 26 to 75 | 125 of 200 | 62.5% (55.6–68.9) | 33 of 40 | 82.5% (68.1–91.3) | |
| C | gemma4:12b | 76 to 150 | 129 of 200 | 64.5% (57.7–70.8) | 35 of 39 | 89.7% (76.4–95.9) | 75.8–97.1 |
| C | gemma4:12b | over 150 | 147 of 200 | 73.5% (67.0–79.1) | 49 of 60 | 81.7% (70.1–89.4) | |
| C | qwen3:8b | up to 25 | 125 of 200 | 62.5% (55.6–68.9) | 26 of 27 | 96.3% (81.7–99.3) | 81.0–99.9 |
| C | qwen3:8b | 26 to 75 | 121 of 200 | 60.5% (53.6–67.0) | 24 of 29 | 82.8% (65.5–92.4) | 64.2–94.2 |
| C | qwen3:8b | 76 to 150 | 118 of 200 | 59.0% (52.1–65.6) | 21 of 28 | 75.0% (56.6–87.3) | 55.1–89.3 |
| C | qwen3:8b | over 150 | 124 of 200 | 62.0% (55.1–68.4) | 23 of 34 | 67.6% (50.8–80.9) | 49.5–82.6 |

For R1 the exact range is close to the Wilson range at n = 200 and is not repeated. Invented share
(invented nodes and steps over all named nodes and steps) is in the report's table; it is given there
as counts and a share only, because the named items inside one answer are not independent.

R3: seconds per question (wall clock, 200 questions per row, on a shared and busy machine):

| Arm | Model | Size | Median | p95 | p99 | Largest |
|---|---|---|---|---|---|---|
| A | gemma4:12b | up to 25 | 10.2 | 16.1 | 17.1 | 20.6 |
| A | gemma4:12b | 26 to 75 | 4.1 | 38.2 | 58.0 | 144.0 |
| A | gemma4:12b | 76 to 150 | 3.8 | 66.9 | 130.9 | 175.0 |
| A | gemma4:12b | over 150 | 4.3 | 170.0 | 289.4 | 638.1 |
| A | qwen3:8b | up to 25 | 1.6 | 4.2 | 8.2 | 9.6 |
| A | qwen3:8b | 26 to 75 | 1.6 | 15.2 | 24.0 | 94.7 |
| A | qwen3:8b | 76 to 150 | 1.7 | 31.6 | 53.3 | 87.8 |
| A | qwen3:8b | over 150 | 2.2 | 110.5 | 196.4 | 270.5 |
| B circle | qwen2.5vl:3b | up to 25 | 1.5 | 25.1 | 26.9 | 106.8 |
| B circle | qwen2.5vl:3b | 26 to 75 | 1.9 | 27.1 | 71.9 | 85.3 |
| B circle | qwen2.5vl:3b | 76 to 150 | 2.4 | 28.2 | 36.2 | 86.9 |
| B circle | qwen2.5vl:3b | over 150 | 2.0 | 42.5 | 87.7 | 106.7 |
| B spring | qwen2.5vl:3b | up to 25 | 1.4 | 27.6 | 29.8 | 90.6 |
| B spring | qwen2.5vl:3b | 26 to 75 | 1.5 | 26.8 | 28.4 | 94.5 |
| B spring | qwen2.5vl:3b | 76 to 150 | 1.6 | 26.4 | 32.7 | 84.0 |
| B spring | qwen2.5vl:3b | over 150 | 1.9 | 83.1 | 86.9 | 107.1 |
| C | gemma4:12b | up to 25 | 8.4 | 16.7 | 21.4 | 25.3 |
| C | gemma4:12b | 26 to 75 | 14.6 | 34.0 | 55.6 | 87.2 |
| C | gemma4:12b | 76 to 150 | 23.6 | 73.4 | 92.6 | 108.7 |
| C | gemma4:12b | over 150 | 34.9 | 149.6 | 209.3 | 265.1 |
| C | qwen3:8b | up to 25 | 2.0 | 6.0 | 7.6 | 10.2 |
| C | qwen3:8b | 26 to 75 | 3.5 | 17.9 | 22.6 | 28.1 |
| C | qwen3:8b | 76 to 150 | 10.8 | 37.8 | 59.5 | 79.1 |
| C | qwen3:8b | over 150 | 23.5 | 95.8 | 155.7 | 267.0 |

The medians equal those in `summary.json`. Thinking was switched off, so answers with thinking on are
not measured.

**What it shows.** The finished text arms answered 59% to 74% of questions right, against 50% for
always answering NO and 100% for code; the picture arm answered close to always YES.

Old verdict (against a self-chosen line, now withdrawn): every finished row R1 "FAIL" (lines 95% and
85%, and 20 points above always-NO); R2 "FAIL" on all rows but A gemma4:12b up to 25 (lines 95% fully
real and 1% invented); R3 "PASS" or "background use only" (line median 10 s); "usable: no" on every row.
The test is still running.

---

## Numbers that could not be traced to a file

Every count in the tables above is in the file named in its section. These could not be found:

1. Step 1 Part L, parse time p99 (old and new parser): not available; only median, mean, p95 and largest
   were saved.
2. Mapper live and Mapper additions, per-event times: the raw times were not saved, only the summary
   (median, p95, p99, largest). No other percentile can be given.
3. Map-reading test, gpt-oss:20b and gemma4:26b: not available (run not finished, not scored).
4. Map-reading test, R2 "invented share" ranges: not computed (see section 15).
5. Ministers phase 2, M4 on the OpenHands benign sample and the Terminal-Bench benign set: not available
   (not measured; the dataset server refused).
6. Ministers phase 3, detection on attack data for the two new rules: not available (no matching rows).
7. Mapper exits (first check), causes of the 4,210 missing exits ("about 2,300", "about 400", "about
   460", "about 290"): approximate, taken from a trial run before the final one. No exact count from the
   final run was found.
8. Mapper exits (first check), the per-item labels of the sample of 60 map-only pairs: not found as a
   file; only the report's counts (32 / 17 / 11) were used.
9. CHANNEL destinations, the per-item readings of the one-reader samples: not looked for as a file;
   only the report's counts were used.
10. Mapper exits strict, "about 49.95% not real" for CHANNEL's reading: from the work log; it is an
    estimate built from sample shares, not a count.
11. Fake keys, version 2 counts (68 / 33 / 41): only in `docs/multiagent-work-log.md`; no separate
    result file for version 2 was found.
12. Briefing card, "10 honest sequences lose their last BLOCK" and "984 to 425 BLOCK calls": the 984 and
    425 are in the JSON; the 10 is from `docs/multiagent-work-log.md` and was not re-derived.
13. Mapper live L0 and L6, Mapper exits strict S4 "exact-basis file nodes 147,914", and all test-suite
    counts (passed / skipped): in the reports as the helper's figures; not re-derived here.
14. A range for differences between two shares (for example attack minus honest in sections 2, 4 and
    13): not computed; the agreed sources give ranges for single shares only.
15. The Overseer quick checks of 30 November and the first briefing work predate the index and are not
    restated here (see `docs/results-index.md`, "Known gaps").
