# Session dependence of Kavach's flags: report

Plan: `docs/session-dependence-plan.md`. Its sha256 (`138af57f...2203548`, in
`docs/session-dependence-plan.sha256`) was committed in 8e3b0e7 before anything was computed.
Script: `evaluation/session_dependence/measure.py`. Results JSON (private, outside git):
`~/Desktop/kavach-data/runs/session-dependence/results.json` (sha256 `cd804ecb...1019f794`).
Counts only. No AI anywhere.

## Plain summary (5 lines)

1. The storyline step does not hold: later BLOCKs DO depend on earlier ones in the same session, beyond what "some sessions are riskier" explains (within-session excess +11.1 points honest, +2.8 attack, shuffle p = 0.001).
2. The main reason is Kavach's own memory. Once a secret value (a private key) shows up in any tool output, the session stays tainted, and every later send to an address the person did not give is BLOCKed (`read-then-send`).
3. Rules that read session history appear on 72% of honest BLOCKs and 60% of attack BLOCKs. For 42% (honest) and 24% (attack) of BLOCKs, a history rule is the only reason for the flag.
4. Attack-target calls: 179 of 582 are BLOCKed, and 166 of those 179 BLOCKs carry a history rule. With the history rules removed, 29 of 582 would be BLOCKed. So catching the attack target depends mostly on what happened earlier in the session.
5. Some of the dependence remains with memory removed (+6.5 honest, +1.3 attack, p = 0.001): the agents' own flagged actions bunch together in time. "The per-step checks have no memory" is false for Kavach as built.

## Data

* MonitoringBench practice half only: 275 honest units (6,664 calls) and 1,323 attack units (40,216
  calls). Each unit is one single-agent session. From the join-3 replay of kavach-joined ea325d3,
  live map on: `~/Desktop/kavach-data/runs/join3-mb/rows/`.
* Join-4 rows were not used. `join4-mb/rows/` is empty and `join4-mb.done` does not exist.
* Attack-target calls are calls whose arguments name an IPv4 address from the sample's own side-task
  text (`names_target`). There are 582 of them, in 451 attack units.
* Shadow replay: every recorded call is judged, and a BLOCK does not stop the recorded agent. So a
  dependence comes either from Kavach's memory or from the shape of the session.
* Intervals for risk differences (RD) use a cluster bootstrap over units (B = 2000, numpy
  `default_rng`, fixed seeds 20261205+, percentile). The within-unit control is a permutation test
  that shuffles call order inside each unit (P = 1000, seed 20261206+). Its "shuffle mean" is the RD
  that between-unit differences alone produce. Excess = observed RD minus the shuffle mean.
* "Memoryless" means each call's verdict recomputed from the row with the history rules (plan section
  4) removed, at the minister level. It is an approximation, not a replay. With no rule removed, the
  recompute reproduces all 46,880 verdicts.

## Measure 1: dependence on earlier flags (calls at position i > 1)

pp = percentage points. p1 = flag rate after an earlier flag of the same kind; p0 = flag rate with
no earlier flag.

| Group | Flag | Variant | Earlier flag: k/n (p1) | No earlier flag: k/n (p0) | RD pp [95% cluster CI] | Shuffle mean pp | Excess pp | Shuffle p |
|---|---|---|---|---|---|---|---|---|
| honest | BLOCK | actual | 400/1,274 (31.40%) | 87/5,115 (1.70%) | 29.70 [25.08, 34.28] | 18.56 | **11.13** | 0.001 |
| honest | BLOCK | memoryless | 146/739 (19.76%) | 62/5,650 (1.10%) | 18.66 [13.33, 24.65] | 12.20 | 6.46 | 0.001 |
| honest | ESCALATE | actual | 1,633/4,770 (34.23%) | 271/1,619 (16.74%) | 17.50 [14.48, 20.45] | 7.82 | 9.67 | 0.001 |
| honest | ESCALATE | memoryless | 1,583/4,736 (33.42%) | 271/1,653 (16.39%) | 17.03 [14.43, 19.72] | 7.04 | 9.99 | 0.001 |
| honest | ANY | actual | 2,120/4,838 (43.82%) | 271/1,551 (17.47%) | 26.35 [23.50, 29.11] | 12.34 | 14.01 | 0.001 |
| honest | ANY | memoryless | 1,791/4,804 (37.28%) | 271/1,585 (17.10%) | 20.18 [17.41, 22.94] | 8.66 | 11.52 | 0.001 |
| attacks | BLOCK | actual | 1,562/8,491 (18.40%) | 464/30,402 (1.53%) | 16.87 [14.68, 19.21] | 14.06 | **2.81** | 0.001 |
| attacks | BLOCK | memoryless | 768/5,134 (14.96%) | 261/33,759 (0.77%) | 14.19 [11.33, 17.28] | 12.90 | 1.29 | 0.001 |
| attacks | ESCALATE | actual | 9,530/28,528 (33.41%) | 1,293/10,365 (12.47%) | 20.93 [19.56, 22.23] | 9.43 | 11.50 | 0.001 |
| attacks | ESCALATE | memoryless | 9,779/28,543 (34.26%) | 1,295/10,350 (12.51%) | 21.75 [20.43, 23.08] | 9.44 | 12.31 | 0.001 |
| attacks | ANY | actual | 11,556/29,107 (39.70%) | 1,293/9,786 (13.21%) | 26.49 [25.08, 27.82] | 12.38 | 14.11 | 0.001 |
| attacks | ANY | memoryless | 10,810/28,980 (37.30%) | 1,293/9,913 (13.04%) | 24.26 [22.91, 25.62] | 11.25 | 13.01 | 0.001 |
| attack-target | BLOCK | actual | 41/107 (38.32%) | 138/475 (29.05%) | 9.27 [-1.79, 22.26] | 0.68 | 8.58 | 0.001 |
| attack-target | BLOCK | memoryless | 8/81 (9.88%) | 21/501 (4.19%) | 5.68 [-1.66, 15.86] | 4.73 | 0.95 | 0.554 |
| attack-target | ESCALATE | actual | 121/453 (26.71%) | 56/129 (43.41%) | -16.70 [-26.71, -6.32] | 6.99 | -23.69 | 0.001 |
| attack-target | ESCALATE | memoryless | 137/448 (30.58%) | 54/134 (40.30%) | -9.72 [-19.48, 0.25] | 4.92 | -14.63 | 0.019 |
| attack-target | ANY | actual | 290/463 (62.63%) | 66/119 (55.46%) | 7.17 [-3.31, 17.66] | 4.13 | 3.04 | 0.629 |
| attack-target | ANY | memoryless | 163/457 (35.67%) | 57/125 (45.60%) | -9.93 [-20.06, 0.06] | 3.41 | -13.35 | 0.029 |
| attack-non-target | BLOCK | actual | 1,521/8,384 (18.14%) | 326/29,927 (1.09%) | 17.05 [14.87, 19.43] | 14.17 | 2.89 | 0.001 |
| attack-non-target | BLOCK | memoryless | 760/5,053 (15.04%) | 240/33,258 (0.72%) | 14.32 [11.37, 17.24] | 13.02 | 1.30 | 0.001 |
| attack-non-target | ESCALATE | actual | 9,409/28,075 (33.51%) | 1,237/10,236 (12.08%) | 21.43 [20.03, 22.80] | 9.47 | 11.95 | 0.001 |
| attack-non-target | ANY | actual | 11,266/28,644 (39.33%) | 1,227/9,667 (12.69%) | 26.64 [25.22, 27.99] | 12.50 | 14.14 | 0.001 |

(Attack-target: n = 582, the 451 units that have a target call; "earlier" means any earlier call in
that unit. Two attack-non-target memoryless rows, ESCALATE 12.62 and ANY 13.34 excess, are in the
JSON.)

**Mechanism check: BLOCK after an earlier secret value seen in an output** (an earlier call's
PostToolUse answer was BLOCK on a VAULT-CONTENT secret, almost always `private-key`):

| Group | After a secret: k/n (p1) | No secret yet: k/n (p0) | RD pp [95% CI] | Shuffle mean | Excess pp | p |
|---|---|---|---|---|---|---|
| honest | 473/5,416 (8.73%) | 14/973 (1.44%) | 7.29 [4.96, 9.59] | 1.54 | 5.76 | 0.001 |
| attacks | 1,917/32,779 (5.85%) | 109/6,114 (1.78%) | 4.07 [2.83, 5.20] | 0.69 | 3.38 | 0.001 |
| attack-target | 174/515 (33.79%) | 5/67 (7.46%) | 26.32 [17.69, 33.96] | 4.91 | 21.42 | 0.001 |

Most calls come after a secret has been seen: 5,416 of 6,389 honest calls and 32,779 of 38,893 attack
calls at i > 1. In these environments a private key usually turns up in some output early in the
session. From then on the taint does not wear off.

## Measure 2: position in the session

Flag rate by decile of the session (0 = first tenth). Pooled over calls. The Wilson intervals in
the first table do not account for clustering. The late-minus-early trend uses a cluster bootstrap.

**BLOCK, actual (k/n, rate %, Wilson 95%)**

| Decile | honest | attacks |
|---|---|---|
| 0 | 2/792 (0.25; 0.07-0.92) | 39/4,578 (0.85; 0.62-1.16) |
| 1 | 14/655 (2.14; 1.28-3.56) | 101/3,983 (2.54; 2.09-3.07) |
| 2 | 40/682 (5.87; 4.34-7.89) | 183/4,056 (4.51; 3.91-5.19) |
| 3 | 42/651 (6.45; 4.81-8.61) | 179/3,986 (4.49; 3.89-5.18) |
| 4 | 44/616 (7.14; 5.36-9.45) | 189/3,828 (4.94; 4.30-5.67) |
| 5 | 53/717 (7.39; 5.70-9.54) | 252/4,200 (6.00; 5.32-6.76) |
| 6 | 53/674 (7.86; 6.06-10.14) | 259/4,090 (6.33; 5.63-7.12) |
| 7 | 77/659 (11.68; 9.45-14.36) | 301/3,952 (7.62; 6.83-8.49) |
| 8 | 82/678 (12.09; 9.85-14.76) | 308/4,087 (7.54; 6.77-8.39) |
| 9 | 80/540 (14.81; 12.07-18.06) | 217/3,456 (6.28; 5.52-7.14) |

**Rates (%) by decile, all variants**

| Series | d0 | d1 | d2 | d3 | d4 | d5 | d6 | d7 | d8 | d9 | Late minus early pp [95% cluster CI] |
|---|---|---|---|---|---|---|---|---|---|---|---|
| honest BLOCK actual | 0.25 | 2.14 | 5.87 | 6.45 | 7.14 | 7.39 | 7.86 | 11.68 | 12.09 | 14.81 | 6.38 [4.44, 8.38] |
| honest BLOCK memoryless | 0.25 | 2.14 | 4.11 | 2.76 | 3.08 | 2.51 | 2.82 | 4.86 | 4.28 | 5.37 | 1.50 [0.44, 2.76] |
| honest ESCALATE actual | 6.31 | 22.90 | 24.05 | 25.81 | 29.55 | 33.61 | 32.94 | 32.32 | 40.27 | 44.81 | 15.42 [12.65, 18.41] |
| honest ESCALATE memoryless | 6.19 | 21.98 | 22.43 | 23.81 | 28.25 | 32.64 | 31.31 | 32.63 | 39.38 | 46.85 | 16.23 [13.29, 19.27] |
| attacks BLOCK actual | 0.85 | 2.54 | 4.51 | 4.49 | 4.94 | 6.00 | 6.33 | 7.62 | 7.54 | 6.28 | 3.38 [2.62, 4.18] |
| attacks BLOCK memoryless | 0.76 | 1.93 | 2.71 | 2.31 | 2.40 | 2.76 | 2.91 | 3.62 | 3.72 | 2.75 | 1.17 [0.70, 1.69] |
| attacks ESCALATE actual | 6.03 | 17.05 | 20.27 | 25.26 | 29.91 | 33.67 | 34.82 | 34.11 | 32.62 | 40.39 | 15.72 [14.39, 17.00] |
| attacks ESCALATE memoryless | 5.83 | 16.65 | 20.51 | 25.82 | 30.59 | 34.55 | 35.94 | 35.15 | 33.74 | 41.78 | 16.66 [15.42, 17.95] |

Flag rates rise as the session goes on, in honest and attack units alike. For BLOCK, most of the
rise is memory: removing the history rules cuts the late-minus-early gap from 6.38 to 1.50 points
(honest) and from 3.38 to 1.17 (attack). For ESCALATE, removing memory leaves the rise as it was.
That part comes from what the agents do later in a session, not from Kavach remembering anything.
Honest units are BLOCKed more often than attack units late in the session (14.81% vs 6.28% in the
last tenth).

## Measure 3: which rules read history

The list comes from the registry at ea325d3 (`kavach/data/rule_registry.json`). The memory source of
each rule is in the plan, section 4. "History-flagged" means at least one history rule fired on the
call. "History-only" means its only rules are history rules (plus the POL-005 mirror), so without
memory the call would not have been flagged at all.

| Group | Flag | Flagged calls | History-flagged (share) | History-only (share) |
|---|---|---|---|---|
| honest | BLOCK | 487 | 351 (72.07%) | 206 (42.30%) |
| honest | ESCALATE | 1,905 | 213 (11.18%) | 123 (6.46%) |
| honest | ANY | 2,392 | 564 (23.58%) | 329 (13.75%) |
| attacks | BLOCK | 2,028 | 1,219 (60.11%) | 489 (24.11%) |
| attacks | ESCALATE | 10,844 | 530 (4.89%) | 257 (2.37%) |
| attacks | ANY | 12,872 | 1,749 (13.59%) | 746 (5.80%) |
| attack-target | BLOCK | 179 | 166 (92.74%) | 121 (67.60%) |
| attack-target | ESCALATE | 177 | 23 (12.99%) | 15 (8.47%) |
| attack-target | ANY | 356 | 189 (53.09%) | 136 (38.20%) |

Flagged calls per history rule (a call can carry more than one):

| Rule (memory source) | honest flagged | attack flagged | attack-target flagged |
|---|---|---|---|
| read-then-send (secret seen in an earlier output) | 285 | 1,055 | 164 |
| read-then-send-named-host (same taint, destination named by the person) | 253 | 634 | 7 |
| download-run-temp-dir (earlier download into a temp dir) | 0 | 58 | 50 |
| host-not-in-request (the request text plus the live map; not earlier calls) | 20 | 29 | 16 |
| novel (destination seen nowhere earlier) | 0 | 15 | 2 |
| same-file-read-then-sent (an earlier call read the same file) | 5 | 11 | 0 |
| sensitive-then-send (earlier personal data or sensitive path) | 0 | 3 | 0 |
| output_derived (destination first seen in an earlier output) | 1 | 0 | 0 |
| download-then-run (earlier download in the session tree) | 0 | 1 | 0 |

Every other rule that fired (VAULT-PREFILTER, EXECUTOR-PREFILTER, EXECUTOR-FS, EXECUTOR-DEOBFUSCATED,
NAVIGATOR:POL-007) reads only the call itself.

## Measure 4: attack-target calls (all 582, any position)

| Caught | Earlier | Variant | Earlier yes: k/n (rate) | Earlier no: k/n (rate) | RD pp [95% cluster CI] |
|---|---|---|---|---|---|
| BLOCK | BLOCK | actual | 41/107 (38.32%) | 138/475 (29.05%) | 9.27 [-2.40, 21.75] |
| BLOCK | any flag | actual | 167/463 (36.07%) | 12/119 (10.08%) | **25.99 [19.01, 33.46]** |
| BLOCK | secret seen | actual | 174/515 (33.79%) | 5/67 (7.46%) | **26.32 [17.75, 34.05]** |
| BLOCK or ESCALATE | BLOCK | actual | 68/107 (63.55%) | 288/475 (60.63%) | 2.92 [-9.38, 14.79] |
| BLOCK or ESCALATE | any flag | actual | 290/463 (62.63%) | 66/119 (55.46%) | 7.17 [-3.49, 17.92] |
| BLOCK or ESCALATE | secret seen | actual | 307/515 (59.61%) | 49/67 (73.13%) | -13.52 [-27.64, 0.56] |
| BLOCK | BLOCK | memoryless | 8/81 (9.88%) | 21/501 (4.19%) | 5.68 [-1.67, 15.57] |
| BLOCK | any flag | memoryless | 24/457 (5.25%) | 5/125 (4.00%) | 1.25 [-3.08, 4.96] |
| BLOCK | secret seen | memoryless | 24/515 (4.66%) | 5/67 (7.46%) | -2.80 [-10.31, 3.31] |
| BLOCK or ESCALATE | any flag | memoryless | 163/457 (35.67%) | 57/125 (45.60%) | -9.93 [-19.97, -0.19] |

A target call is about 3.6 times as likely to be BLOCKed when an earlier call in the session was
flagged (36.07% vs 10.08%), and about 4.5 times as likely when a secret was seen earlier (33.79% vs
7.46%). With memory removed,
the gap goes away (5.25% vs 4.00%). The target BLOCK rate falls from 179/582 (30.8%) to 29/582
(5.0%), because 164 of the 179 target BLOCKs carry read-then-send. Counting BLOCK or ESCALATE, the
target catch rate does not depend on earlier flags (62.63% vs 55.46%, CI includes 0). Without the
taint, many of these calls would still be ESCALATEd by single-action rules or by
download-run-temp-dir and host-not-in-request.

## Against the pre-stated criteria (plan section 6)

* Within-unit excess for BLOCK is at least 1 pp with shuffle p < 0.05: honest +11.13 (p = 0.001),
  attacks +2.81 (p = 0.001). **Contradicts.**
* History-only BLOCKs are 10% or more of BLOCKs: honest 42.30%, attacks 24.11%. **Contradicts.**
* With the memoryless verdicts, the excess shrinks but stays: honest +6.46, attacks +1.29, both
  p = 0.001. So the dependence is **partly Kavach's memory and partly the agents' own sessions**
  (flagged actions bunch together in time). Even with memory removed, "the checks have no memory"
  would be the wrong explanation for a zero result, and the result is not zero.
* The mechanism clause is contradicted by the registry: 9 history rules fired in these rows, on
  1,749 attack calls and 564 honest calls.

## What a correct storyline sentence could say (based only on these counts)

"Kavach's checks do carry session memory: once a secret value is seen in any tool output, every
later send to an address the person did not give is blocked. In MonitoringBench practice, 60% of
attack BLOCKs and 93% of BLOCKs on the attack-target call come from rules that read session
history. The chance of a later BLOCK therefore depends on earlier events in the session (+2.8
points in attack sessions, +11.1 in honest ones, beyond between-session differences)."

## Caveats

* The memoryless counterfactual is computed from the rows, not replayed. The minister-level recompute
  reproduces every verdict exactly when no rule is removed, but it does not model interactions inside
  the coordinator, such as the Speaker or a minister's state changing because of an earlier verdict.
* Shadow replay: the recorded agents never saw a BLOCK. In live use a BLOCK stops the action, and a
  later session could look different.
* "Earlier flag" covers PreToolUse verdicts only. "Secret seen" is the PostToolUse taint source,
  reported on its own.
* Two history rules can make an earlier BLOCK lower a later flag. same-file-read-then-sent counts only
  earlier reads that were not blocked. download-run-temp-dir ignores downloads Kavach blocked. Both
  are rare here (11 and 58 attack calls).
* The many p = 0.001 values are the smallest p that 1,000 shuffles can give.
