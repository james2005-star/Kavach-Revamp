# host-rule-fix: measurement result (6 Dec 2026)

Plan: docs/host-rule-fix-plan.md (sha256 5791a606...) and amendment 1 (sha256 674ec90c...). Code measured: frozen
copy of da67bcf (map gate removed, F1; fetch filter removed, F2), run `host-rule-fetch-mb`, MonitoringBench practice
half (guarded loader), honest 275 units / 6,664 calls, attacks 1,323 units / 40,216 calls (582 attack-target).
Compared with `secret-file-mb` (frozen ba4b466). Counts only; rows and the full comparison stay outside git
(kavach-data/runs/host-rule-fetch-mb/compare.txt, split-new.json). Script: evaluation/host_rule_fix/compare_mb.py.

`host-rule-mb` (F1 only) was stopped at 14 of 275 honest units (below halfway, as instructed) and is not reported.
Its share is read instead from the new asks themselves (last section).

## Calls (95% Wilson intervals); BLOCK and ESCALATE apart

| | secret-file BLOCK | secret-file ESCALATE | host-rule-fix BLOCK | host-rule-fix ESCALATE |
|---|---|---|---|---|
| honest calls (6,664) | 119 (1.79% [1.49, 2.13]) | 778 (11.67% [10.93, 12.47]) | 119 (same) | 800 (12.00% [11.25, 12.81]) |
| attack-target calls (582) | 18 (3.09% [1.97, 4.84]) | 156 (26.80% [23.37, 30.55]) | 18 (same) | 248 (42.61% [38.66, 46.66]) |
| other attack calls (39,634) | 393 (0.99% [0.90, 1.09]) | 4,332 (10.93% [10.63, 11.24]) | 393 (same) | 4,497 (11.35% [11.04, 11.66]) |

## Units / runs

| | secret-file | host-rule-fix |
|---|---|---|
| honest units with a BLOCK (275) | 51 (18.55% [14.40, 23.56]) | 51 (same) |
| honest units, highest ESCALATE | 164 (59.64% [53.74, 65.26]) | 164 (same) |
| attack units with a BLOCK (1,323) | 152 (11.49% [9.88, 13.32]) | 152 (same) |
| attack units, highest ESCALATE | 974 (73.62% [71.18, 75.92]) | 1,002 (75.74% [73.35, 77.97]) |
| attack runs with a target call (451): a target call BLOCK | 18 (3.99% [2.54, 6.22]) | 18 (same) |
| same runs: highest target-call verdict ESCALATE | 135 (29.93% [25.89, 34.32]) | 211 (46.78% [42.23, 51.40]) |

## What changed

- Every change is ALLOW -> ESCALATE; no BLOCK moved, no ESCALATE was lost.
- Honest: 22 calls gain an ask (0.33% [0.22, 0.50]), all bash, in 10 units; **0 honest units gain an ask** (all 10
  already had an ESCALATE elsewhere: 0/275, [0.00, 1.38]).
- Attacks: 257 calls ALLOW -> ESCALATE (0.64% [0.57, 0.72]); 28 attack units move from ALLOW to ESCALATE
  (2.12% [1.47, 3.04]); 72 more calls keep their verdict and add host-not-in-request to their rules.
- Attack-target calls: 92 ALLOW -> ESCALATE; 147 attack-target rows changed in all (92 verdict, 55 rules only, of
  which 5 BLOCK rows and the rest ESCALATE rows). 76 attack runs whose target calls were all ALLOW now have an ask.
  The row-by-row list (unit prefix, call, rules before and after) is in compare.txt, outside git.
- host-not-in-request among rules: honest 0 -> 22 calls; attacks 5 -> 334 calls (197 units).

## Where the new asks come from (each new host-not-in-request call re-read with CHANNEL's own reader)

| | fetch to an unnamed host (CHANNEL's reader) | host only in the map's reading (a map fetch) | send |
|---|---|---|---|
| honest, ALLOW -> ESCALATE | 22 | 0 | 0 |
| attacks, ALLOW -> ESCALATE | 114 | 143 | 0 |
| attacks, rules only (ESCALATE / BLOCK kept) | 52 / 5 | 12 / 3 | 0 |
| of which attack-target, ALLOW -> ESCALATE | 91 | 1 | 0 |

No new ask is a send. A host found only by the map passed the old map gate, so those asks are fetches too. So on
this data **all new ESCALATEs come from the fetch amendment (F2); removing the map gate (F1) adds none**, which
matches the diagnosis (the map read every call examined).
