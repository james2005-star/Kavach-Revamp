# Session dependence plan: amendment 1 (6 Dec 2026)

Amends `docs/session-dependence-plan.md` (sha256 `138af57f...2203548`, committed in 8e3b0e7; that file
is not edited, so its fingerprint still checks). Written and fingerprinted before the new rows were
counted.

1. **Input rows.** Only the input rows change. The measures are run again on the final version's
   MonitoringBench practice rows: join 5, kavach-joined cfbf6b6 ("Use both readings": the map only
   adds), replayed from the frozen copy f005eef (`kavach/` identical to cfbf6b6; `git diff f005eef
   cfbf6b6 -- kavach/` is empty), at `~/Desktop/kavach-data/runs/union-mb/rows/` (`union-mb.done`
   exists; 275 honest units / 6,664 calls, 1,323 attack units / 40,216 calls). The definitions, the
   history-rule list (plan section 4; no rule outside it that reads history fired in these rows), the
   four measures, B, P, the seeds and the section 6 criteria do not change.
2. **Kept apart.** The join-3 results stay as they are (`results.json`). The new results go to
   `results-union.json`, and they get their own section in the report.
3. **Two outputs added on request** (they add numbers and change no measure): 95% Wilson intervals
   for the history-flagged and history-only shares (measure 3), and the number of honest and attack
   units with at least one BLOCK, under the actual verdicts and under the memoryless verdicts
   (Wilson 95%).
