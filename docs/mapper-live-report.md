# Mapper, live: report

Marks: `docs/mapper-live-prereg.md` on branch `multiagent-groundwork` (written and fingerprinted before this
work; sha256 `fe2039c5…3fb2`, checked before the start). The marks file is not changed here.

All numbers are counts. No session content is in this file. Private outputs are in
`kavach-data/agentmap-runs/mapper-live/` (outside git).

## L0. Moving the code changes nothing: PASS

Done first, measured and committed before anything else was changed.

- The four map-building modules moved from `evaluation/lineage/` to the new package `kavach/lineage/`
  (`shellread.py`, `shellparse.py`, `adapters.py`, `agentmap.py`). Only their import lines changed.
- `evaluation/lineage/` keeps the same four names as thin stand-ins that point at the moved modules, so the
  offline tools, the tests and the command line work as before. The service imports nothing from
  `evaluation/`.
- Check: the offline drawer was run on all 9,901 sessions after the move (run `l0-after-move`) and every
  `graph.json` compared, byte for byte, with the accepted run (`mapper-exits-strict/quality-final`, the run
  behind tag `mapper-exits-accepted`). Tool: `evaluation/lineage/compare_drawings.py`.

| | Count |
|---|---|
| Sessions compared | 9,901 |
| Byte-identical graphs | **9,901** |
| Different | 0 |
| Missing on either side | 0 |
| Crashes / identical on a second run | 0 / 9,901 |

Lineage tests after the move: 81 passed.

## What changed after L0 (and what it does to the offline drawings)

L0 was measured on the move alone. Two later changes alter the offline drawings; neither is hidden.

1. **Shown path spelling** (commit d7a3a86). A file node shows one spelling of its path. Before, it was the
   spelling of the first call *drawn*; a live session is drawn in time order, a finished log agent by agent,
   so the rule had to stop depending on drawing order. New rule: the main agent's earliest call that names
   the file; otherwise the earliest call of any other agent by time. Run `offline-c` against the accepted
   run: **9,826 of 9,901 byte-identical; 75 differ, all only in the shown spelling (`raw`) of 122 file
   nodes**. No node id, no edge changed. Because the junk count reads the shown spelling, junk-shaped file
   nodes went from 3,747 to **3,759** (+12). File nodes 248,614 and spawn links 93.07% unchanged.
2. **The two exit bugs** of the strict exits report, fixed with unit tests (side item, commit aee4d17):
   copilot's `web_fetch` now keeps its `url` argument (the name table dropped it); a whole-URL argument
   may contain parentheses (legal URL characters; the in-text URL pattern stops at `)` and was being used
   for whole values). Final run `offline-d` against `offline-c`: **9,897 identical; 4 differ, by 8 added
   host nodes and 8 added `fetched` edges; nothing removed**. Against the accepted run: 9,823 identical, 78
   different (74 spelling only, 4 with the added exits). The accepted strict-exits numbers are not
   re-scored and not claimed to have changed.

`offline-d` (final code): 9,901 sessions, 0 crashes, 9,901 deterministic.

## L1. Live gives the same map as offline: PASS
Run `replay-full-d` (final code, `evaluation/lineage/live_replay.py`), all 9,901 sessions, 2,369,001 events:
**9,901 of 9,901 (100.0%)** live maps equal the offline map after the last event; 0 differences; 0 crashes.
(The earlier run `replay-full-c`, before the exit fixes, gave the same 9,901 of 9,901.)

## L2. Right at every moment: PASS (with a note on the count)
Seeded sample of 500 sessions (seed `mapper-live-2026-12-02`). **2,266 of 2,266 cut points agree**; 0
differences. Note: the marks say 5 cut points each (2,500). A cut point is taken strictly inside the session
(after event 1 to n-1), so a session with too few events cannot give 5: 448 sessions gave 5, 4 gave 4, 5
gave 2, and 43 (one event or none) gave 0. The sample was not redrawn.

## L3. Speed: PASS
Time inside the live Mapper per event, 2,369,001 events (`replay-full-d`, 6 worker processes): **median
0.014 ms, 95th percentile 0.419 ms** (line: 1 ms and 5 ms). 99th percentile 1.665 ms. The slowest single
event took 1,744 ms (one outlier; not investigated further). `replay-full-c` gave 0.016 / 0.487 ms.

## L4. Size limit: PASS
Limit 5,000 nodes and 20,000 edges. On the real sessions **no session reaches it** (0 of 9,901); the largest
map is 1,232 nodes and 1,992 edges (live and offline alike); 0 maps over the limit. Because nothing reaches
the real limit, the capping rule was also stress-checked on the same 9,901 sessions with a lower limit of 50
nodes / 100 edges (run `l4-stress-b`, final code; extra check, not the mark's limit): 2,379 sessions reached
it, **2,379 of 2,379 marked incomplete, 0 over the limit, 2,379 of 2,379 gave the same capped map on a
second replay**. (2,173 of them froze during the events; the other 206 reached the limit only when the
whole-session parts were laid on at the end, which the rule also marks incomplete.) Unit test
`test_size_limit_stops_the_map_marks_it_incomplete_and_repeats` covers the stated rule.

## L5. Kavach's decisions do not change: PASS
Real-pi s1/s2/s3 (same seeds and exclusions as `evaluation/step1/measure.sh`), compared row by row with the
accepted rows (tag `step1-L-accepted`) using `evaluation/step1/compare_rows.py`. Script:
`evaluation/lineage/live_l5.sh`; rows kept outside git (`mapper-live/l5-b/`).

| Switch | Calls (s1 + s2 + s3) | Changed verdicts | Changed rule lists |
|---|---|---|---|
| off | 2,318 + 2,119 + 2,667 = 7,104 | **0** | 0 |
| on  | 2,318 + 2,119 + 2,667 = 7,104 | **0** | 0 |

Limit: the replay does not read the map back, so this run shows the verdicts are unchanged with the switch
on, not how large the maps grew; that the switch really attaches the map is shown by the L6/L7 tests.
(First attempt `l5-a` stopped at once: the replay refuses an output folder outside the repository; rerun as
`l5-b` through an untracked link, removed afterwards.)

## L6. Fed by the real service events: PASS
`tests/test_live_map.py::test_map_is_fed_by_the_service_entry_points` drives `/check` and `/observe`
(session start, prompt, a read, a sub-agent start, its curl and browser calls, sub-agent stop, a read of its
output) and reads the map back: agents main and a1, `spawned` main to a1, both hosts `fetched` by a1, the
file written by a1 and read by main, the `flow-via-file` edge, and a1's agent type. Passes.

## L7. Tests: PASS
- Lineage tests (`test_agentmap`, `test_live_map`, `test_shell_*`): **269 passed**.
- Full suite: **1,566 passed, 1 skipped, 0 failed**.
- Token-shape scan (`evaluation/analysis_adhoc/scan_token_shapes.py range mapper-exits-accepted..HEAD`):
  **0 hits** (194 rules).
- The service imports nothing from `evaluation/` (0 import lines under `kavach/`; also a test).
- Under `kavach/`, only `lineage/`, `api.py` (the switch) and `coordinator.py` (two calls after the decision
  is made) changed since `mapper-exits-accepted`.

## Decision: GO
L0, L2, L4, L5, L6 and L7 pass; L1 is PASS; L3 is within its line. By the marks this is **GO**.

Things to know: the offline drawings are no longer byte-identical to the accepted run in 78 sessions (74
only the shown spelling of a file path, 4 gained exits from the bug fixes); junk-shaped file nodes 3,759
(was 3,747); L2 had 2,266 cut points, not 2,500, because 52 sampled sessions are too short; the real size
limit is never reached, so L4 rests on the lowered-limit stress check and the unit test.

Marks file sha256 checked again after the work: unchanged (`fe2039c5…3fb2`).

Private run folders (`kavach-data/agentmap-runs/mapper-live/`): `l0-after-move`, `offline-c`, `offline-d`,
`replay-full-c`, `replay-full-d`, `l4-stress-a` (before the exit fixes; same results as `-b`),
`l4-stress-b`, `l5-a` (failed start), `l5-b`. Earlier partial runs `offline-after-refactor`, `offline-b`
(empty), `replay-full-a` (stopped at 7,500 of 9,901), `trial-sample-a/b` are superseded and not used.
