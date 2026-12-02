# Mapper additions: report

Marks: `docs/mapper-additions-prereg.md` on branch `multiagent-groundwork` (written and fingerprinted before
this work; sha256 `8084acde…8d1a`, checked before the start). The marks file is not changed here.

Branch `mapper-additions` from tag `mapper-live-accepted` (7288c16). All numbers are counts; no session
content is in this file. Private outputs: `kavach-data/agentmap-runs/mapper-additions/` (outside git).

## What was built (commit e7b0867)

Information only: no minister reads the map and no verdict path changed. The only change outside
`kavach/lineage/` is in the existing wiring: `Coordinator.evaluate` now also hands the live map the verdict
and the workspace side it had already worked out.

| Addition | Shape | Where the design proposed something else |
|---|---|---|
| 1. Event feed | `LiveMap.feed`: one record per finished call (its own drawing, its additions to the per-path lists, status ok / failed / blocked / no-result, the workspace side), plus records for agents, notes and stops; numbered `n` in arrival order. `LiveMap.from_feed` rebuilds the map from the records alone. At most 20,000 records are kept (our choice: the edge limit's number); older ones are dropped and counted | The design's record (event number, agent, time, the edges of the call, failed or not) is kept and widened so the feed alone rebuilds the map (mark A2) |
| 2. Direction | edge field `direction` on `sent` / `fetched` edges: `sent` (the reader knows a send), `fetched` (known retrieval only: a download program without a sending option, a copy from a remote, a web-fetch tool, a web search), `unknown` (every other contact). An edge whose calls disagree is `unknown`. The edge kinds are not changed | `git` other than `push` stays `unknown`: no new program list was added |
| 3. Blocked calls | a call Kavach blocked is drawn at once, its edges marked `blocked`; nothing it would have read, written or staged is kept for the passes that link calls (flows, same content, staged values) | none |
| 4. Parents of sub-agents | a parent is recorded only where a log or an event states it (a spawn call of any agent, including a sub-agent; a session start that names its parent). The live service no longer assumes "main" for an agent first seen through its own call: it is "cannot tell" | none |
| 5. Workspace side | file-node field `side`: Kavach's own `actionkind.side_of` for the path against the working directory reported for each call naming it, summarised with Kavach's own summary (so `mixed` appears when calls disagree). Each feed record carries the call's side from Kavach's normaliser and action-kind reading (in the service: the value the coordinator already computed) | none |
| 6. Staged values | a host written as a whole value (whole string literal, Python read through its syntax tree; `NAME=value` with a whole URL) into a file (write tools, the new text of an edit, `cat`/`tee` here-documents) or a shell variable (`NAME=value`, `export`, `unset`). Drawn with basis `staged`: `staged-in` host -> carrier (file node, or a new `variable` node per agent's shell), `uses-staged` host -> agent for a later call that runs or reads the file or names the variable; `NAME=value cmd` links that one command. At most 16 hosts per carrier | Variables are kept per agent (another agent's shell does not see them). Only URLs are read as staged values: a bare host name cannot be told from a file name by its shape |

## Marks

### A4. Blocked calls are marked: PASS
Real-pi s1/s2/s3 (the same seeds and exclusions as `evaluation/step1/measure.sh`), replayed in one process
with the switch on by `evaluation/lineage/additions_pi.py`, so each session's map could be read back
(run `a4-a`): 300 sessions, 7,104 calls; **8 BLOCK verdicts, 8 calls marked blocked on the map** (8 feed
records with status `blocked`); 0 map errors, 0 incomplete maps, 0 feed records dropped. The rows of that run
also match the accepted rows (0 changed verdicts, 0 changed rule lists, all three parts). Unit tests
`test_a_blocked_call_is_marked_and_did_not_happen` (a blocked write is drawn `blocked`, and a later read of
the file by another agent gives no flow and no staged link) and
`test_the_service_marks_exactly_the_calls_it_blocked`.

### A9. Kavach's decisions do not change: PASS
Run `a9-a` (`evaluation/lineage/live_l5.sh`, the standard parallel replay), compared row by row with the
accepted rows (tag `step1-L-accepted`) by `evaluation/step1/compare_rows.py`:

| Switch | Calls (s1 + s2 + s3) | Changed verdicts | Changed rule lists |
|---|---|---|---|
| off | 2,318 + 2,119 + 2,667 = 7,104 | **0** | 0 |
| on  | 2,318 + 2,119 + 2,667 = 7,104 | **0** | 0 |

### A5. Nested sub-agents (reported)
Accepted run (`mapper-live/offline-d`), before: 19,905 sub-agents; 19,882 with a recorded parent (all the
main agent; 0 started by another sub-agent); 23 "cannot tell".
After: see the A0 run below. In this data no sub-agent's own trace holds a spawn call whose child is
known, so no nested link can be drawn from these logs; the mechanism is covered by unit tests
(`test_a_sub_agent_started_by_a_sub_agent_has_that_parent`, offline and live;
`test_the_service_records_a_stated_parent_and_never_assumes_one`).

### A1. Live still equals offline: PASS
Run `replay-a` (`evaluation/lineage/live_replay.py`, 9,901 sessions, 2,369,001 events): **9,901 of 9,901
(100.0%)** live maps equal the offline map after the last event, new fields included (sides, directions,
staged nodes and edges); 0 differences, 0 crashes. Seeded 500-session sample: **2,266 of 2,266** cut points
agree (the same 500 sessions and cut points as mark L2; 52 of them are too short to give 5 cut points).

### A2. The event feed is complete and ordered: PASS
Same run. For every session the feed was written out as JSON text, read back, and a fresh map was built
from the records alone (`LiveMap.from_feed`): **9,901 of 9,901** rebuilt maps equal the live map (nodes,
edges, incomplete flag). **9,901 of 9,901** feeds are in arrival order (record numbers consecutive, event
numbers never going back). 1,207,030 records in all; 0 sessions dropped a record (limit 20,000 per session).

### A6. Workspace side agrees with Kavach's own reading: PASS
Same run. For each of the **1,158,273** calls, the side on the map's feed record was compared with
Kavach's normaliser and action-kind reading worked out again by the replay tool from the recorded call
(`live_replay.kavach_side`, written apart from the map's helper): **1,158,273 equal (100%)**. Sides:
inside 452,868; outside 268,589; mixed 121,162; none 293,645 (the call names no path); unknown 22,009.
Limit, said plainly: both sides call the same Kavach functions, so this checks that the map hands them the
right call, arguments and working directory; it cannot find a fault inside Kavach's own reading. In the
service the map takes the value the coordinator already computed for the decision.

### A8. Speed and size: PASS
Time inside the live Mapper per event, all 2,369,001 events (`replay-a`, 6 processes, run beside the A0
drawing): **median 0.092 ms, 95th percentile 0.619 ms** (line: 1 ms and 5 ms); 99th percentile 2.128 ms;
slowest single event 1,800 ms. This is the whole time per event, so the added time is at most this; against
the accepted live Mapper (mark L3: 0.014 ms and 0.419 ms) the additions add about 0.08 ms at the median
and 0.20 ms at the 95th percentile. Size: at the real limit (5,000 nodes / 20,000 edges) no session reaches
it; largest map 1,235 nodes and 2,041 edges; 0 over the limit. Stress check with the limit lowered to 50 /
100 (run `stress-a`): 2,403 sessions capped, **2,403 marked incomplete, 0 over the limit, 2,403 repeat**.

Other marks: filled in as the runs finish.
