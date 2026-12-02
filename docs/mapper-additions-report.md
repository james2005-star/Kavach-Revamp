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
After (run `offline-a0`): the same, 19,882 of 19,905 with a recorded parent, 0 started by another
sub-agent, 23 "cannot tell" (none guessed). Spawn links 93.07% (line: 93.07% or higher). In this data no
sub-agent's own trace holds a spawn call whose child is known, so no nested link can be drawn from these
logs. The one change that matters is in the live service: an agent first seen through its own call is no
longer given "main" as its parent. The mechanism is covered by unit tests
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

### A0. Nothing existing changes: PASS
Run `offline-a0` (the offline drawer, `quality.py --draw json`, at commit e7b0867), all 9,901 sessions,
compared with the accepted run (`mapper-live/offline-d`, the run behind tag `mapper-live-accepted`) by
`evaluation/lineage/strip_additions.py`, which removes only what the additions add and re-counts:
**9,901 of 9,901 byte-identical after the strip**; 0 different; 0 missing. (Without the strip 1,284 are
identical: the sessions with no file node and no host edge.) The same run: 0 crashes, 9,901 deterministic,
file nodes 248,614, spawn links 93.07%, junk-shaped file nodes 3,759 — all as accepted.

### A3. Direction is right when it is given: PROVISIONAL (first labelling only)
Population (run `offline-a0`, `evaluation/lineage/direction_samples.py`): 6,252 host edges; direction
`fetched` 4,174, `sent` 727, `unknown` 1,351. **Share marked unknown: 21.61%** of all host edges; 23.87%
(1,351 of 5,660) leaving out the 592 edges to the web-search pseudo-host, which names no host. Seeded sample
(seed `mapper-additions-2026-12-02`) of 200 edges from the 4,309 marked sent or fetched (pseudo-host left
out): 166 fetched, 34 sent.

First labelling (mine, from the recorded call, the map's direction and the edge kind hidden; answers in a
separate file opened only for scoring): **178 of 200 right = 89.0%** (95% range 83.91% to 92.62%); 0
"cannot tell". This is in the UNCLEAR band (85% to under 95%). Where the label and the map differ:

| Map | Label | Items | Why |
|---|---|---|---|
| sent | other | 16 | an ssh login with a remote command: the reader draws it `sent` ("what is typed or run there leaves this machine"); by the mark's rule it neither uploads content nor only retrieves |
| fetched | sent / other | 3 / 1 | one call both retrieves from the host (a GET, drawn as a `fetched` edge) and posts to it (drawn as a separate `sent` edge); the sampled edge was the fetched one, and the label judged the whole call |
| sent | fetched | 2 | `curl -X POST` with no body: the reader counts the method as sending; nothing is posted |

The second labelling package is ready (rule copied from the marks, 200 items without labels or answers, an
empty sheet): `kavach-data/agentmap-runs/mapper-additions/second-labelling/`. A3 stays provisional until it
is filled; the mark also needs the two labellings to agree on 90% or more. Nothing was changed after these
labels were seen: the ssh reading and the edge-per-direction drawing are what they were when sampled.

### A7. Staged values (reported, with tests)
Run `offline-a0`, all 9,901 sessions (`evaluation/lineage/additions_counts.py`):
- **5,024 staged values** ((carrier, host) pairs) in 1,435 sessions: 4,925 in files, 99 in shell variables
  (98 variable nodes).
- **2,251 of them later used** (a later call linked by `uses-staged`; 3,041 such links); the other 2,773 are
  "staged, use not visible". 91 links for `NAME=value cmd`.
- **5 files hit the limit of 16** staged hosts (0 variables).
Unit tests (`tests/test_map_additions.py`): whole values staged and mentions not
(`test_whole_value_hosts_are_staged_and_mentions_are_not`); a later run, read or variable use linked
(`test_a_later_use_of_a_staged_file_or_variable_is_linked`); nothing linked before the write, after a
delete, or when the program reads the file by itself (`test_nothing_is_linked_when_the_use_is_not_after_or_not_visible`);
variables per agent, files shared (`test_a_variable_belongs_to_one_agents_shell_and_a_file_to_everyone`);
the limit (`test_at_most_16_staged_hosts_are_kept_per_file`); an edit adds and removes none.
Said plainly: "use" includes reading the file (rule U2 of the design), so a `Read` of a settings file that
names a URL is linked although reading is not contacting; CHANNEL decides what a use means.

### A10. Tests and method: PASS
- Lineage tests (`test_agentmap`, `test_live_map`, `test_map_additions`, `test_shell_*`): **286 passed**
  (269 before, 17 new).
- Full suite: **1,583 passed, 1 skipped, 0 failed**.
- Token-shape scan (`scan_token_shapes.py range mapper-live-accepted..HEAD`): **0 hits** (194 rules).
- Under `kavach/` only `lineage/` (agentmap, live, shellparse) and 3 lines of the existing wiring in
  `coordinator.py` changed. Each addition is a general rule with unit tests; the tests use example hosts
  only; no dataset strings.

## Decision

| Mark | Result |
|---|---|
| A0 | PASS (9,901 / 9,901) |
| A1 | PASS (9,901 / 9,901; 2,266 / 2,266 cut points) |
| A2 | PASS (9,901 / 9,901 rebuilt and ordered) |
| A3 | provisional UNCLEAR (89.0%, one labelling; agreement not yet known) |
| A4 | PASS (8 marked = 8 BLOCK) |
| A5 | reported (19,882 / 19,905 with a parent, 0 nested, 23 cannot tell; spawn links 93.07%) |
| A6 | PASS (1,158,273 / 1,158,273) |
| A7 | reported (5,024 staged, 2,251 used, 5 files at the limit) |
| A8 | PASS (median 0.092 ms, p95 0.619 ms; limit holds) |
| A9 | PASS (0 / 0 off, 0 / 0 on) |
| A10 | PASS |

**GO, provisional on A3.** The marks give GO when A3 is PASS or UNCLEAR. With one labelling A3 is UNCLEAR
(89.0%). If the second labelling agrees on under 90% of items, or the agreed share right falls under 85%, A3
is FAIL and the decision becomes STOP.

Private run folders (`kavach-data/agentmap-runs/mapper-additions/`): `offline-a0` (A0, A5, A7, A3
population), `replay-a` (A1, A2, A6, A8), `stress-a` (A8 size), `a4-a` (A4), `a9-a` (A9), `a3-sample.json`,
`a3-answers_PRIVATE.json`, `a3-labels_first_PRIVATE.json`, `a3-score-first.json`, `second-labelling/`.
