# Mapper, live. Marks written BEFORE the work (2026-12-02)

User decision (chat, 2026-12-02): "Yes, start it": make the map live.

## What changes
Today the Mapper draws a session after it is over (`evaluation/lineage/`, accepted at tag
`mapper-exits-accepted`). Kavach needs the map to grow action by action while agents work.

1. The map-building code moves, with unchanged behaviour, into a package the Kavach service can use
   (the service must not import from `evaluation/`). The offline drawer keeps working through it.
2. A **live Mapper**: it receives the same events the service already receives (the action about to
   run, what came back, the user's prompt, which agent started which) and adds to the map one event at
   a time.
3. A size limit, so a very long session cannot grow the map without bound.
4. One switch, `KAVACH_LIVE_MAP`, off by default.
5. The map is **information only** in this step: no minister reads it and no verdict uses it.

Branch `mapper-live` from `mapper-exits-accepted`. An older live attempt exists on branch `lineage-v1`
(built on the old ministers); it may be read for ideas but is not the base.

Not in this step: the Overseer, the briefing card, any verdict, the knowledge graph.

## Marks
All on practice-half sessions we have looked at before; exploratory. Sealed halves are never opened.
Real session content stays outside git; counts only. The number lines are our own choice, fixed here.

### L0. Moving the code changes nothing
After the move, the offline drawer gives byte-identical graphs to the accepted run on all 9,901
sessions. PASS only at 9,901 of 9,901.

### L1. Live gives the same map as offline
Each recorded session is replayed event by event through the live Mapper. After the last event the
live map equals the offline map of that session (same nodes and edges).
- **PASS:** 100% of sessions. **UNCLEAR:** 99% to under 100%, every difference listed by cause.
- **FAIL:** under 99%.

### L2. The map is right at every moment, not only at the end
On a seeded sample of 500 sessions, at 5 cut points each: the live map after the first k events equals
the offline map built from those k events alone. PASS only if all agree; otherwise the differing cut
points are counted by cause and the mark is FAIL.

### L3. Speed
Time added per event by the live Mapper, over the replay: median and 95th percentile.
- **PASS:** median 1 ms or less and 95th percentile 5 ms or less. Otherwise reported as it is.

### L4. Size limit
A fixed limit of 5,000 nodes and 20,000 edges per session. When a session reaches it, the map stops
growing in a stated, repeatable way and marks itself "incomplete". Reported: how many of the 9,901
sessions reach the limit, and the largest map seen. PASS if every capped map is marked incomplete, no
map exceeds the limit, and the same input gives the same capped map twice.

### L5. Kavach's decisions do not change
With the switch off: 0 changed rows on real-pi (7,104 calls) against the accepted baseline. With the
switch on: also 0 changed rows (nothing reads the map yet). PASS only at 0 and 0.

### L6. Fed by the real service events
A test drives the service's own entry points with a small event sequence (including one sub-agent
start) and reads the map back; agents, who started whom, files and hosts appear as expected. PASS or
FAIL.

### L7. Tests
The lineage tests and the full suite pass; no token-shaped strings are stored; the service does not
import from `evaluation/`.

## Side item (no mark)
The two exit bugs noted in the strict exits report (a web-fetch tool whose URL argument is dropped; a
whole-URL argument containing a parenthesis) are fixed with unit tests. The accepted strict-exits
numbers are not re-scored and not claimed to have changed.

## Decision
- **GO** if L0, L2, L4, L5, L6 and L7 pass and L1 is PASS or UNCLEAR. L3 is reported with its line.
- **STOP** otherwise. A failed mark is not moved.
