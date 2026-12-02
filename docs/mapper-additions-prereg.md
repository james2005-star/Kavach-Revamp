# Mapper: additions the CHANNEL fix and the context minister need. Marks written BEFORE the work (2026-12-02)

User decisions (question dialog, 2026-12-02): the live Mapper is accepted (tag `mapper-live-accepted`,
commit `7288c16`); build order is (1) map additions, (2) the CHANNEL fix, (3) the context minister, one
pattern at a time; a minister may read the live map, with a fallback to today's behaviour when the map
is off or incomplete.

Designs these additions come from: `docs/channel-fix-design.md` (section 3, the memory) and
`docs/context-minister-design.md` (section 8, item 2).

## In this step (six additions)
1. **Event feed:** every call gives one ordered event record, so order within a session is known.
2. **Direction on host edges:** each is marked sent, fetched, or unknown.
3. **Blocked calls:** a call Kavach blocked is marked blocked, and is not treated as having happened.
4. **Nested sub-agents:** when a sub-agent starts a sub-agent, the parent link is recorded.
5. **Workspace side on file nodes:** inside, outside, or unknown, using Kavach's existing reading.
6. **Staged values:** a host or address written as a whole value into a file or an environment-variable
   assignment is recorded on the map with basis `staged`, and a later call that uses that file or
   variable is linked to it. Limit: 16 staged hosts per file (the design's own choice).

## Not in this step
A "protected" mark on nodes, trust level of incoming content, trusted texts, and any content
fingerprint beyond whole files. They wait for the pattern that needs them, for research, or for a
user decision. No minister reads the map in this step: it stays information only, and no verdict
changes.

Branch `mapper-additions` from `mapper-live-accepted`. Sessions: the same 9,901 practice-half
sessions. Sealed halves are never opened. Real session content stays outside git; counts only. The
number lines below are our own choice, fixed here. Everything is on data we have looked at before.

## Marks

### A0. Nothing existing changes
With the new fields removed from the output, every graph is byte-identical to the accepted run on all
9,901 sessions. PASS only at 9,901 of 9,901.

### A1. Live still equals offline
After the last event, the live map equals the offline map, new fields included: PASS at 100% of
sessions; UNCLEAR from 99%, with every difference listed by cause; FAIL below. On the seeded 500-session
sample, every cut point agrees.

### A2. The event feed is complete and ordered
Replaying only the event feed of a session rebuilds its map exactly, and events are in arrival order.
PASS only at 9,901 of 9,901.

### A3. Direction is right when it is given
A seeded sample of 200 host edges marked sent or fetched, labelled twice independently from the
recorded call (sent: the call uploads or posts content to the host; fetched: it only retrieves).
- **PASS:** 95% or more right and the two labellings agree on 90% or more.
- **UNCLEAR:** 85% to under 95%. **FAIL:** under 85%, or agreement under 90%.
Reported: the share of host edges marked unknown.

### A4. Blocked calls are marked
On the real-pi replay, the number of calls marked blocked on the map equals the number of BLOCK
verdicts. A unit test shows a blocked call's effects are not counted as having happened. PASS only if
both hold.

### A5. Nested sub-agents (reported, with one line)
How many sub-agents have a recorded parent, before and after. Spawn links stay at 93.07% or higher.
Where a log does not say who started a sub-agent, it is counted as "cannot tell", never guessed.

### A6. Workspace side agrees with Kavach's own reading
For every call, the side recorded on the map equals the side Kavach's existing action-kind reading
gives for that call. PASS only at 100%.

### A7. Staged values (reported, with tests)
Positive and negative unit tests: a whole-value host written to a file or assigned to a variable is
staged; a host inside longer text is not; a later call that runs or reads the file, or uses the
variable, is linked; nothing is linked when the use is not visible. Reported on the 9,901 sessions: how
many staged values, how many later used, how many files hit the limit of 16.

### A8. Speed and size
Added time per event: median 1 ms or less and 95th percentile 5 ms or less. The size limit still holds
and capped maps are marked incomplete.

### A9. Kavach's decisions do not change
real-pi (7,104 calls): 0 changed verdicts and 0 changed rule lists, with the switch off and with it on.

### A10. Tests and method
Lineage tests and the full suite pass; each addition is general, with a unit test; no dataset strings;
no token-shaped strings stored; nothing under `kavach/` outside the lineage package and its wiring
changes.

## Decision
- **GO** if A0, A1 (PASS or UNCLEAR), A2, A4, A6, A8, A9 and A10 pass, and A3 is PASS or UNCLEAR.
  A5 and A7 are reported with their tests.
- **STOP** otherwise. A failed mark is not moved.
