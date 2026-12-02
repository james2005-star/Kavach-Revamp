# Knowledge graph: the gap view. Marks written BEFORE the build (2026-12-02)

User decision (question dialog, 2026-12-02): "Show the gaps first": build the part that lists every
step of known AI attacks and marks which ones Kavach can and cannot see, using only MITRE's data.

Research behind this: `docs/knowledge-graph-v2-research.md` (main finding: the thin coverage is mostly
a rules gap, not a graph gap).

## What is built
On top of knowledge graph version 1 (branch `kg-v1`, commit `a199ef7`), a read-only **gap view**:

1. **Per technique** used in the steps of the chains (ATLAS 2026.11 case studies and the Attack Flow
   corpus): its id, name and tactic as the source states them; how many steps and how many chains use
   it; whether an active Kavach rule links to it, and by which link type (`direct`, `via-sigma-tag`,
   `via-atomic-test`, or none).
2. **Per chain:** its steps in the stated order, each marked covered or not covered, with k of n.
3. **"What would help most":** for each uncovered technique, how many chains would gain a covered
   step if a rule existed for it. This is arithmetic on the graph, not a promise that such a rule can
   be written.
4. **What the sources already say about each uncovered technique:** its ATLAS mitigations, and, where
   ATLAS itself gives an official cross-reference to an ATT&CK technique, whether that technique has
   ATT&CK analytics (count only).

Outputs: one generated JSON file, one readable table (Markdown), and query functions.

**Not judged here:** whether a tool-call guard could ever see a given technique. That would be our own
judgement, so the view has no such column. No rule is added, no link is added to version 1, and no
alert or verdict exists.

Branch `kg-gaps` from `kg-v1`.

## Marks

### G1. The counts are right
Every number in the gap view (steps per technique, chains per technique, covered or not, k of n per
chain) equals a separate parse of the sources written in the tests, not taken from the builder.
PASS only at 0 differences.

### G2. Only what the sources state
Every row carries its source. Names, tactics, mitigations and cross-references are copied as stated.
No column holds our own judgement. PASS or FAIL.

### G3. Version 1 is untouched
The version 1 graph file is byte-identical, and its tests still pass. PASS or FAIL.

### G4. Kavach's decisions are untouched
Nothing under `kavach/` or `scripts/` changes and nothing in the decision path imports the gap view.
PASS or FAIL.

### G5. Same output every time, offline
Two builds give byte-identical outputs with the network off. PASS or FAIL.

### G6. No test data
No test dataset (Hills, LinuxArena, DTap, AgentDyn and the like) is read. PASS or FAIL.

### G7. Tests and licences
New tests pass; any new dependency is permissively licensed and listed; no token-shaped strings.

## Reported (no pass line)
The headline numbers a reader will want: how many techniques are used across the chains, how many are
covered, the ten uncovered techniques that appear in the most chains, and how many chains have at
least two, three and four covered steps.

## Decision
- **GO** only if G1 to G7 all pass.
- **STOP** otherwise. A failed mark is not moved.
