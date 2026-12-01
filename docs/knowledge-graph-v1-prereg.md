# Knowledge graph, first version (the fixed half). Marks written BEFORE the build (2026-12-01)

## User decisions (question dialog, 2026-12-01)
- First version: "Smaller, honest version": the graph of rules, techniques and stages; MITRE's real
  step-order links stored as data; step-order matching aimed only at the one well-covered family
  (prompt injection, then exfiltration through an agent tool, or destruction); false alarms measured
  on honest sessions before any alert is switched on.
- Set-up: use the current MITRE ATLAS (2026.11) in place of the deprecated 5.6.0 copy; allow the
  weaker rule-to-technique links through Sigma tags and Atomic tests, labelled as weaker; keep the
  Attack Flow corpus on disk.

Research behind this: `docs/knowledge-graph-build-research.md`.

## What is built
A data file and a small read-only query module. Nothing in the decision path of `kavach/` uses it.

- **Nodes:** rule (active rules of the registry), technique and tactic (ATT&CK v20.1, ATLAS 2026.11),
  chain (an ATLAS case study or an Attack Flow flow), chain step.
- **Edges, each with its source recorded:**
  - rule -> technique, typed `direct` (the id is in the rule's own `standard_ids`), `via-sigma-tag`
    (the rule's cited Sigma rule carries that ATT&CK tag) or `via-atomic-test` (the rule's cited
    Atomic test is filed under that technique);
  - technique -> tactic, and sub-technique -> technique, as in the official files;
  - step -> technique, and step `leads-to` step, exactly as stated in ATLAS 2026.11 case studies and
    in the Attack Flow corpus.
- **Queries:** which techniques a rule maps to; which chains contain a technique; given a set of rule
  ids, which chains have k of their n technique-labelled steps covered, and in what stated order.
- Storage: one generated JSON file read into NetworkX (BSD). Built offline from files on disk.
- Branch `kg-v1` from tag `step1-L-accepted`, new worktree. No rule, minister or verdict is changed.

## Marks

### K1. Every node and edge has a real source
Each node and edge records the source file and id it came from. A test rejects any technique, tactic,
case-study or flow id that is not in the official files on disk. PASS only at 0 unsourced items.

### K2. Rule links are typed and backed
Every rule -> technique edge is one of the three types, and a test re-derives each one from the
registry and the Sigma / Atomic files on disk. PASS only if none is untyped and none fails
re-derivation. Reported: how many active rules have a direct link, only a weaker link, or none.

### K3. Step order is copied, never inferred
The set of `leads-to` edges equals what a separate parse of the two sources gives: no edge added, none
dropped. No edge is derived from tactic order, from our own data, or from any test dataset. PASS or
FAIL.

### K4. Nothing in Kavach's decisions changes
The decision path does not import the graph (a test asserts it), the full test suite passes, and
real-pi verdicts are identical row by row to the accepted baseline. PASS only at 0 changed rows.

### K5. Same graph every time, offline
Two builds give byte-identical output, with the network off. PASS or FAIL.

### K6. The covered family can be found
Using source data only (no chain written by us): the case studies and flows that contain a stated
path from the prompt-injection techniques to an exfiltration or destruction technique are found by
the query, and the k-of-n query returns the right counts for them (checked against a direct parse of
the source). Reported: how many chains have at least two covered steps, with direct links only and
with weaker links included. PASS if every such chain in the sources is returned and no other.

### K7. Information only
No alert, verdict or switch is added. PASS or FAIL.

### K8. Licences and tests
Every new dependency is permissively licensed and listed in the notices file; new tests pass; no
token-shaped strings are stored.

## Decision
- **GO** only if K1 to K8 all pass.
- **STOP** otherwise. A failed mark is not moved.

## Not in this version
Matching against a live session map; any alert from step order; the honest-session replay that must
come before such an alert (it needs its own marks).
