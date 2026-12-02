# Context minister, step 2: the two "AI data theft" patterns (AN2080, AN2078). Report

Status: IN PROGRESS. Nothing is switched on by default. No verdict is raised. No pass / fail lines.

Plan: `docs/context-minister-p2-plan.md`, written before the build (commit `f0f70ab`), sha256
`39907415bdf4b4923044c12227436e7bb3170e568c4dd76afa4051add684933b`
(`kavach-data/context-minister-p2-plan.sha256`). Not edited since.
Branch `context-minister-p2` from `context-minister-p1` at `393c392`. Nothing pushed.
Private outputs: `kavach-data/context-p2/`. Run logs: `kavach-data/runs/`.

## What was built
- **The matcher has a second kind of link, "lineage"** (`kavach/context/matcher.py`). The first step is kept
  under the acting agent; a later step by agent B looks under B and every agent above B (who started
  whom, taken from the feed's agent records and spawn calls, at most 16 up). When nothing is found on
  B's chain, the latest first step of any agent of the tree is used and the relation is written down:
  the sender started the reader; another agent of the same tree; or not known. Also new: facts kept on a
  finding (direction of the connection, workspace side of the file) and "always causes" (things no map
  can decide for a pattern today).
- **Second pattern file** `kavach/data/context_patterns_2.json` with patterns `P-AN2080` and `P-AN2078`.
  The analytic text is copied by script from the local `enterprise-attack.json`, character for
  character. The phase-1 file `context_patterns.json` is untouched (sha256 `7430777a…3cde`, checked by a
  test).
- **Registry entries** `CONTEXT-AN2080`, `CONTEXT-AN2078` (information only).
- **Tests** `tests/test_context_patterns_2.py` (20 tests, from the analytic text only).

### The two patterns as built
| | AN2080 (on the machine) | AN2078 (through a tool) |
|---|---|---|
| Step 1 | an agent reads a file (`read` edge) | an agent reads a file (`read` edge) |
| Step 2 | a later terminal call with a program run (`ran`) and a host edge (`sent` or `fetched`) | a later terminal call with a `read` edge of the SAME file and a `sent` edge to a host |
| Link | same lineage (stated). Read as the agents' start chain | same data (stated). On the map: the same file only |
| Settings | none set: data scope, endpoints, window, process tree | none set: protected scope, flows, destinations, actions, window |
| Step 3 | none | "successful transfer": not observable |
| A finding says | the stated shape was seen; settings not set | the stated shape was seen; settings not set; success not observable |

So neither pattern can give a "full match". The numbers below say how often the stated shape is seen.

## Frozen before any replay
| File | sha256 |
|---|---|
| `kavach/data/context_patterns_2.json` | `635e5b1632e4afdccff946e7001b1169cd4dd24b57b2b3d075d3488753ca61ad` |
| `kavach/data/context_patterns.json` (phase 1, untouched) | `7430777ab73c6855b1e176d473d4bd8bba8424ac593b8e386e7e96a4b1263cde` |
| `kavach/context/matcher.py` | `8dbcd0130fdaee3686c44bd7b11dd89f5d04cecaf1631af565e8b37f0b16d5ef` |
| `kavach/context/minister.py` (unchanged) | `5eae4704676c916d5c44dd598363359d045b03667d26c98ffc90948d1a354fc6` |
| `kavach/context/patterns.py` | `fa2cb50b239a39d1033ec09d67c19c4c962d78bd417fa2b08466b5c7b3459aba` |

No replay of any recorded set had been run with these patterns when this section was committed.

## Results
(to be filled, honest sets first)
