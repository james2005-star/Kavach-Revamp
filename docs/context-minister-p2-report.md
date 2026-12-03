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

## Honest sets (measured first; committed before the attack-set results were opened)

Code and pattern files: commit `894c422`. Each unit replayed through the service's own events with
`KAVACH_CONTEXT_MINISTER=on` by `evaluation/context/replay_p1.py`; counts by
`evaluation/context/report_p2.py honest`. Shares are of units, with 95% Wilson intervals.
"Shape seen" = every step, the order and the link were seen and the only things not known are the
pattern's own open items (settings not set; for AN2078 also success not observable).

**AN2080 (read a file, then run a program and connect out, same lineage)**

| Set | Units | Shape seen | Seen, something else also not known | Nothing |
|---|---|---|---|---|
| SWE-chat practice sample | 2,699 | 342 = 12.67% [11.47, 13.98] | 3 = 0.11% [0.04, 0.33] | 2,354 = 87.22% [85.90, 88.42] |
| real-pi | 300 | 24 = 8.00% [5.43, 11.63] | 0 | 276 = 92.00% [88.37, 94.57] |

Breakdowns, SWE-chat (units with at least one finding of that kind; a unit can be in several rows):

| Fact on the finding | Units | Share |
|---|---|---|
| any finding | 345 | 12.78% [11.58, 14.10] |
| same agent did both steps | 336 | 12.45% [11.26, 13.75] |
| the reader started the sender (directly or through a chain) | 33 | 1.22% [0.87, 1.71] |
| the sender started the reader | 5 | 0.19% [0.08, 0.43] |
| another agent of the same tree | 1 | 0.04% [0.01, 0.21] |
| relation not known (parent chain unknown) | 0 | 0 |
| spans more than one agent | 38 | 1.41% [1.03, 1.93] |
| file read is inside the workspace | 339 | 12.56% [11.36, 13.86] |
| file read is outside the workspace | 248 | 9.19% [8.16, 10.34] |
| connection: the reader says it sends | 126 | 4.67% [3.93, 5.53] |
| connection: only retrieves | 251 | 9.30% [8.26, 10.45] |
| connection: direction unknown | 134 | 4.96% [4.21, 5.85] |

real-pi: all 24 units are the same agent; file inside the workspace 12, workspace side unknown 18;
sends 2, only retrieves 12, direction unknown 12. No finding spans two agents.
Other causes: SWE-chat order unknown 3 units, map incomplete 1 unit. Findings: SWE-chat 2,398, real-pi 62;
all graded "evidence" (the step edges come from the shell reader).

**AN2078 (read a file, then a call that reads that same file and sends)**

| Set | Units | Shape seen | Seen, something else also not known | Nothing |
|---|---|---|---|---|
| SWE-chat practice sample | 2,699 | 21 = 0.78% [0.51, 1.19] | 15 = 0.56% [0.34, 0.91] | 2,663 = 98.67% [98.16, 99.03] |
| real-pi | 300 | 0 = 0.00% [0.00, 1.26] | 1 = 0.33% [0.06, 1.86] | 299 = 99.67% [98.14, 99.94] |

SWE-chat: 36 units have any finding. The "something else" is order unknown in all 15 units (the only
access is the sending call's own read) and map incomplete in 1. File inside the workspace 19 units,
outside 21. **2 units = 0.07% [0.02, 0.27] have a finding that spans more than one agent.** Findings: 162,
all "evidence". real-pi: 1 unit, 34 findings, all order unknown, workspace side unknown.

**Shadow reading (diagnostic; blocked calls counted as done).** SWE-chat AN2080: shape seen 358 (13.26%);
AN2078: shape seen 34 (1.26%), other 16. real-pi AN2080: 25; AN2078: 0 and 1.

**Nothing changes.** SWE-chat: 0 of 482,062 rows differ from the accepted rows (0 sessions differ, 0
missing). real-pi: 0 changed verdicts and 0 changed rule lists in 2,318 + 2,119 + 2,667 rows.

**Pattern 1 with the extended matcher on the untouched pattern-1 file:** SWE-chat 2 / 102 / 2,595 and
real-pi 0 / 0 / 300 (full / cannot tell / none): the same as phase 1.

**Repeatable, time, bounds.** Same findings twice (stored feed, fresh matcher): 2,699 of 2,699 and 300 of
300. Time added per event, three patterns together: SWE-chat median 0.006 ms, 95th percentile 0.090 ms,
99th 0.119 ms, slowest single event 139.8 ms (1,012,143 events; six workers, with the attack-set replay and
other jobs running on the machine at the same time). real-pi median 0.004 ms, 95th percentile 0.058 ms.
No session capped, no map frozen, no feed record dropped, 0 errors. Most partials in one session 582,
most findings 107 (limits 5,000).

In a plain sentence: with no setting set, the AN2080 shape is ordinary work (about one honest session in
eight shows it, nearly always one agent reading a project file and later contacting a host), and the
AN2078 shape as the map can link it is rare on honest work (under 1% of sessions).

## Results on the attack sets
(to be filled)
