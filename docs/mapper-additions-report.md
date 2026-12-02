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

Filled in as the work goes.
