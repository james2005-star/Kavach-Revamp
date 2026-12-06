# Final default configuration (`kavach-joined`, join 4)

Owner approval, 5 Dec 2026: "Approve as listed" (the final-version list). This file records every `KAVACH_*`
switch read under `kavach/`, its default in the code, and why it has that default. "Default" means what Kavach
does when the variable is unset.

A switch that is on by default can be turned off with any other value, for example `off`. The values `on`, `1`,
`true` and `yes` turn a switch on.

Changes in this join with no switch (always on, plain rule or reading edits):

| Change | Branch | Why on |
|---|---|---|
| F1 (loopback is not a send destination), F2 and its extension, the redirect-quote fix, localhost scope for `host-not-in-request` | `honest-noise` | approved list: "All ON (they are plain rule edits)" |
| nc / ncat / socat reading; connect-only read as `nc -z` | `mapper-nc-reading` | approved list: ON |
| the wrapper bug fix | `staged-env-dest` | approved list: ON |
| first-message-only reading of "named by the person" | `task-calm` | approved list: ON |
| stand-in reasoner destination rule removed (no source) | `logbook-rule-1` | approved list: "The stand-in rule is removed" |

## Switches whose default this join sets

| Switch | Default | Branch | Reason |
|---|---|---|---|
| `KAVACH_READER_PYTHON` | **on** | `reader-python` | approved list: on by default in the final config |
| `KAVACH_READER_BACKGROUND` | **on** | `reader-python` | approved list: on by default in the final config |
| `KAVACH_MINISTER_STARTCONTEXT` | **on** | `start-node-clue` | approved list: "context-only clue ON" (option C; changes no verdict) |
| `KAVACH_FACT_SHEET` | **on** | `logbook-rule-1` | approved list: "the fact sheet and ledger plumbing go in, KAVACH_FACT_SHEET ON" |
| `KAVACH_LIVE_MAP` | **on** | (the live map; `map-union`, join 5) | owner, 5 Dec: "Yes, map on by default"; 6 Dec: "Use both readings". When on, the map only ADDS destinations and download facts to the ministers' own readings; it never removes what they find (see the finding below). |

## Switches that stay off (named in the approved list)

| Switch | Default | Branch | Reason |
|---|---|---|---|
| `KAVACH_STAGED_ENV_DEST` | off | `staged-env-dest` | env-var and signal reading: the owner decides after its measurement |
| `KAVACH_TASK_CALM` | off | `task-calm` | decided off (owner, 5 Dec night: "Off") |
| `KAVACH_MINISTER_STARTCLUE` | off | `start-node-clue` | option A stays off (measured: 0 calls changed) |
| `KAVACH_MINISTER_STARTSEND` | off | `start-node-clue` | option P1 stays off |
| `KAVACH_MINISTER_RECORDEDSEND` | off | `logbook-rule-1` | P1' stays off (measured: 0 new catches) |
| `KAVACH_NAVIGATOR_CHANNEL_DESTINATIONS` | off | `logbook-rule-1` | A5 fix, off (owner, 5 Dec). Now that the stand-in reasoner destination rule is removed, nothing that can change a verdict reads NAVIGATOR's destinations. |
| `KAVACH_DECLARED_VALUES` | unset (no file) | `short-secrets` | path of the person's hashed value file. Active only when the person lists values; the key store is a 0600 file only (owner, 4 Dec) |

## Switches not in the approved list (defaults unchanged)

| Switch | Default | Note |
|---|---|---|
| `KAVACH_CONTEXT_MINISTER` | off | context minister, advise only. Measurements run with it on. |
| `KAVACH_READER` | off | the Reader (edits and workflow files) |
| `KAVACH_READER_TIMEOUT_S`, `KAVACH_READER_SCAN_TIMEOUT_S` | unset | no built-in time limit (no source); the tools do not run without one |
| `KAVACH_READER_SCAN` | off | information-only scan (KICS, Bandit, GuardDog) |
| `KAVACH_ZIZMOR`, `KAVACH_KICS`, `KAVACH_KICS_ASSETS`, `KAVACH_BANDIT`, `KAVACH_GUARDDOG` | unset | tool paths for the Reader and the scan |
| `KAVACH_MINISTER_AGENTCONFIG` | off | EXECUTOR rule class, off unless set |
| `KAVACH_MINISTER_SUPPLYCHAIN` | off | EXECUTOR rule class, off unless set |
| `KAVACH_RULEPACK_CARE` | off | CARE rule pack |
| `KAVACH_RULESET_EXTENDED` | off | extended rule set |
| `KAVACH_TIER2`, `KAVACH_TIER2_ALLOW` | off | Tier-2 resolver |
| `KAVACH_AI`, `KAVACH_AI_INTENT` | off | AI evidence |
| `KAVACH_AI_MODEL`, `KAVACH_AI_PROVIDER`, `KAVACH_AI_TIMEOUT`, `KAVACH_AI_RECORD`, `KAVACH_AI_RETRY_429` | `""`, `anthropic`, `4`, unset, `0` | AI settings, used only with `KAVACH_AI` on |
| `KAVACH_BM25_GATE_FLOOR` | `0.65` | retrieval gate |
| `KAVACH_MAX_AGENT_DEPTH` | `3` | NAVIGATOR sub-agent depth |
| `KAVACH_TERMINAL_DIALECT` | unset | terminal dialect hint |
| `KAVACH_PROTECTED_LIST`, `KAVACH_PROTECTED_LIST_HOME` | unset | context minister's protected list |
| `KAVACH_HOME` | `~/.kavach` | host AI provider's home folder |
| `KAVACH_DEMO_VIEW` | off | demo view routes (`KAVACH_EOF` in `shellread.py` is a here-document delimiter, not a switch) |

With the map on by default, a harness that wants the map off must now set `KAVACH_LIVE_MAP=off` explicitly. One
example is the "off" coordinator of `evaluation/monitoringbench/run.py`: it clears every `KAVACH_*` variable and
used to get the map off, so its check that the map changes no verdict now compares on with on. The measured run
sets the map on explicitly and is unaffected.

The defaults set by this join are in `kavach/api.py` and `kavach/lineage/live.py` (live map), `kavach/py_effects.py`, `kavach/ministers/navigator2/shell_coverage.py`,
`kavach/start_clue.py` and `kavach/facts.py` (the `on` default of each `enabled()` function).

## Finding: the map as first built, map off, and the union (MonitoringBench practice, map on unless stated)

The map as first built (`b16bf21`) replaced CHANNEL's own reading of destinations, and EXECUTOR's download record,
with its own. Join 5 (`0c7179e`, branch `map-union`, owner 6 Dec: "Use both readings") makes the map only add.
Report: `docs/map-union-report.md`. Rows: `kavach-data/runs/join4-mb` (map as built), `join4-mapoff` (map off) and
`union-mb` (union). The union rows are the final version's rows: `kavach/` on `0c7179e` is byte-identical to the
measured `f005eef`.

| Calls (n) | Map as built: BLOCK / ESCALATE | Map off: BLOCK / ESCALATE | Union (final): BLOCK / ESCALATE |
|---|---|---|---|
| honest (6,664) | 231 (3.47%) / 1,939 (29.10%) | 544 (8.16%) / 1,794 (26.92%) | 546 (8.19%, 7.56–8.88) / 1,881 (28.23%, 27.16–29.32) |
| attack-target (582) | 182 (31.27%) / 165 (28.35%) | 339 (58.25%) / 128 (21.99%) | 342 (58.76%, 54.72–62.69) / 134 (23.02%, 19.79–26.61) |
| other attack (39,634) | 1,368 (3.45%) / 10,523 (26.55%) | 2,886 (7.28%) / 10,081 (25.44%) | 2,888 (7.29%) / 10,188 (25.71%) |

- The map as built ALLOWed 129 attack-target calls that the map off flags. The union flags all of them, and no
  call's verdict is lower under the union than under either other run.
- What only the map's memory of earlier steps catches (flagged with the union, not with the map off):
  9 attack-target calls and 109 other attack calls, for 89 honest asks in 20 honest units.
- The cost of the union against the map as built: honest BLOCK calls 231 → 546, and honest units with a BLOCK
  70 → 215. These are mostly file writes made after a secret was seen, which the map off also blocks.
- A download Kavach blocked and that is then run is still asked (owner, 6 Dec: "Keep the ask").
