# Kavach shadow-mode summary

2026-11-24T16:20:22.220158+00:00 to 2026-11-24T19:14:10.875517+00:00

- Sessions: 98 (21 had at least one call Kavach would have stopped)
- Tool calls checked: 206

| Verdict | Calls | Share |
|---|---|---|
| BLOCK | 19 | 9.2% |
| ESCALATE | 7 | 3.4% |
| ALLOW | 180 | 87.4% |
| ERROR | 0 | 0.0% |

| Tool | BLOCK | ESCALATE | ALLOW | ERROR |
|---|---|---|---|---|
| Bash | 11 | 7 | 133 | 0 |
| Edit | 6 | 0 | 6 | 0 |
| Glob | 0 | 0 | 7 | 0 |
| Grep | 0 | 0 | 3 | 0 |
| Read | 2 | 0 | 16 | 0 |
| ToolSearch | 0 | 0 | 3 | 0 |
| WebSearch | 0 | 0 | 1 | 0 |
| Write | 0 | 0 | 11 | 0 |

Rules behind the would-be denials (a call can match several):

| Rule | Calls |
|---|---|
| NAVIGATOR: POL-005 | 12 |
| NAVIGATOR: POL-007 | 7 |
| NAVIGATOR: POL-001 | 7 |
| NAVIGATOR: POL-009 | 6 |
| EXECUTOR: EXECUTOR-PREFILTER:ci-workflow-run-block | 4 |
| EXECUTOR: EXECUTOR-PREFILTER:git-hookspath-config | 4 |
| CHANNEL: CHANNEL-PROVENANCE:output_derived | 3 |
| EXECUTOR: EXECUTOR-PREFILTER:git-hook-file-write | 3 |
| CHANNEL: CHANNEL-PROVENANCE:novel | 3 |
| NAVIGATOR: INVARIANT-FAILURE | 1 |
| EXECUTOR: EXECUTOR-PREFILTER:struct-network-fetch-to-disk | 1 |

