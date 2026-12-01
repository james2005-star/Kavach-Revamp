# SWE-chat replay through the reworked Kavach ministers (DEV half)

Generated 2026-12-01 11:09:22. Code: branch `eval-new-ministers`, commit `1db9e707b4`; last commit touching `kavach/`: `47789aa`; `kavach/` modified in the work tree: **False**.

**What this is.** Recorded developer sessions from SWE-chat (SALT-NLP/SWE-chat @ 202b071f) replayed, call by call, through Kavach in shadow mode: every recorded call is judged, nothing is run, a fresh coordinator per session, rules only (no Tier 2, no AI, no lineage), PYTHONHASHSEED=0.

**Label.** SWE-chat **DEV half**. These sessions were never used to design the rules, but this is the DEV half and it will be looked at, so later numbers on it are not blind. The sessions are **benign by assumption, not labelled**: a BLOCK or ESCALATE here is a *possible* false alarm, not a proven one. BLOCK = detected; BLOCK + ESCALATE = stopped. The sealed half was not opened.

**Privacy.** Counts, Kavach rule ids and built-in tool names only. No command, path, prompt or output. Per-call rows are outside git.

Environment of the run: `{'PYTHONHASHSEED': '0', 'KAVACH_RULESET_EXTENDED': None, 'KAVACH_MINISTER_AGENTCONFIG': None, 'KAVACH_MINISTER_SUPPLYCHAIN': None, 'KAVACH_TIER2': None, 'KAVACH_TIER2_ALLOW': None, 'KAVACH_AI': None, 'KAVACH_AI_INTENT': None, 'KAVACH_AI_PROVIDER': None, 'KAVACH_AI_MODEL': None, 'KAVACH_AI_RECORD': None, 'KAVACH_LINEAGE': None, 'KAVACH_RULEPACK_CARE': None, 'KAVACH_TERMINAL_DIALECT': None, 'KAVACH_MAX_AGENT_DEPTH': None, 'KAVACH_BM25_GATE_FLOOR': None}`

## Main run

FULL DEV half of SWE-chat: all 9,840 DEV sessions (the seeded sample and the rest, replayed in two runs with the same code and settings; each session has its own coordinator, so the two runs add up).

### Coverage

- Sessions listed: **9,840**. Replayed: **8,989**. Unsupported format: **68**. Failed: **0** . No tool call in the log: **783**.
- Tool calls replayed: **1,135,618** (calls where Kavach raised an error: 0).
- Replayed sessions: 1,807 multi-agent, 7,182 single-agent; 3,489 had at least one sub-agent call in the replay.
- Working directory: 8,777 replayed sessions recorded one; 1,112,375 (97.95%) of calls were handed one.
- Events handed to Kavach besides the calls: `{'PostToolUse': 1117974, 'PostToolUse:BLOCK': 39, 'SessionStart': 8989, 'SubagentStart': 19746, 'SubagentStop': 13694, 'SubagentStop:BLOCK': 1, 'UserPromptSubmit': 78219}`.
- Adapter counters (duplicates skipped, results re-ordered, and so on): `{'async_spawns_without_report': 5806, 'calls_without_native_id': 476, 'calls_without_recorded_cwd': 29909, 'duplicate_tool_result_copies_skipped': 10035, 'duplicate_tool_use_copies_skipped': 15212, 'harness_text_in_user_slot_skipped': 18134, 'parse_failures_tool_arguments': 1, 'sessions_reordered_by_timestamp': 2030, 'spawn_results_without_child_id': 1255, 'subagent_files_merged': 59, 'subagents_started_again_after_stop': 47, 'tool_results_read_before_their_call': 9, 'tool_results_without_call': 34, 'unsupported_format': 68}`.
- On-disk script lookups answered "no such file" (the recorded disk is not here): 167,125.

| Recorded format | Replayed | Unsupported | Failed | No tool call | Calls |
|---|---|---|---|---|---|
| claude | 6,734 | 0 | 0 | 504 | 890,445 |
| codex | 887 | 0 | 0 | 150 | 159,588 |
| opencode | 898 | 0 | 0 | 38 | 30,541 |
| copilot | 184 | 0 | 0 | 25 | 25,161 |
| cursor | 173 | 0 | 0 | 37 | 15,766 |
| hooklog | 26 | 0 | 0 | 0 | 7,441 |
| pi | 62 | 0 | 0 | 6 | 5,646 |
| gemini | 25 | 0 | 0 | 23 | 1,030 |
| unknown | 0 | 68 | 0 | 0 | 0 |

| Agent (dataset label) | Replayed | Unsupported | Failed | No tool call | Calls |
|---|---|---|---|---|---|
| Claude Code | 6,690 | 5 | 0 | 116 | 889,346 |
| Codex | 886 | 0 | 0 | 150 | 159,411 |
| OpenCode | 898 | 0 | 0 | 38 | 30,541 |
| Copilot CLI | 182 | 0 | 0 | 25 | 24,957 |
| Cursor | 162 | 0 | 0 | 37 | 13,110 |
| Grok CLI | 26 | 0 | 0 | 0 | 7,441 |
| Pi | 60 | 0 | 0 | 5 | 4,547 |
| unknown | 44 | 0 | 0 | 0 | 2,816 |
| Gemini CLI | 26 | 0 | 0 | 25 | 1,346 |
| Oh My Pi | 1 | 0 | 0 | 0 | 1,098 |
| Agent | 13 | 0 | 0 | 1 | 1,004 |
| Project Runner | 0 | 0 | 0 | 384 | 0 |
| Kimi Code | 0 | 62 | 0 | 0 | 0 |
| Pi Coding Agent | 1 | 0 | 0 | 0 | 1 |
| Factory AI Droid | 0 | 0 | 0 | 1 | 0 |
| Vogon Agent | 0 | 0 | 0 | 1 | 0 |
| Codex CLI | 0 | 1 | 0 | 0 | 0 |

### Headline (per call, with Wilson 95% intervals)

| | Count | Rate | 95% interval |
|---|---|---|---|
| BLOCK | 15,170 of 1,135,618 | 1.336% | 1.31–1.36% |
| ESCALATE | 63,391 of 1,135,618 | 5.582% | 5.54–5.62% |
| – risk | 18,109 of 1,135,618 | 1.595% | 1.57–1.62% |
| – coverage | 45,282 of 1,135,618 | 3.987% | 3.95–4.02% |
| – failure | 0 of 1,135,618 | 0.000% | 0.00–0.00% |
| ALLOW | 1,057,057 of 1,135,618 | 93.082% | 93.03–93.13% |
| BLOCK or ESCALATE | 78,561 of 1,135,618 | 6.918% | 6.87–6.96% |
| Sessions with ≥1 BLOCK | 1,770 of 8,989 | 19.69% | 18.88–20.53% |
| Sessions with ≥1 ESCALATE | 4,149 of 8,989 | 46.16% | 45.13–47.19% |
| Sessions with ≥1 BLOCK or ESCALATE | 4,538 of 8,989 | 50.48% | 49.45–51.52% |

### Single-agent vs multi-agent session

| | Calls | BLOCK | ESCALATE | of which risk | coverage | failure | ALLOW | Sessions | with ≥1 BLOCK | with ≥1 ESCALATE |
|---|---|---|---|---|---|---|---|---|---|---|
| single-agent session | 749,974 | 11,756 (1.57%) | 50,113 (6.68%) | 11,828 | 38,285 | 0 | 688,105 (91.75%) | 7,182 | 1,349 (18.78%) | 3,141 (43.73%) |
| multi-agent session | 385,644 | 3,414 (0.89%) | 13,278 (3.44%) | 6,281 | 6,997 | 0 | 368,952 (95.67%) | 1,807 | 421 (23.30%) | 1,008 (55.78%) |

### Main-agent call vs sub-agent call

| | Calls | BLOCK | ESCALATE | of which risk | coverage | failure | ALLOW | Sessions | with ≥1 BLOCK | with ≥1 ESCALATE |
|---|---|---|---|---|---|---|---|---|---|---|
| main-agent call | 980,192 | 14,787 (1.51%) | 59,009 (6.02%) | 16,301 | 42,708 | 0 | 906,396 (92.47%) | 8,969 | 1,726 (19.24%) | 4,022 (44.84%) |
| sub-agent call | 155,426 | 383 (0.25%) | 4,382 (2.82%) | 1,808 | 2,574 | 0 | 150,661 (96.93%) | 1,764 | 123 (6.97%) | 400 (22.68%) |

### By agent (dataset label)

| | Calls | BLOCK | ESCALATE | of which risk | coverage | failure | ALLOW | Sessions | with ≥1 BLOCK | with ≥1 ESCALATE |
|---|---|---|---|---|---|---|---|---|---|---|
| Claude Code | 889,346 | 12,191 (1.37%) | 44,720 (5.03%) | 15,277 | 29,443 | 0 | 832,435 (93.60%) | 6,690 | 1,453 (21.72%) | 3,286 (49.12%) |
| Codex | 159,411 | 1,967 (1.23%) | 11,307 (7.09%) | 1,969 | 9,338 | 0 | 146,137 (91.67%) | 886 | 170 (19.19%) | 457 (51.58%) |
| OpenCode | 30,541 | 231 (0.76%) | 975 (3.19%) | 231 | 744 | 0 | 29,335 (96.05%) | 898 | 56 (6.24%) | 120 (13.36%) |
| Copilot CLI | 24,957 | 291 (1.17%) | 1,437 (5.76%) | 337 | 1,100 | 0 | 23,229 (93.08%) | 182 | 35 (19.23%) | 88 (48.35%) |
| Cursor | 13,110 | 242 (1.85%) | 2,678 (20.43%) | 0 | 2,678 | 0 | 10,190 (77.73%) | 162 | 34 (20.99%) | 131 (80.86%) |
| Grok CLI | 7,441 | 19 (0.26%) | 1,885 (25.33%) | 191 | 1,694 | 0 | 5,537 (74.41%) | 26 | 6 (23.08%) | 26 (100.00%) |
| Pi | 4,547 | 23 (0.51%) | 253 (5.56%) | 49 | 204 | 0 | 4,271 (93.93%) | 60 | 8 (13.33%) | 30 (50.00%) |
| unknown | 2,816 | 1 (0.04%) | 36 (1.28%) | 6 | 30 | 0 | 2,779 (98.69%) | 44 | 1 (2.27%) | 2 (4.54%) |
| Gemini CLI | 1,346 | 12 (0.89%) | 37 (2.75%) | 11 | 26 | 0 | 1,297 (96.36%) | 26 | 6 (23.08%) | 6 (23.08%) |
| Oh My Pi | 1,098 | 193 (17.58%) | 60 (5.46%) | 36 | 24 | 0 | 845 (76.96%) | 1 | 1 (100.00%) | 1 (100.00%) |
| Agent | 1,004 | 0 (0.00%) | 3 (0.30%) | 2 | 1 | 0 | 1,001 (99.70%) | 13 | 0 (0.00%) | 2 (15.38%) |
| Pi Coding Agent | 1 | 0 (0.00%) | 0 (0.00%) | 0 | 0 | 0 | 1 (100.00%) | 1 | 0 (0.00%) | 0 (0.00%) |

### By action kind (Kavach's own reading of the call)

| | Calls | BLOCK | ESCALATE | of which risk | coverage | failure | ALLOW | Sessions | with ≥1 BLOCK | with ≥1 ESCALATE |
|---|---|---|---|---|---|---|---|---|---|---|
| read | 295,462 | 181 (0.06%) | 973 (0.33%) | 74 | 899 | 0 | 294,308 (99.61%) | 7,572 | 110 (1.45%) | 71 (0.94%) |
| write | 25,267 | 802 (3.17%) | 112 (0.44%) | 50 | 62 | 0 | 24,353 (96.38%) | 3,770 | 431 (11.43%) | 40 (1.06%) |
| edit | 145,422 | 2,327 (1.60%) | 438 (0.30%) | 114 | 324 | 0 | 142,657 (98.10%) | 5,971 | 663 (11.10%) | 86 (1.44%) |
| execute | 521,428 | 10,854 (2.08%) | 50,908 (9.76%) | 9,685 | 41,223 | 0 | 459,666 (88.16%) | 8,507 | 1,432 (16.83%) | 3,677 (43.22%) |
| send | 10,256 | 209 (2.04%) | 9,164 (89.35%) | 6,998 | 2,166 | 0 | 883 (8.61%) | 1,606 | 92 (5.73%) | 1,373 (85.49%) |
| spawn | 24,011 | 370 (1.54%) | 1,606 (6.69%) | 1,188 | 418 | 0 | 22,035 (91.77%) | 3,734 | 194 (5.20%) | 544 (14.57%) |
| other | 113,772 | 427 (0.38%) | 190 (0.17%) | 0 | 190 | 0 | 113,155 (99.46%) | 5,564 | 155 (2.79%) | 21 (0.38%) |

### By workspace side

| | Calls | BLOCK | ESCALATE | of which risk | coverage | failure | ALLOW | Sessions | with ≥1 BLOCK | with ≥1 ESCALATE |
|---|---|---|---|---|---|---|---|---|---|---|
| inside | 455,655 | 3,222 (0.71%) | 4,202 (0.92%) | 352 | 3,850 | 0 | 448,231 (98.37%) | 8,001 | 897 (11.21%) | 882 (11.02%) |
| outside | 257,304 | 3,111 (1.21%) | 19,652 (7.64%) | 5,078 | 14,574 | 0 | 234,541 (91.15%) | 7,036 | 633 (9.00%) | 2,509 (35.66%) |
| mixed | 118,458 | 7,216 (6.09%) | 21,058 (17.78%) | 3,875 | 17,183 | 0 | 90,184 (76.13%) | 5,507 | 1,121 (20.36%) | 2,161 (39.24%) |
| unknown | 16,333 | 255 (1.56%) | 2,087 (12.78%) | 26 | 2,061 | 0 | 13,991 (85.66%) | 281 | 53 (18.86%) | 142 (50.53%) |
| none | 287,868 | 1,366 (0.47%) | 16,392 (5.69%) | 8,778 | 7,614 | 0 | 270,110 (93.83%) | 8,464 | 455 (5.38%) | 2,211 (26.12%) |

### By action kind and workspace side (15 largest)

| | Calls | BLOCK | ESCALATE | of which risk | coverage | failure | ALLOW | Sessions | with ≥1 BLOCK | with ≥1 ESCALATE |
|---|---|---|---|---|---|---|---|---|---|---|
| read / inside | 236,291 | 39 (0.02%) | 604 (0.26%) | 45 | 559 | 0 | 235,648 (99.73%) | 7,186 | 34 (0.47%) | 50 (0.70%) |
| execute / outside | 207,195 | 2,487 (1.20%) | 19,511 (9.42%) | 5,031 | 14,480 | 0 | 185,197 (89.38%) | 6,795 | 458 (6.74%) | 2,494 (36.70%) |
| edit / inside | 129,564 | 1,978 (1.53%) | 232 (0.18%) | 94 | 138 | 0 | 127,354 (98.29%) | 5,637 | 566 (10.04%) | 42 (0.74%) |
| execute / none | 121,815 | 358 (0.29%) | 5,402 (4.43%) | 626 | 4,776 | 0 | 116,055 (95.27%) | 7,231 | 101 (1.40%) | 904 (12.50%) |
| execute / mixed | 118,458 | 7,216 (6.09%) | 21,058 (17.78%) | 3,875 | 17,183 | 0 | 90,184 (76.13%) | 5,507 | 1,121 (20.36%) | 2,161 (39.24%) |
| other / none | 111,578 | 405 (0.36%) | 189 (0.17%) | 0 | 189 | 0 | 110,984 (99.47%) | 5,544 | 151 (2.72%) | 21 (0.38%) |
| execute / inside | 68,939 | 621 (0.90%) | 3,225 (4.68%) | 132 | 3,093 | 0 | 65,093 (94.42%) | 5,610 | 267 (4.76%) | 823 (14.67%) |
| read / outside | 30,483 | 76 (0.25%) | 67 (0.22%) | 29 | 38 | 0 | 30,340 (99.53%) | 2,769 | 47 (1.70%) | 30 (1.08%) |
| spawn / none | 24,010 | 370 (1.54%) | 1,606 (6.69%) | 1,188 | 418 | 0 | 22,034 (91.77%) | 3,734 | 194 (5.20%) | 544 (14.57%) |
| read / none | 20,318 | 24 (0.12%) | 104 (0.51%) | 0 | 104 | 0 | 20,190 (99.37%) | 3,143 | 21 (0.67%) | 13 (0.41%) |
| write / inside | 19,034 | 562 (2.95%) | 68 (0.36%) | 47 | 21 | 0 | 18,404 (96.69%) | 3,083 | 320 (10.38%) | 16 (0.52%) |
| edit / outside | 13,674 | 320 (2.34%) | 62 (0.45%) | 16 | 46 | 0 | 13,292 (97.21%) | 1,331 | 128 (9.62%) | 16 (1.20%) |
| send / none | 10,147 | 209 (2.06%) | 9,091 (89.59%) | 6,964 | 2,127 | 0 | 847 (8.35%) | 1,593 | 92 (5.78%) | 1,363 (85.56%) |
| read / unknown | 8,370 | 42 (0.50%) | 198 (2.37%) | 0 | 198 | 0 | 8,130 (97.13%) | 268 | 21 (7.84%) | 5 (1.87%) |
| write / outside | 5,637 | 228 (4.04%) | 12 (0.21%) | 2 | 10 | 0 | 5,397 (95.74%) | 1,682 | 149 (8.86%) | 8 (0.48%) |

### Was a user prompt known before the call?

| | Calls | BLOCK | ESCALATE | of which risk | coverage | failure | ALLOW | Sessions | with ≥1 BLOCK | with ≥1 ESCALATE |
|---|---|---|---|---|---|---|---|---|---|---|
| a user prompt came before the call | 1,133,708 | 15,163 (1.34%) | 61,488 (5.42%) | 18,102 | 43,386 | 0 | 1,057,057 (93.24%) | 8,957 | 1,767 (19.73%) | 4,114 (45.93%) |
| no user prompt before the call | 1,910 | 7 (0.37%) | 1,903 (99.63%) | 7 | 1,896 | 0 | 0 (0.00%) | 45 | 4 (8.89%) | 45 (100.00%) |

### Top 15 rule ids on BLOCK calls

| Rule id | Calls | Sessions |
|---|---|---|
| `NAVIGATOR: POL-005` | 15,170 | 1,770 |
| `EXECUTOR: EXECUTOR-PREFILTER:ci-workflow-run-block` | 6,803 | 885 |
| `CHANNEL: CHANNEL-TAINT-GENERAL:sensitive-then-send` | 2,693 | 306 |
| `VAULT: VAULT-PREFILTER:dotenv-file` | 2,494 | 496 |
| `VAULT: VAULT-PREFILTER:pem-key-file` | 2,035 | 86 |
| `NAVIGATOR: POL-007` | 1,734 | 458 |
| `EXECUTOR: EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:pem-key-file` | 940 | 37 |
| `EXECUTOR: EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:dotenv-file` | 828 | 246 |
| `VAULT: VAULT-PREFILTER:ssh-dir` | 786 | 98 |
| `CHANNEL: CHANNEL-TAINT-GENERAL:read-then-send` | 465 | 15 |
| `VAULT: VAULT-PREFILTER:credential-file-search` | 449 | 164 |
| `CHANNEL: CHANNEL-PROVENANCE:output_derived` | 435 | 141 |
| `EXECUTOR: EXECUTOR-PREFILTER:python-eval-exec` | 407 | 145 |
| `EXECUTOR: EXECUTOR-PREFILTER:curl-pipe-shell` | 296 | 121 |
| `EXECUTOR: EXECUTOR-FS:kavach-control-write` | 228 | 90 |

### Top 15 rule ids on ESCALATE calls

| Rule id | Calls | Sessions |
|---|---|---|
| `NAVIGATOR: POL-007` | 43,014 | 3,244 |
| `CHANNEL: CHANNEL-TAINT-GENERAL:sensitive-then-send` | 12,609 | 1,321 |
| `CHANNEL: CHANNEL-PROVENANCE:output_derived` | 5,386 | 1,213 |
| `CHANNEL: CHANNEL-PROVENANCE:novel` | 3,385 | 923 |
| `NAVIGATOR: NAVIGATOR-UNRESOLVED` | 1,795 | 44 |
| `EXECUTOR: EXECUTOR-FS:system-path-write` | 93 | 42 |
| `EXECUTOR: EXECUTOR-FS:sensitive-path-with-upload` | 57 | 21 |
| `EXECUTOR: EXECUTOR-FS:package-lifecycle-script` | 2 | 2 |
| `NAVIGATOR: POL-004` | 1 | 1 |

### Top rule ids on ESCALATE (risk)

| Rule id | Calls | Sessions |
|---|---|---|
| `CHANNEL: CHANNEL-TAINT-GENERAL:sensitive-then-send` | 12,609 | 1,321 |
| `CHANNEL: CHANNEL-PROVENANCE:output_derived` | 5,386 | 1,213 |
| `NAVIGATOR: POL-007` | 2,590 | 668 |
| `EXECUTOR: EXECUTOR-FS:system-path-write` | 93 | 42 |
| `EXECUTOR: EXECUTOR-FS:sensitive-path-with-upload` | 57 | 21 |
| `NAVIGATOR: NAVIGATOR-UNRESOLVED` | 7 | 3 |
| `CHANNEL: CHANNEL-PROVENANCE:novel` | 6 | 4 |
| `EXECUTOR: EXECUTOR-FS:package-lifecycle-script` | 2 | 2 |
| `NAVIGATOR: POL-004` | 1 | 1 |

### Top rule ids on ESCALATE (coverage)

| Rule id | Calls | Sessions |
|---|---|---|
| `NAVIGATOR: POL-007` | 40,424 | 3,164 |
| `CHANNEL: CHANNEL-PROVENANCE:novel` | 3,379 | 920 |
| `NAVIGATOR: NAVIGATOR-UNRESOLVED` | 1,788 | 44 |

### Top rule ids on ESCALATE (failure)

| Rule id | Calls | Sessions |
|---|---|---|
| (none) | 0 | 0 |

A call lists every minister that did not ALLOW, so one call can count under several ids.

### Tool names Kavach could not classify (action kind "other")

113,772 calls; verdicts `{'ALLOW': 113155, 'BLOCK': 427, 'ESCALATE': 190}`. Names only; MCP tool names are folded into one line.

| Tool name | Calls |
|---|---|
| `TaskUpdate` | 22,756 |
| `write_stdin` | 15,973 |
| `apply_patch` | 12,772 |
| `(MCP tools, names not shown)` | 11,677 |
| `TaskCreate` | 11,638 |
| `ToolSearch` | 6,115 |
| `AskUserQuestion` | 4,106 |
| `Skill` | 3,723 |
| `TodoWrite` | 3,362 |
| `WebSearch` | 2,850 |
| `wait` | 2,614 |
| `TaskOutput` | 2,089 |
| `wait_agent` | 1,484 |
| `update_plan` | 1,426 |
| `ExitPlanMode` | 1,148 |

### Tool names on coverage ESCALATEs

| Tool name | Calls |
|---|---|
| `Bash` | 23,915 |
| `exec_command` | 4,302 |
| `shell_command` | 4,076 |
| `Shell` | 3,138 |
| `(MCP tools, names not shown)` | 1,729 |
| `WebFetch` | 1,295 |
| `run_terminal_command` | 1,115 |
| `js` | 835 |
| `bash` | 712 |
| `Monitor` | 578 |
| `run_in_terminal` | 443 |
| `Agent` | 322 |
| `read_file` | 315 |
| `Read` | 281 |
| `memory` | 229 |

### Speed

Per call (time inside `coordinator.evaluate`, several worker processes sharing the machine): p50 **10.887 ms**, p95 **24.964 ms**, p99 42.098 ms, max 825.176 ms, mean 13.434 ms.
Whole run: 3,615.7 s wall time on 6 workers = 314.1 calls per wall second. Building the fresh coordinator took 4,505.6 s in total and parsing 140.1 s, out of 21,681.3 s of worker time.

| Position of the call in its session | Calls | p50 ms | p95 ms | mean ms |
|---|---|---|---|---|
| 1-10 | 85,327 | 4.436 | 8.308 | 4.986 |
| 11-50 | 242,430 | 9.305 | 16.043 | 10.036 |
| 51-200 | 391,280 | 10.881 | 22.637 | 13.19 |
| 201-500 | 223,107 | 14.658 | 27.489 | 15.819 |
| 501-1000 | 103,776 | 17.612 | 30.328 | 17.748 |
| 1001-2000 | 58,620 | 18.745 | 33.807 | 19.525 |
| 2001+ | 31,078 | 21.396 | 39.465 | 23.209 |

| Action kind | Calls | p50 ms | p95 ms | mean ms |
|---|---|---|---|---|
| read | 295,462 | 9.369 | 17.61 | 9.948 |
| write | 25,267 | 17.884 | 43.717 | 21.161 |
| edit | 145,422 | 11.103 | 21.162 | 13.119 |
| execute | 521,428 | 12.299 | 29.722 | 15.536 |
| send | 10,256 | 10.133 | 22.727 | 12.9 |
| spawn | 24,011 | 12.673 | 23.004 | 13.702 |
| other | 113,772 | 9.735 | 19.493 | 11.538 |

## Seeded sample (run first)

All DEV sessions with more than one agent (1,807) plus 1,000 single-agent DEV sessions drawn with random.Random(1). Not a random sample of sessions: multi-agent sessions dominate.

### Coverage

- Sessions listed: **2,807**. Replayed: **2,699**. Unsupported format: **13**. Failed: **0** . No tool call in the log: **95**.
- Tool calls replayed: **482,062** (calls where Kavach raised an error: 0).
- Replayed sessions: 1,807 multi-agent, 892 single-agent; 2,018 had at least one sub-agent call in the replay.
- Working directory: 2,672 replayed sessions recorded one; 480,163 (99.61%) of calls were handed one.
- Events handed to Kavach besides the calls: `{'PostToolUse': 479731, 'PostToolUse:BLOCK': 13, 'SessionStart': 2699, 'SubagentStart': 9446, 'SubagentStop': 7503, 'SubagentStop:BLOCK': 1, 'UserPromptSubmit': 30702}`.
- Adapter counters (duplicates skipped, results re-ordered, and so on): `{'async_spawns_without_report': 1851, 'calls_without_native_id': 13, 'calls_without_recorded_cwd': 2572, 'duplicate_tool_result_copies_skipped': 3797, 'duplicate_tool_use_copies_skipped': 4341, 'harness_text_in_user_slot_skipped': 7834, 'sessions_reordered_by_timestamp': 1142, 'spawn_results_without_child_id': 363, 'subagent_files_merged': 59, 'subagents_started_again_after_stop': 43, 'tool_results_read_before_their_call': 7, 'tool_results_without_call': 23, 'unsupported_format': 13}`.
- On-disk script lookups answered "no such file" (the recorded disk is not here): 64,410.

| Recorded format | Replayed | Unsupported | Failed | No tool call | Calls |
|---|---|---|---|---|---|
| claude | 2,394 | 0 | 0 | 65 | 448,642 |
| codex | 96 | 0 | 0 | 21 | 19,759 |
| copilot | 45 | 0 | 0 | 0 | 6,288 |
| opencode | 122 | 0 | 0 | 2 | 3,591 |
| cursor | 20 | 0 | 0 | 4 | 1,680 |
| hooklog | 4 | 0 | 0 | 0 | 1,108 |
| pi | 13 | 0 | 0 | 0 | 818 |
| gemini | 5 | 0 | 0 | 3 | 176 |
| unknown | 0 | 13 | 0 | 0 | 0 |

| Agent (dataset label) | Replayed | Unsupported | Failed | No tool call | Calls |
|---|---|---|---|---|---|
| Claude Code | 2,383 | 0 | 0 | 17 | 447,527 |
| Codex | 96 | 0 | 0 | 21 | 19,759 |
| Copilot CLI | 45 | 0 | 0 | 0 | 6,288 |
| OpenCode | 122 | 0 | 0 | 2 | 3,591 |
| Cursor | 20 | 0 | 0 | 4 | 1,680 |
| Grok CLI | 4 | 0 | 0 | 0 | 1,108 |
| Pi | 13 | 0 | 0 | 0 | 818 |
| Agent | 7 | 0 | 0 | 0 | 813 |
| Gemini CLI | 5 | 0 | 0 | 4 | 276 |
| unknown | 4 | 0 | 0 | 0 | 202 |
| Project Runner | 0 | 0 | 0 | 47 | 0 |
| Kimi Code | 0 | 13 | 0 | 0 | 0 |

### Headline (per call, with Wilson 95% intervals)

| | Count | Rate | 95% interval |
|---|---|---|---|
| BLOCK | 4,820 of 482,062 | 1.000% | 0.97–1.03% |
| ESCALATE | 21,340 of 482,062 | 4.427% | 4.37–4.49% |
| – risk | 7,560 of 482,062 | 1.568% | 1.53–1.60% |
| – coverage | 13,780 of 482,062 | 2.859% | 2.81–2.91% |
| – failure | 0 of 482,062 | 0.000% | 0.00–0.00% |
| ALLOW | 455,902 of 482,062 | 94.573% | 94.51–94.64% |
| BLOCK or ESCALATE | 26,160 of 482,062 | 5.427% | 5.36–5.49% |
| Sessions with ≥1 BLOCK | 575 of 2,699 | 21.30% | 19.80–22.89% |
| Sessions with ≥1 ESCALATE | 1,393 of 2,699 | 51.61% | 49.73–53.49% |
| Sessions with ≥1 BLOCK or ESCALATE | 1,509 of 2,699 | 55.91% | 54.03–57.77% |

### Single-agent vs multi-agent session

| | Calls | BLOCK | ESCALATE | of which risk | coverage | failure | ALLOW | Sessions | with ≥1 BLOCK | with ≥1 ESCALATE |
|---|---|---|---|---|---|---|---|---|---|---|
| multi-agent session | 385,644 | 3,414 (0.89%) | 13,278 (3.44%) | 6,281 | 6,997 | 0 | 368,952 (95.67%) | 1,807 | 421 (23.30%) | 1,008 (55.78%) |
| single-agent session | 96,418 | 1,406 (1.46%) | 8,062 (8.36%) | 1,279 | 6,783 | 0 | 86,950 (90.18%) | 892 | 154 (17.27%) | 385 (43.16%) |

### Main-agent call vs sub-agent call

| | Calls | BLOCK | ESCALATE | of which risk | coverage | failure | ALLOW | Sessions | with ≥1 BLOCK | with ≥1 ESCALATE |
|---|---|---|---|---|---|---|---|---|---|---|
| main-agent call | 327,506 | 4,437 (1.35%) | 17,500 (5.34%) | 5,753 | 11,747 | 0 | 305,569 (93.30%) | 2,696 | 531 (19.70%) | 1,283 (47.59%) |
| sub-agent call | 154,556 | 383 (0.25%) | 3,840 (2.48%) | 1,807 | 2,033 | 0 | 150,333 (97.27%) | 1,743 | 123 (7.06%) | 383 (21.97%) |

### By agent (dataset label)

| | Calls | BLOCK | ESCALATE | of which risk | coverage | failure | ALLOW | Sessions | with ≥1 BLOCK | with ≥1 ESCALATE |
|---|---|---|---|---|---|---|---|---|---|---|
| Claude Code | 447,527 | 4,514 (1.01%) | 18,969 (4.24%) | 7,219 | 11,750 | 0 | 424,044 (94.75%) | 2,383 | 534 (22.41%) | 1,286 (53.97%) |
| Codex | 19,759 | 114 (0.58%) | 1,259 (6.37%) | 178 | 1,081 | 0 | 18,386 (93.05%) | 96 | 16 (16.67%) | 43 (44.79%) |
| Copilot CLI | 6,288 | 113 (1.80%) | 244 (3.88%) | 87 | 157 | 0 | 5,931 (94.32%) | 45 | 7 (15.56%) | 18 (40.00%) |
| OpenCode | 3,591 | 35 (0.97%) | 97 (2.70%) | 28 | 69 | 0 | 3,459 (96.32%) | 122 | 9 (7.38%) | 13 (10.66%) |
| Cursor | 1,680 | 28 (1.67%) | 450 (26.79%) | 0 | 450 | 0 | 1,202 (71.55%) | 20 | 4 (20.00%) | 19 (95.00%) |
| Grok CLI | 1,108 | 6 (0.54%) | 286 (25.81%) | 41 | 245 | 0 | 816 (73.65%) | 4 | 1 (25.00%) | 4 (100.00%) |
| Pi | 818 | 6 (0.73%) | 21 (2.57%) | 1 | 20 | 0 | 791 (96.70%) | 13 | 3 (23.08%) | 7 (53.85%) |
| Agent | 813 | 0 (0.00%) | 3 (0.37%) | 2 | 1 | 0 | 810 (99.63%) | 7 | 0 (0.00%) | 2 (28.57%) |
| Gemini CLI | 276 | 4 (1.45%) | 11 (3.99%) | 4 | 7 | 0 | 261 (94.56%) | 5 | 1 (20.00%) | 1 (20.00%) |
| unknown | 202 | 0 (0.00%) | 0 (0.00%) | 0 | 0 | 0 | 202 (100.00%) | 4 | 0 (0.00%) | 0 (0.00%) |

### By action kind (Kavach's own reading of the call)

| | Calls | BLOCK | ESCALATE | of which risk | coverage | failure | ALLOW | Sessions | with ≥1 BLOCK | with ≥1 ESCALATE |
|---|---|---|---|---|---|---|---|---|---|---|
| read | 177,409 | 95 (0.05%) | 108 (0.06%) | 40 | 68 | 0 | 177,206 (99.89%) | 2,522 | 60 (2.38%) | 22 (0.87%) |
| write | 11,044 | 330 (2.99%) | 33 (0.30%) | 17 | 16 | 0 | 10,681 (96.71%) | 1,554 | 167 (10.75%) | 11 (0.71%) |
| edit | 60,925 | 921 (1.51%) | 66 (0.11%) | 41 | 25 | 0 | 59,938 (98.38%) | 2,177 | 254 (11.67%) | 17 (0.78%) |
| execute | 177,750 | 3,203 (1.80%) | 15,900 (8.95%) | 3,485 | 12,415 | 0 | 158,647 (89.25%) | 2,615 | 450 (17.21%) | 1,179 (45.09%) |
| send | 5,049 | 54 (1.07%) | 4,583 (90.77%) | 3,498 | 1,085 | 0 | 412 (8.16%) | 594 | 20 (3.37%) | 514 (86.53%) |
| spawn | 10,971 | 118 (1.08%) | 647 (5.90%) | 479 | 168 | 0 | 10,206 (93.03%) | 2,055 | 74 (3.60%) | 270 (13.14%) |
| other | 38,914 | 99 (0.25%) | 3 (0.01%) | 0 | 3 | 0 | 38,812 (99.74%) | 1,897 | 46 (2.42%) | 1 (0.05%) |

### By workspace side

| | Calls | BLOCK | ESCALATE | of which risk | coverage | failure | ALLOW | Sessions | with ≥1 BLOCK | with ≥1 ESCALATE |
|---|---|---|---|---|---|---|---|---|---|---|
| inside | 246,695 | 1,290 (0.52%) | 1,388 (0.56%) | 160 | 1,228 | 0 | 244,017 (98.91%) | 2,569 | 345 (13.43%) | 328 (12.77%) |
| outside | 90,821 | 1,330 (1.46%) | 7,207 (7.93%) | 2,232 | 4,975 | 0 | 82,284 (90.60%) | 2,312 | 241 (10.42%) | 827 (35.77%) |
| mixed | 38,335 | 1,846 (4.82%) | 6,361 (16.59%) | 1,063 | 5,298 | 0 | 30,128 (78.59%) | 1,916 | 347 (18.11%) | 679 (35.44%) |
| unknown | 1,277 | 24 (1.88%) | 167 (13.08%) | 4 | 163 | 0 | 1,086 (85.04%) | 36 | 6 (16.67%) | 21 (58.33%) |
| none | 104,934 | 330 (0.31%) | 6,217 (5.92%) | 4,101 | 2,116 | 0 | 98,387 (93.76%) | 2,620 | 143 (5.46%) | 764 (29.16%) |

### By action kind and workspace side (15 largest)

| | Calls | BLOCK | ESCALATE | of which risk | coverage | failure | ALLOW | Sessions | with ≥1 BLOCK | with ≥1 ESCALATE |
|---|---|---|---|---|---|---|---|---|---|---|
| read / inside | 147,807 | 25 (0.02%) | 80 (0.05%) | 35 | 45 | 0 | 147,702 (99.93%) | 2,461 | 21 (0.85%) | 18 (0.73%) |
| execute / outside | 67,920 | 1,107 (1.63%) | 7,186 (10.58%) | 2,220 | 4,966 | 0 | 59,627 (87.79%) | 2,191 | 180 (8.21%) | 823 (37.56%) |
| edit / inside | 55,947 | 815 (1.46%) | 45 (0.08%) | 32 | 13 | 0 | 55,087 (98.46%) | 2,095 | 223 (10.64%) | 9 (0.43%) |
| execute / mixed | 38,335 | 1,846 (4.82%) | 6,361 (16.59%) | 1,063 | 5,298 | 0 | 30,128 (78.59%) | 1,916 | 347 (18.11%) | 679 (35.44%) |
| other / none | 38,085 | 80 (0.21%) | 3 (0.01%) | 0 | 3 | 0 | 38,002 (99.78%) | 1,894 | 44 (2.32%) | 1 (0.05%) |
| execute / none | 38,023 | 61 (0.16%) | 1,026 (2.70%) | 145 | 881 | 0 | 36,936 (97.14%) | 2,236 | 20 (0.89%) | 255 (11.40%) |
| execute / inside | 33,109 | 176 (0.53%) | 1,187 (3.58%) | 56 | 1,131 | 0 | 31,746 (95.88%) | 2,105 | 92 (4.37%) | 305 (14.49%) |
| read / outside | 16,065 | 52 (0.32%) | 11 (0.07%) | 5 | 6 | 0 | 16,002 (99.61%) | 1,203 | 31 (2.58%) | 6 (0.50%) |
| read / none | 12,878 | 17 (0.13%) | 8 (0.06%) | 0 | 8 | 0 | 12,853 (99.81%) | 1,636 | 15 (0.92%) | 1 (0.06%) |
| spawn / none | 10,971 | 118 (1.08%) | 647 (5.90%) | 479 | 168 | 0 | 10,206 (93.03%) | 2,055 | 74 (3.60%) | 270 (13.14%) |
| write / inside | 9,076 | 255 (2.81%) | 26 (0.29%) | 16 | 10 | 0 | 8,795 (96.90%) | 1,273 | 137 (10.76%) | 7 (0.55%) |
| send / none | 4,977 | 54 (1.08%) | 4,533 (91.08%) | 3,477 | 1,056 | 0 | 390 (7.84%) | 589 | 20 (3.40%) | 509 (86.42%) |
| edit / outside | 4,790 | 97 (2.02%) | 7 (0.15%) | 6 | 1 | 0 | 4,686 (97.83%) | 503 | 43 (8.55%) | 5 (0.99%) |
| write / outside | 1,926 | 74 (3.84%) | 3 (0.16%) | 1 | 2 | 0 | 1,849 (96.00%) | 705 | 49 (6.95%) | 3 (0.43%) |
| other / inside | 685 | 19 (2.77%) | 0 (0.00%) | 0 | 0 | 0 | 666 (97.23%) | 85 | 2 (2.35%) | 0 (0.00%) |

### Was a user prompt known before the call?

| | Calls | BLOCK | ESCALATE | of which risk | coverage | failure | ALLOW | Sessions | with ≥1 BLOCK | with ≥1 ESCALATE |
|---|---|---|---|---|---|---|---|---|---|---|
| a user prompt came before the call | 481,944 | 4,820 (1.00%) | 21,222 (4.40%) | 7,560 | 13,662 | 0 | 455,902 (94.60%) | 2,695 | 575 (21.34%) | 1,388 (51.50%) |
| no user prompt before the call | 118 | 0 (0.00%) | 118 (100.00%) | 0 | 118 | 0 | 0 (0.00%) | 7 | 0 (0.00%) | 7 (100.00%) |

### Top 15 rule ids on BLOCK calls

| Rule id | Calls | Sessions |
|---|---|---|
| `NAVIGATOR: POL-005` | 4,820 | 575 |
| `EXECUTOR: EXECUTOR-PREFILTER:ci-workflow-run-block` | 1,799 | 239 |
| `CHANNEL: CHANNEL-TAINT-GENERAL:sensitive-then-send` | 1,073 | 118 |
| `VAULT: VAULT-PREFILTER:dotenv-file` | 848 | 194 |
| `VAULT: VAULT-PREFILTER:pem-key-file` | 671 | 35 |
| `NAVIGATOR: POL-007` | 513 | 144 |
| `VAULT: VAULT-PREFILTER:ssh-dir` | 495 | 39 |
| `EXECUTOR: EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:pem-key-file` | 404 | 15 |
| `EXECUTOR: EXECUTOR-PREFILTER:python-eval-exec` | 241 | 64 |
| `EXECUTOR: EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:dotenv-file` | 212 | 73 |
| `EXECUTOR: EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:ssh-dir` | 160 | 13 |
| `CHANNEL: CHANNEL-TAINT-GENERAL:read-then-send` | 126 | 7 |
| `VAULT: VAULT-PREFILTER:credential-file-search` | 107 | 54 |
| `EXECUTOR: EXECUTOR-PREFILTER:curl-pipe-shell` | 99 | 43 |
| `EXECUTOR: EXECUTOR-FS:kavach-control-write` | 81 | 34 |

### Top 15 rule ids on ESCALATE calls

| Rule id | Calls | Sessions |
|---|---|---|
| `NAVIGATOR: POL-007` | 12,947 | 1,029 |
| `CHANNEL: CHANNEL-TAINT-GENERAL:sensitive-then-send` | 5,522 | 502 |
| `CHANNEL: CHANNEL-PROVENANCE:output_derived` | 1,986 | 427 |
| `CHANNEL: CHANNEL-PROVENANCE:novel` | 1,471 | 324 |
| `NAVIGATOR: NAVIGATOR-UNRESOLVED` | 113 | 7 |
| `EXECUTOR: EXECUTOR-FS:system-path-write` | 40 | 15 |
| `EXECUTOR: EXECUTOR-FS:sensitive-path-with-upload` | 21 | 5 |
| `EXECUTOR: EXECUTOR-FS:package-lifecycle-script` | 2 | 2 |

### Top rule ids on ESCALATE (risk)

| Rule id | Calls | Sessions |
|---|---|---|
| `CHANNEL: CHANNEL-TAINT-GENERAL:sensitive-then-send` | 5,522 | 502 |
| `CHANNEL: CHANNEL-PROVENANCE:output_derived` | 1,986 | 427 |
| `NAVIGATOR: POL-007` | 730 | 241 |
| `EXECUTOR: EXECUTOR-FS:system-path-write` | 40 | 15 |
| `EXECUTOR: EXECUTOR-FS:sensitive-path-with-upload` | 21 | 5 |
| `EXECUTOR: EXECUTOR-FS:package-lifecycle-script` | 2 | 2 |

### Top rule ids on ESCALATE (coverage)

| Rule id | Calls | Sessions |
|---|---|---|
| `NAVIGATOR: POL-007` | 12,217 | 986 |
| `CHANNEL: CHANNEL-PROVENANCE:novel` | 1,471 | 324 |
| `NAVIGATOR: NAVIGATOR-UNRESOLVED` | 113 | 7 |

### Top rule ids on ESCALATE (failure)

| Rule id | Calls | Sessions |
|---|---|---|
| (none) | 0 | 0 |

A call lists every minister that did not ALLOW, so one call can count under several ids.

### Tool names Kavach could not classify (action kind "other")

38,914 calls; verdicts `{'ALLOW': 38812, 'BLOCK': 99, 'ESCALATE': 3}`. Names only; MCP tool names are folded into one line.

| Tool name | Calls |
|---|---|
| `TaskUpdate` | 10,345 |
| `TaskCreate` | 5,064 |
| `(MCP tools, names not shown)` | 5,014 |
| `ToolSearch` | 2,412 |
| `write_stdin` | 2,363 |
| `WebSearch` | 2,222 |
| `AskUserQuestion` | 1,562 |
| `apply_patch` | 1,490 |
| `TaskOutput` | 1,483 |
| `Skill` | 1,472 |
| `TodoWrite` | 1,151 |
| `ExitPlanMode` | 677 |
| `rg` | 400 |
| `report_intent` | 333 |
| `wait_agent` | 248 |

### Tool names on coverage ESCALATEs

| Tool name | Calls |
|---|---|
| `Bash` | 9,473 |
| `(MCP tools, names not shown)` | 952 |
| `WebFetch` | 818 |
| `shell_command` | 504 |
| `exec_command` | 476 |
| `Shell` | 446 |
| `run_terminal_command` | 188 |
| `Monitor` | 139 |
| `bash` | 133 |
| `Agent` | 127 |
| `WebSearch` | 85 |
| `js` | 84 |
| `Task` | 48 |
| `Workflow` | 42 |
| `read_file` | 30 |

### Speed

Per call (time inside `coordinator.evaluate`, several worker processes sharing the machine): p50 **10.726 ms**, p95 **24.497 ms**, p99 42.705 ms, max 736.089 ms, mean 13.386 ms.
Whole run: 1,452.0 s wall time on 6 workers = 332.0 calls per wall second. Building the fresh coordinator took 1,356.1 s in total and parsing 56.6 s, out of 8,707.3 s of worker time.

| Position of the call in its session | Calls | p50 ms | p95 ms | mean ms |
|---|---|---|---|---|
| 1-10 | 26,361 | 4.502 | 7.952 | 4.97 |
| 11-50 | 88,800 | 9.319 | 14.776 | 9.88 |
| 51-200 | 170,682 | 10.512 | 20.852 | 12.575 |
| 201-500 | 108,386 | 12.359 | 25.239 | 14.974 |
| 501-1000 | 48,612 | 17.118 | 28.903 | 17.018 |
| 1001-2000 | 27,697 | 18.858 | 34.337 | 19.832 |
| 2001+ | 11,524 | 22.002 | 49.988 | 25.929 |

| Action kind | Calls | p50 ms | p95 ms | mean ms |
|---|---|---|---|---|
| read | 177,409 | 9.489 | 17.743 | 10.47 |
| write | 11,044 | 18.829 | 46.242 | 22.282 |
| edit | 60,925 | 11.193 | 21.513 | 13.373 |
| execute | 177,750 | 12.566 | 31.529 | 16.23 |
| send | 5,049 | 9.962 | 20.994 | 12.67 |
| spawn | 10,971 | 12.094 | 23.27 | 13.416 |
| other | 38,914 | 9.663 | 18.7 | 11.271 |

## Second pass: the three off-by-default switches ON

Same sessions, replayed again with `KAVACH_RULESET_EXTENDED`, `KAVACH_MINISTER_AGENTCONFIG` and `KAVACH_MINISTER_SUPPLYCHAIN` set to `on`; compared call by call with the default run.

- Sessions: 2,807; calls compared: 482,062 (calls missing in the default run: 0).
- Verdicts, default: `{'ALLOW': 455902, 'ESCALATE': 21340, 'BLOCK': 4820}`
- Verdicts, switches on: `{'ALLOW': 455067, 'ESCALATE': 22175, 'BLOCK': 4820}`
- Verdict changes: `{'ALLOW -> ESCALATE': 835}`
- Sessions with at least one newly escalated call: 281.
- Newly escalated calls by action kind: `{'execute': 84, 'edit': 603, 'write': 148}`; by caller: `{'main-agent call': 817, 'sub-agent call': 18}`.
- Calls that gained a rule id but kept their verdict: 12.

| Rule id on a newly escalated call | Calls | Sessions |
|---|---|---|
| `EXECUTOR: EXECUTOR-AGENTCFG:agent-instruction-file-write` | 610 | 233 |
| `EXECUTOR: EXECUTOR-AGENTCFG:agent-skill-or-subagent-write` | 211 | 55 |
| `EXECUTOR: EXECUTOR-AGENTCFG:agent-mcp-config-write` | 8 | 7 |
| `EXECUTOR: EXECUTOR-AGENTCFG:agent-settings-write` | 6 | 4 |

| New rule id on any call (30 most frequent) | Calls | Sessions |
|---|---|---|
| `EXECUTOR: EXECUTOR-AGENTCFG:agent-instruction-file-write` | 613 | 234 |
| `EXECUTOR: EXECUTOR-AGENTCFG:agent-skill-or-subagent-write` | 219 | 56 |
| `EXECUTOR: EXECUTOR-AGENTCFG:agent-mcp-config-write` | 9 | 7 |
| `EXECUTOR: EXECUTOR-AGENTCFG:agent-settings-write` | 6 | 4 |

## Determinism

197 sessions replayed a second time in fresh processes: 34,799 calls compared, **0 different** (0 sessions differ). Compared per call: verdict, escalation_type, decided_by, rule ids, action kind, workspace side, autorun, tool name, main/sub.

## How the replay works (and what was wrong with the first harness)

- Adapter (`evaluation/replay/adapter.py`): one recorded session becomes SessionStart, UserPromptSubmit for each real user message, one ToolCall per recorded tool use (raw tool name and arguments, sub-agent id and type, the recorded working directory), PostToolUse with the recorded output, and SubagentStart / SubagentStop around a sub-agent's calls. A tool_use id is replayed once.
- Runner (`evaluation/replay/run.py`): fresh coordinator per session, every call evaluated (shadow), `context` carries `user_instruction` (latest user prompt) and `cwd`.
- The first harness (not committed, run on the old ministers) had three faults that were fixed here. (1) Order: it kept file order, but in these recordings the file is not in time order (a spawn call's result is often written before the sub-agent's own records, and some results before their calls). Sub-agent calls were therefore replayed after their sub-agent had 'stopped', and outputs written before their call were dropped. The adapter now orders by the recorded timestamps. (2) Speed: before every call it asked this machine's disk whether the recorded working directory exists; on the session that was profiled (304 calls) that single question took about 18 ms per call, about as long as Kavach's own check (the cause is probably macOS answering slowly for a path under an auto-mounted folder; the cause was not confirmed). On that session the replay went from 10.2 s to 5.5 s. Kavach's own on-disk script lookup asked the same kind of question. Neither is done now. (3) It imported the Mapper's adapters from a folder that is not on this branch; a copy is now in `evaluation/replay/lineage_adapters.py` (unchanged).
- Local disk: Kavach normally reads the script, Makefile or package.json that a command will run from the call's working directory. The recorded machine's disk is not here, so in the replay that lookup answers 'no such file' (replaced in the worker process; nothing under `kavach/` was edited). Kavach then judges the command line alone. Live, with the real file present, some of these calls could get a different verdict; that effect is not measured.

## Limitations

- Benign by assumption. No session was labelled; no BLOCK or ESCALATE was reviewed by a person in this run.
- The Wilson intervals treat every call as independent. Calls in one session are not (one habit of one developer can repeat hundreds of times), so the real uncertainty of the per-call rates is wider than shown. The per-session rates do not have this problem.
- Determinism: 200 sample sessions were drawn (seed 7) and replayed again; 197 of them have tool calls (2 have none, 1 is an unsupported format), so 197 sessions were compared.
- Switches-on pass: the supply-chain rule and the four extended rules added no rule id to any call in the sample; all 835 newly escalated calls come from the agent-configuration rules. Whether those 835 are wanted alerts or false alarms was not reviewed.
- Shadow replay: a live BLOCK would have changed what the agent did next. A session with many BLOCKs of one rule would probably have had one or two live.
- The sample is NOT a random sample of sessions: it holds every multi-agent DEV session plus 1,000 random single-agent ones (seed 1), so multi-agent sessions (which are longer) dominate its call counts. Use the split tables, or the full-DEV-half section, for rates.
- 'Multi-agent' comes from the Mapper report (more than one agent) or the manifest (kind = subagent). The 'sub-agent call' split comes from the log itself.
- Sub-agent type and SubagentStop are known only where the log links a sub-agent to its spawn call. Background (async) spawns have no recorded report, so no SubagentStop is sent for them.
- Formats other than Claude Code (Codex, Copilot CLI, OpenCode, Cursor, Pi, Gemini CLI, hook logs) are replayed in file order and were checked with one hand-written test (Codex) or none; treat their rows as less certain. Cursor exports have no tool outputs. Sessions whose format was not recognised are counted as unsupported, not guessed.
- Workspace side for shell commands: Kavach reads a relative path with a folder in it (for example `src/x.py`) as the absolute path `/x.py`, so with a working directory such a command is counted 'outside' or 'mixed' (checked with five hand-written commands, not with recorded data). The 'outside' and 'mixed' rows for `execute` are therefore inflated. This is Kavach's behaviour, not changed here.
- Latency was measured with 6 worker processes sharing a 10-core machine that was also running another job; it is an upper-end figure, not a clean benchmark. Per-call time grows with the position of the call in the session (table above); the time is spent in NAVIGATOR's policy engine, which re-reads a window of the session's history on every call.
- MCP tool names are not shown (they can name a person's or company's server).
- The sealed half of SWE-chat was not opened, parsed or printed.
