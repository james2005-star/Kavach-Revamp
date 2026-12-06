# Gate 3 audit: the live session map ("map module works")

Find-and-report only. Code audited: kavach-joined `6ea2f92` (read only). No code, registry entry or test changed;
no replay run. Probes: `docs/gate-map-audit/probes.py` (made-up sessions; run from this worktree with
`PYTHONPATH=. ~/Desktop/Kavach-Revamp/.venv/bin/python docs/gate-map-audit/probes.py`). Result of the last run:
**38 pass, 14 fail** of 52 checks. The existing map tests (`test_live_map`, `test_map_union`,
`test_an0166_an2078_deciding`, `test_map_additions`, `test_channel_live_map`, `test_download_run_live_map`,
`test_agentmap`): 178 passed.

## 1. The parts, their dates and their sources

Dates by `git blame --date=short -w` (and `-C -C -M` to follow the 2 Dec move out of `evaluation/lineage/`).

| part | what it does | date | source / owner decision |
|---|---|---|---|
| `kavach/lineage/live.py` (780 lines) | `LiveMap` (one per session tree), `LiveMapper` (service side: `on_call`, `on_observation`, and the read-only answers `read_call`, `downloads`, `files_read`, `staged`) | 2-5 Dec (6 lines carried from Oct, trivial) | mapper-live and mapper-additions pre-registrations (2 Dec); owner 5 Dec "map on by default" |
| `kavach/lineage/agentmap.py` (853) | `draw_call` and the pass functions (spawns, reports, flows, staged) shared with the offline drawer | 1-4 Dec (5 old lines) | manuals cited per tool in `reading_sources.json` |
| `kavach/lineage/adapters.py` (872) | tool names of each host mapped to canonical shapes | 1-4 Dec (3 old lines) | host tool documentation (register) |
| `kavach/lineage/shellparse.py`, `shellread.py` | the shell reader the map draws with | 1-5 Dec | POSIX, Bash manual, program manuals |
| `coordinator.py` `_with_channel_reading`, `_same_file`, `_temp_runs`, `_download_runs`; the `on_call` / `on_observation` hand-off | feeds the map after each decision; hands the map's readings to CHANNEL and EXECUTOR | 3-6 Dec | NIST SP 800-53 SC-24 (fail in known state); owner 6 Dec "use both readings" |
| `ministers/channel_reading.py` (538) | turns the map's reading into CHANNEL's destination selection | 3-6 Dec | ATT&CK DC0082, AN2080, AN2078; RFC 5322; program manuals; CWE-636 |
| `channel_taint.union_with_map` | the map only adds destinations | 6 Dec | owner 6 Dec |
| `written_files.downloads`, `_FETCHERS`, `_VALUE_OPTS` (what counts as a download, for the map's download facts) | shlex + hand option list | **30 Nov: OLD** | none recorded |
| `written_files._norm`, `_lookup` | path keys | **24 Nov: OLD** | none |
| `written_files._lookup_key`, `_executed_words`, `temp_runs`, `runs_of`, `map_table` | matching a run to a download | 3-4 Dec | AN0993, Sigma a2d9e2f3 |
| `kavach/toolshape.py` (used by `agentmap` for edit text and terminal names, by the coordinator for commands) | host tool tables | **247 of 261 lines OLD** | none per entry |
| `kavach/agents.py` (who is the root, which domain a call belongs to, session linking) | the agent tree the map is keyed by | **all 164 lines OLD** | none (design note only) |

So the map itself is new, but three things it stands on are old: the download reader (`written_files.downloads`),
the host tool tables (`toolshape`), and the agent tree (`agents.py`).

## 2. "Works" statements, checked

Expected is what the source or the owner decision says; actual is what the probe saw.

| id | statement | source | result | what was seen |
|---|---|---|---|---|
| P1a-c | Read, Write, then `bash run.sh`: read, wrote, ran and executed edges | tool docs; POSIX | pass | all four edges |
| P1d-e | after the results come back nothing is pending; map complete | design | pass | |
| P2a | download outside temp then run, map on: ESCALATE `download-then-run` | AN0166 + owner "Ask the person" | pass | |
| P2b | same, map off: no rule (documented behaviour) | plan | pass | |
| P2c | `scp host:/srv/i.sh ./i.sh` then `bash i.sh` is covered | AN0166 names "curl, wget, scp" | **fail** | no rule: `_FETCHERS` is curl and wget only |
| P2d | download from `127.0.0.1` then run is not "external" | AN0166 "external domains" | **fail** | ESCALATE anyway |
| P2e | connect + create an executable (no run) | AN0166 wording | **fail (wording)** | no rule; Kavach requires a later run (CAR-2013-05-005 join, owner-recorded); not a map bug |
| P3a-b | `/tmp` download then run: ESCALATE `download-run-temp-dir`, map on and off | AN0993, Sigma a2d9e2f3 | pass | |
| P3c | `/tmp/install.sh` downloaded; `bash install.sh` in the project is a different file | AN0993 (the saved file is run) | **fail** | matched by last name (EB4a) |
| P4a | a BLOCKed call is drawn, edges marked "blocked" | mapper-additions | pass | 5 blocked edges, `blocked_calls` 1 |
| P4b | a blocked download is not in the map's downloads | owner: map must not record what never ran | pass | `{}` |
| P4c | blocked download (outside temp) then run: the ask is kept | owner 6 Dec "Keep the ask" | **fail** | no `download-then-run`: with the map on, `_download_runs` reads the map's table only, and the map rightly has no blocked download |
| P4d | blocked download (temp dir) then run: the ask is kept | owner "Keep the ask" | pass | kept by the union with the coordinator's own record |
| P4e | a blocked call's read is not in `files_read` | as P4b | pass | |
| P5a | a call that was asked and never got a result is not a download that happened | owner (as P4b); Claude Code hooks: `PostToolUse` "After a tool call succeeds" | **fail** | `downloads()` gives it with status "running" |
| P5b | ...and is not cited as the fact behind a later ask | same | **fail** | `bash i.sh` ESCALATEs `download-then-run`, fact "fetched_by main" |
| P5c | the snapshot shows a no-result call as pending | design | pass | listed in `pending_edges` |
| P5d | `files_read` counts a no-result read | the code's own docstring ("waiting count") | pass (as written) | but see issue 2 |
| P5e | a failed call can reach the map | Claude Code hooks: `PostToolUseFailure` "After a tool call fails" | **fail** | the service accepts no failure or denial event; `is_error` is never set live |
| P6a-c | `eval "$(printf ...)"`: no destination invented, marked not read in full, CHANNEL reads it as today | CWE-636, SC-24 | pass | skipped `dynamic_program` |
| P6d | `curl http://$H/x` (H unset): no host invented, marked unread | same | pass | skipped `dynamic_host` |
| P6e | `H=203.0.113.9; curl http://$H/x`: host read | POSIX 2.9.1 | pass | |
| P7a | a sub-agent is linked to the root by a spawned edge | design | pass | lifecycle edge |
| P7b | the sub-agent's read is in the session tree's map | design | pass | |
| P7c | AN2078 across agents (sub-agent reads, root sends the same file) | AN2078 | pass | (only when the root's message comes first; if the sub-agent's call comes first the root's prompt is never recorded: CN5 / X1, not the map) |
| P7d | a child session linked at SessionStart is drawn in the parent's map | `agents.py` design | pass | |
| P7e | a child that worked before it was linked: its earlier download is still seen | `agents.py` "Linking can only merge state" | **fail** | two maps (`late`, `s`); the earlier one is never merged |
| P7f | an agent first seen through its own call gets no assumed parent | mapper-additions | pass | |
| P8a-b | read `notes.txt`, then `curl -T notes.txt` to a host the person named: ESCALATE same-file with the map on; nothing with it off | AN2078; plan | pass | |
| P8c | benign twin: `README.md` re-read and sent | AN2078 "$ProtectedDataScope$" | **fail** | ESCALATE: any file counts (CN14) |
| P8d | a file only overwritten by a fetch is not "sent" | AN2078 | pass | |
| P8e | `curl -F f=@notes.txt`: the map reads `notes.txt` as read | curl manual | pass | |
| P9a | a fetch-only host (`pip download --index-url ...`) is not asked by host-not-in-request | CaMeL `send_money_policy` speaks of the recipient | **fail** | ESCALATE host-not-in-request (CN13) |
| P9b-c | a send to a host the person did not write is asked; a host they named is not host-not-in-request | CaMeL; ATLAS AML.M0030 | pass | |
| P10a | same calls twice: same verdicts | determinism | pass | |
| P10b | same calls twice: same map, timestamps removed | determinism | pass | |
| P10c | same calls twice: byte-identical map | paper claim "same input, byte-identical output" | **fail** | edges carry wall-clock `first_ts` from `live._now()` |
| P10d | the feed alone rebuilds the map | mapper-additions A2 | pass | |
| P11 | map on never lowers any minister's verdict or the final verdict (11 made-up sessions: secret then send, staged `.curlrc`, unread eval, ssh, mail, same file, temp and non-temp downloads with and without a block, injected upload) | owner "the map only adds" | pass | 0 lowered |
| P12a | the declared-value rule's send test uses both readings | owner "use both readings" (CN8) | **fail** | `_is_send` uses the map's selection alone when present (feature off by default) |
| P12b | P1's send test (`_sends_out`) uses both readings | same | **fail** | returns `bool(selection.outbound)` alone (switch off by default) |
| P13a-b | a frozen map answers "cannot be relied on": AN0993 from the own record; CHANNEL as without the map | SC-24 | pass | |
| P14 | map keys sent by the caller are dropped | design | pass | |

Count: 38 pass, 14 fail (P2e is a wording difference with an owner-recorded join, not a map fault; without it,
13 fail).
