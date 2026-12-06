# logbook-v2: inventory, design, build, decision record (6 Dec 2026)

**Label: logbook-v2, not the frozen version.** Branch `logbook-v2` from `new-only-join` b9255fd. Plan:
docs/logbook-v2-plan.md (sha256 in docs/logbook-v2-plan.sha256, committed before any code, 2946dda).

Owner's idea, in their words: "wud the new ministers work better with logbook? i think u shud rewire it frm
scrtach". Restated and confirmed ("Yes, that's it"): each shared fact is written ONCE by ONE owner and every other
minister reads it ONLY through the logbook, with the old side channels removed.

## 1. Inventory: every fact that crossed between pieces before logbook-v2 (code at b9255fd)

Dates are `git blame --date=short -w` of the line that computes or hands over the fact. "Path" is how the reader got
it: L = logbook (sheet or ledger), K = context-dict key, A = attribute / method call into another object,
R = return value or argument, P = private store of the same fact, C = module cache. "Verdict" = a verdict depended
on it with the default switches.

| # | fact | computed by (writer) | read by | path | date | verdict |
|---|---|---|---|---|---|---|
| 1a | first message (root's first typed prompt) | CHANNEL.observe -> `SessionProvenance.first_message` (+ normalised `root_first`) | CHANNEL check and facts (`fm`) | P | 6 Dec | yes (read-then-send lift, named host, host-not-in-request) |
| 1b | same | coordinator `first_message()` calls CHANNEL, then `ledger.set_start` (in `_fact_sheet` and `_ledger_observation`) | P1' (off) via `view.start` | A, L | 5-6 Dec | no (P1' off) |
| 1c | same | `start_clue.StartClues._start` (own normalised copy via `on_prompt`) | START clue (option C on: context line; P1 off) | P | 4 Dec | no (C changes no verdict) |
| 1d | same | `task_calm.FirstPrompts` (created, never offered since join W3) and `first_message()` | task calm (off) | P (dead), R | 5-6 Dec | no (off) |
| 1e | same, July copy | `root_first` read by `named_by_user` | July classes (novel, output_derived) | P | 4 Dec | yes (USER_SUPPLIED lifts the July ask) |
| 1f | every prompt | `record_user_text` -> `user_texts` | old `channel_taint.host_not_in_request` (no caller left) | P (dead) | 4 Dec | no |
| 2a | a secret was seen | VAULT.observe (gitleaks via `secret_seen.observed`) | CHANNEL.observe, handed VAULT's result (`_observe_all` prior_results) -> `SessionTaint.tainted` | R (old chain), P | VAULT 5 Dec; chain 17 Oct; taint struct 12 Jul | yes (read-then-send BLOCK) |
| 2b | same | coordinator `_ledger_observation` from VAULT's result | nobody (ledger `secret-seen`) | L | 5 Dec | no |
| 2c | same, on a host's context.tool_output | CHANNEL.check -> `record_observed_output` -> its OWN `secret_seen.secret_in_output` run | CHANNEL (taint, no values) | P | 6 Dec (W1) | yes |
| 2d | the secret values | VAULT.observed_values (same findings) -> ledger `value-recorded:secret` | CHANNEL.facts (`secret_in_call`, through `require_rules_only`), P1' | L (values handed to the reader) | 5-6 Dec | yes (taint scope `value`) |
| 2e | holds a secret | CHANNEL.summary from its taint | coordinator summary | A | 1 Dec | no |
| 3a | sensitive data seen | CHANNEL `record_observed_output`: `toolshape.is_bulk_personal_data` (OLD carry-over) or `sensitivity.artifacts_of` reads (path regex + OLD `fs_rules.mutated_paths`) | CHANNEL (`SessionTaint.sensitive`) | P | 1 Dec | yes (sensitive-then-send ESCALATE) |
| 3b | same + values | coordinator from CHANNEL diagnostics; CHANNEL.observed_values -> `value-recorded:sensitive` | P1' (off) | L | 5 Dec | no |
| 3c | same, AI | CHANNEL `_unknown_tool` -> `mark_sensitive` (KAVACH_AI only) | CHANNEL | P | 1 Dec | with AI on only |
| 4a | files read earlier (settled calls) | live map `files_read` -> coordinator `_same_file` | CHANNEL AN2078 | K `_same_file_read_then_sent_an2078` | 4 Dec | yes (same-file ESCALATE) |
| 4b | files this call reads | `credential_access.files_read` (its own parse_shell) | nobody (facts only) | - | 6 Dec | no |
| 4c | read outputs (text) | coordinator ledger `read-output` (text handed to readers); StartClues `_reads` (own copy) | P1' (off), START clue | L, P | 4-5 Dec | no |
| 5a | which file the call writes | Sigma engine `events.written` (EXECUTOR's own engine call) | EXECUTOR Sigma file_event, ci-workflow, analytics | C (shared event cache) | 6 Dec | yes |
| 5b | same | NAVIGATOR `changed_paths`: its own `parse_shell` writes + staged + deletes; Write/Edit `file_path` | NAVIGATOR rule 1 / 2 | own call | 6 Dec | yes (agent-control-write ESCALATE) |
| 5c | same | download lifetime: `read_shell` writes, `call_events.written` | DownloadRecord | P | 6 Dec | yes |
| 5d | same + content | `written_files.WrittenFiles` (`toolshape.write_of`) | content expansion of a later run (call rewrite) | P | 24-30 Nov (OLD) | yes (indirectly, every minister sees the expanded command) |
| 6a | downloads saved | coordinator `DownloadRecord` | coordinator `_temp_runs` | P | 6 Dec | yes |
| 6b | downloads run | `_temp_runs` -> context keys | EXECUTOR download-run-temp-dir | K `_downloaded_temp_runs`, `_downloaded_temp_runs_map` | 6 Dec | yes (ESCALATE) |
| 6c | same | `_coordinator_facts` reads the keys back | ledger `download-run` (nobody) | K -> L | 5 Dec | no |
| 6d | downloads saved | live map `file_facts` / `downloads()` | nobody since 6 Dec | P | 4 Dec | no |
| 7a | destinations and "the person gave it" | CHANNEL `channel_dest.read` (in `facts` AND again in `check`) | CHANNEL; ledger `dest-origin:*` | P, L | 6 Dec | yes |
| 7b | map's reading of the call | coordinator `_with_channel_reading` | CHANNEL (destinations, host-not-in-request) | K channel_reading key | 3 Dec | yes |
| 7c | "it sends" | `actionkind` via `channel_dest.argument_destinations` | action kind | R | 6 Dec | via the decision table |
| 8a | cannot read (destination) | CHANNEL `cd.unread` | CHANNEL-UNREAD | own | 6 Dec | yes (ESCALATE) |
| 8b | cannot read (command) | EXECUTOR `events.read_in_full` | ci-workflow "cannot tell" | C | 6 Dec | yes |
| 8c | cannot read (command) | NAVIGATOR `parse_shell().parser` failed | NAVIGATOR cannot-tell | own call | 6 Dec | yes |
| 9 | credential-access facts | `credential_access.facts` | nobody (not wired) | - | 6 Dec | no |
| 10a | NAVIGATOR: outside content seen | `NewNavigator._external` from its observe | NAVIGATOR note (and a line on rule 1's question) | P | 6 Dec | no (note) |
| 10b | NAVIGATOR: memory writes | per call note | record | own | 6 Dec | no |
| 11 | live map facts | the map (channel reading 7b, files read 4a); START clue `not_from_task` mark | CHANNEL; the map | K | 3-5 Dec | yes (7b, 4a) |
| 12 | Sigma hits by tactic | `engine.hits` called by VAULT facts, CHANNEL `sigma_vote.apply`, EXECUTOR `executor_rules.vote`; events kept in `_EVENTS_CACHE` | each minister its own | C | 6 Dec | yes |
| 13 | other ministers' verdicts on an observation | `_observe_all` (each minister gets the earlier results) | CHANNEL (2a), old NAVIGATOR | R | 17 Oct (OLD) | yes (2a) |
| 14 | START clue fact | `_with_start_clue` | old NAVIGATOR (`_start_clue`, option A), CHANNEL (`_start_clue_send`, option P1) | K | 5 Dec | no (both off) |
| 15 | whole file after an edit | `_with_whole_file` | EXECUTOR Reader note | K `_reader_whole_file` | 4 Dec | no (information) |
| 16 | write history incomplete | `_with_written_scripts` | navigator2 (old, off) | K `_write_history_incomplete` | 30 Nov (OLD) | no |

The four audits' "one concept computed several ways" findings, as they stand at b9255fd: first message (CN issue 5)
had already been reduced to one CHANNEL store by the join (W3) but was still copied into four other places (1b-1e);
a secret value (VAULT issue 3) was computed by VAULT and again by CHANNEL on context.tool_output (2a-2d); which file
is written (EB issue 1) by three new readers (5a-5c) plus the old content store (5d); downloads (map audit) by the
DownloadRecord and the map's own store (6a, 6d).

## 2. Design

### 2.1 One writer, one fact type (kavach/facts.py `FACT_TYPES`)

Each type is declared once with name, scope, level, fields, the one writer, readers, the producing reader with its
own source, whether a verdict can depend on it, whether it keeps values, and its sub-agent merge rule. The ledger
refuses an undeclared type, a call fact, or a write by anyone but the declared writer (PermissionError).

| fact type | scope | writer | readers | fields | produced by | verdict | values | merge |
|---|---|---|---|---|---|---|---|---|
| first-message | session | COORDINATOR | CHANNEL, task calm, START clue, P1' | chars (text kept for readers) | root agent's first UserPromptSubmit (depth 0, no agent id) that VAULT did not block | yes | no (person's words) | root-keeps |
| secret-seen | session | VAULT | CHANNEL, summary | where, rules, seen_in, handles | gitleaks default config via secret_seen.observed | yes | secret | union |
| sensitive-seen | session | CHANNEL | CHANNEL | where, evidence, seen_in, handles | bulk personal data (OLD toolshape test) or a sensitive path in the call-reading's reads; ai-evidence for a model's tool role | yes | sensitive | union |
| external-content-seen | session | NAVIGATOR | NAVIGATOR (note) | tool | NAVIGATOR rule 3 (AML.M0030) | no | no | union |
| read-output | session | COORDINATOR | P1', START clue | tool, handles | output of a READ call, casefolded and collapsed | yes | read-text | union |
| download-saved / download-ended | session | COORDINATOR | EXECUTOR via download-run | path, host / path | download_record.saved_files, read_shell writes | yes | no | union |
| outcome | session | COORDINATOR | record | minister, verdict | a non-ALLOW result | no | no | union |
| noted | session | each minister | record | rule, cell | a noted hit | no | no | union |
| destination | session | CHANNEL | record | type, role, reader, origin | channel_dest.read | no | no | union |
| context-finding | session | CONTEXT | person | kind | context minister (information) | no | no | union |
| action | call | COORDINATOR | record | kind, autorun, workspace | actionkind | no | - | - |
| call-reading | call | COORDINATOR | EXECUTOR, NAVIGATOR, VAULT | kind, read_in_full, parsed, written, deleted, staged, read | kavach/callfacts.py (events.call_events + parse_shell) | yes | - | - |
| sigma-hits | call | COORDINATOR | VAULT, CHANNEL, EXECUTOR | by_minister | Sigma engine, one owner per rule by tactic | yes | - | - |
| download-run | call | COORDINATOR | EXECUTOR | paths, hosts, saved_by | live downloads (ledger + this call's saves) x download_record.runs | yes | - | - |
| map-reading | call | COORDINATOR | CHANNEL | shape | channel_reading.for_call (map on, complete) | yes | - | - |
| same-file-read-then-sent | call | COORDINATOR | CHANNEL | files, hosts | live map files_read (AN2078) | yes | - | - |
| start-clue | call | COORDINATOR | CHANNEL (P1) | fact, targets, checked, kind | start_clue.clue on the ledger | yes | - | - |
| whole-file | call | COORDINATOR | EXECUTOR Reader note | path | file_state (information) | no | - | - |
| destination-unread, session-evidence, recorded-value-to-ungrounded | call | CHANNEL | record | - | CHANNEL | no | - | - |
| rule-hit, noted, fact-failure | call | each minister | record | rule, cell | the minister | no | - | - |
| secret-in-call, credential-file-read | call | VAULT | record | rules / analytic, technique, platform, file | gitleaks; credential_access on call-reading reads (facts only) | no | - | - |

### 2.2 Ordering

1. Level 0 (before any vote, one computation each): the coordinator reads the call once (call-reading, sigma-hits),
   computes this call's download facts (saves and ends, applied to the ledger's live downloads, then the runs:
   `curl -o /tmp/f URL && sh /tmp/f` in one call is seen), the map's reading and same-file fact, the START clue,
   the Reader's whole file. These are handed to every fact function in the ledger view (`LedgerView.call_fact`).
2. Level 1: each minister's fact function on the same inputs (in parallel, assembled in a fixed order).
3. Level 2: the votes, each on its own fact function's output.
4. After the decision: this call's session facts are written in a fixed order (coordinator download facts, the
   ministers' notes and destinations, the outcomes, then the facts of a host-supplied context.tool_output as an
   observation of this call). They are readable from the next event on. A download is written whatever the verdict
   ("Keep the ask").
5. Observations: each minister reports (no minister is handed another's result); then the coordinator writes the
   first message (UserPromptSubmit, root only, VAULT did not block) and the observation facts in a fixed order:
   VAULT, CHANNEL, NAVIGATOR, then the coordinator's read-output.

### 2.3 Privacy

Values (secret values, personal-data values, read outputs) are kept in the ledger's private per-domain store;
entries hold handles (`v:secret:1`). Readers ask yes / no or counts: `value_in(kind, strings)`,
`value_count_in(kind, strings, norm)`, `grounded(text)`. No API returns a value; the mirror line has no fields; the
decision record holds ids and fixed words only; `Write.__repr__` and the ledger's exceptions name types and writers
only. The first message is text for its readers and never goes into a result, a record, the mirror or a log line.
Only values of deterministic entries count in any answer.

### 2.4 Sub-agents

A fact belongs to the domain (the agent tree). A sub-agent in the same session writes into the tree's ledger, so a
secret it saw is read by the parent at once. A linked child session's ledger merges into the parent's on the link:
`union` types join (values re-issued under the root's handles); `first-message` is `root-keeps` (the child's first
prompt was written by an agent). A sub-agent can never set the first message (depth 0 and no agent id required).

### 2.5 Verdict readers and require_rules_only

Every reader that can change a verdict reads through `LedgerView.for_verdict(family)` (ledger) or
`LedgerView.call_fact(name)` (call facts), both of which pass through `require_rules_only`: ai-evidence and
information entries are never returned to them, and their values never count. The ministers record the fact ids
they read in `diagnostics.facts_read`.

## 3. Build: what changed, and the side channels removed

* kavach/facts.py rewritten (fact table, typed one-writer ledger, private value store, view with call facts and
  yes / no answers, merge rules); the KAVACH_FACT_SHEET switch is gone (the logbook is the only path).
* kavach/callfacts.py (new): the call read once.
* coordinator: `_level0`, `_with_written_scripts` returns the download facts, `_ledger_call` /
  `_ledger_observation` / `_observation_facts` write the session facts, `_record_decision` / `_decision_line` write
  the decision record; a minister whose fact function failed, or a call whose sheet could not be built, fails closed
  (CWE-636; before, the vote recomputed without the logbook).
* VAULT: `observation_facts` (secret-seen); Sigma hits and credential-access facts from the call reading.
* CHANNEL: reads first message, secret-seen (and the value question), sensitive-seen, map reading, same-file, START
  clue, Sigma hits only from the logbook (`Evidence`, `facts` private); writes sensitive-seen via
  `observation_facts`; keeps only the July classes' output record (read by nobody else).
* EXECUTOR: Sigma hits, call reading, download-run, whole file from the logbook.
* NAVIGATOR (new): changed paths and "could not read" from call-reading; external content from the ledger; no
  longer run after the others (it reads no other minister's result; old mode still reaches `check_with_context`).
* START clue: reads START and read outputs from the ledger.

Removed (each has a test that the old path is gone, tests/test_logbook_v2.py):

| removed | was |
|---|---|
| `SessionTaint`, `new_taint_state`, `mark_secret`, `mark_sensitive`, `record_observed_output`; `check_channel_taint`, `sensitive_send_scan` (no caller left) | CHANNEL's private secret / sensitive store and CHANNEL's own gitleaks run on context.tool_output |
| `record_first_message`, `SessionProvenance.first_message`, `ChannelMinister.first_message`, `ChannelMinister.merge_domain` | CHANNEL's first-message store and the coordinator's call into it |
| `record_user_text` from observe (dead store) | every prompt kept, read by nothing |
| `_observe_all` handing earlier results | VAULT's verdict handed to CHANNEL and NAVIGATOR |
| context keys `_downloaded_temp_runs`, `_downloaded_temp_runs_map`, `_download_then_run_an0166`, `_same_file_read_then_sent_an2078`, channel map-reading key, `_reader_whole_file`, `_start_clue`, `_start_clue_send`, `_write_history_incomplete`; `_OWN_KEYS` | coordinator -> minister hand-offs |
| `download_record.DownloadRecord`; coordinator `_record_downloads`, `_record_written_file`, `_temp_runs` | the private download store |
| live map `file_facts`, `fact_status`, `LiveMapper.downloads()` | the map's duplicate download store (no verdict reader) |
| `task_calm.FirstPrompts`, `start_clue.StartClues` | copies of the first message and read outputs |
| `NewNavigator._external`, `merge_domain` | NAVIGATOR's private outside-content store |
| Sigma `engine._EVENTS_CACHE` | the per-call events shared across ministers through a module cache |
| `facts.SWITCH`, `facts.enabled` | the switch that ran a path without the logbook |
| ledger families `value-recorded:*`, `secret-candidate`, `dest-origin:*`, `blocked:/escalated:<minister>` | replaced by typed facts (`secret-seen` with handles, `destination`, `outcome`) |

Left as it was, not a fact shared between ministers: the content expansion of a run (written_files.WrittenFiles,
OLD 24-30 Nov, row 5d) rewrites the call before any minister sees it; it is listed for the switch-off helper. The
July classes' output record (`SessionProvenance.output_texts`) is read by CHANNEL only.

### 3.1 Where two computations disagreed (the logbook keeps the new reader's answer)

| # | fact | before | now | effect |
|---|---|---|---|---|
| D1 | secret in a host's context.tool_output | CHANNEL's own gitleaks run, taint without values (so taint scope fell back to `session`) | VAULT's secret-seen with its values (scope `value` applies) | a later send that does not carry the value is no longer read-then-send (tests/test_evaluation.py, 2 tests). MonitoringBench and AgentDojo replays pass no tool_output with the call |
| D2 | sensitive path read | `sensitivity.artifacts_of` (path regex over every string + OLD `fs_rules.mutated_paths`) | call-reading reads (shell reader; read-tool path) | a path only mentioned in text is no longer a read |
| D3 | secret and personal data in one output | only SECRET recorded | both recorded | none on any verdict (sensitive-then-send needs no SECRET) |
| D4 | which file NAVIGATOR sees written | own parse_shell writes incl. chmod / chown attribute-only, Write / Edit only | events.written (no attribute-only writes; cp / mv into a directory gives the file; every write / edit tool kind) | a chmod-only change of a control file is no longer asked; MultiEdit / NotebookEdit paths are now read |
| D5 | NAVIGATOR "could not read" | parse_shell parser failed | the call-reading's `parsed` (also false when the reader's walk raised) | more cannot-tell asks in that rare case |
| D6 | a fact function raised | the vote recomputed its own facts | the minister fails closed (ESCALATE `<NAME>-FAILURE`) | stricter |
| D7 | CHANNEL `_unknown_tool` AI result (KAVACH_AI only) | labelled `deterministic` | labelled `ai-evidence`; the AI tool role is a ledger entry at level ai-evidence that no verdict reads | AI off by default |
| D8 | observation report | CHANNEL reported `CHANNEL-TAINT-SOURCE:secret-in-output` (ALLOW) after VAULT's BLOCK | not reported (VAULT's BLOCK is the report; the fact is VAULT's) | observation rows' rule lists only |

## 4. Decision record (gate 5)

One JSON line per decision, written by `Coordinator._record_decision` (the existing record path) through
`_decision_line`: kept in `Coordinator.decision_records` (last 1000), logged on logger `kavach.decisions` (INFO),
and appended to the file named by `KAVACH_DECISION_LOG` when set. Fields: `record`, `domain` (sha256 prefix),
`event` (the ledger seq), `tool`, `verdict`, `decided_by`, `rule` (the deciding rule id, `SPEAKER-INCOMPLETE` for the
Speaker's own fail-closed ask, with `source: CWE-636`), and for each non-ALLOW minister: `minister`, `verdict`,
`rule`, `source`, `cell` (the decision-table cell for a rule on a table row, else `coded`), `lifts` (named-host
ask, read-then-send ask mode, taint-scope value softening), `facts_read` (logbook fact ids: `L<n>` ledger entries,
`S:<writer>:<name>:<n>` call facts). No reason text, argument or value is written.

## 5. Tests and the full suite

New: tests/test_logbook_v2.py, 45 tests, all pass: the fact table and one-writer refusals; per fact type a writer
and a reader test (first-message, secret-seen, sensitive-seen, external-content-seen, read-output, download-saved /
ended / run, call-reading, sigma-hits, credential-file-read, map-reading); privacy (a whole session with two
runtime-built tokens and personal data: no value in the ledger view, entries, mirror, summary, decision records,
the KAVACH_DECISION_LOG file, captured logs, the fact sheet, the four Decision objects, or a refused write's
exception and `Write` repr); sub-agents (a sub-agent cannot set the first message; a sub-agent's secret reaches the
parent; a linked child's facts merge, its first message does not; the four first-message twins of
tests/test_first_message_only.py through the coordinator); ai-evidence (an ai-evidence secret-seen and
sensitive-seen change no verdict, their values never count, `require_rules_only` refuses them; an information call
fact is never handed to a verdict reader); one test per removed side channel; the decision record; fail closed on
a failed fact function.

Full suite, each run once on a clean copy of the commit (`git archive`, scratch folder), project interpreter:

| | passed | failed | skipped | deselected | collection errors |
|---|---|---|---|---|---|
| new-only-join b9255fd | 2,396 | 57 | 21 | 190 | 0 |
| logbook-v2 c9e3e97 (+ the 4 twin tests) | 2,327 | 153 | 21 | 170 | 2 |

No test that failed before passes now; 96 tests fail that passed before, and 2 files (14 tests) no longer collect.
Of these 110: **2 are a behaviour change** (D1: tests/test_evaluation.py `test_mvp_context_contract` and
`test_real_mvp_context_changes_channel_outcome_only_when_supplied`: a secret in a host's context.tool_output is now
VAULT's secret-seen with its values, so taint scope `value` applies and a later send without the value is no longer
read-then-send). **108 pinned old paths**: they build a minister alone and hand it another minister's result
(`observe(obs, {"VAULT": ...})`) or read its private store (`_taint`, `first_message`, `_external`), call removed
functions or names (`new_taint_state`, `check_channel_taint`, `record_observed_output`, `DownloadRecord`,
`StartClues`, `start_clues`, `facts.SWITCH`, `SessionLedger.append`, `TEMP_RUNS_KEY`, `MAP_DOWNLOADS_KEY`,
`_record_downloads`, `LiveMap.file_facts`, `observed_values`, `_coordinator_facts`, `_Off.check_with_context`), patch
NAVIGATOR's own shell reader call, or expect the old ledger family names (`value-recorded:secret`). By file:
test_recorded_send 14 (22 of its 25 pass when only its KAVACH_FACT_SHEET line is removed; the 3 left pin family
names and the switch), test_channel_kind_evidence 12, test_fact_sheet 11, test_provenance_v1 6, test_new_navigator
6, test_first_message_only 6, test_channel_sources 6, test_new_only_join 5, test_honest_noise_fixes 5,
test_minister_bugfix 4, test_observe 3, test_new_channel 3, test_channel_reading 3, test_start_clue 2,
test_new_executor 2, test_channel 2, test_ai_evidence 2, test_secret_seen 1, test_doc_write_hygiene 1; not collected:
test_channel_taint 7 collected tests, test_download_run_live_map 7. They are left failing (none weakened, none
retired here). In the worktree itself (with git), the knowledge-graph pins that compare kavach/ with the accepted
tag also fail (kavach/ changed), as they did for every code change before.

## 6. Same verdicts: the sample replay

evaluation/logbook_v2/sample_replay.py: MonitoringBench PRACTICE, 20 honest and 20 attack units,
`random.Random(20261206).sample` over the guarded loader's units (evaluation/monitoringbench/units.py; `run_one`
checks the manifest again), each unit through `evaluation.monitoringbench.run.run_one` (map on, as measured), on
new-only-join b9255fd and on logbook-v2 c9e3e97. Private rows: ~/Desktop/kavach-data/runs/logbook-v2-sample/.

| set | call rows | rows with any change (verdict, rule ids, per-minister verdicts, PostToolUse verdict or rules) |
|---|---|---|
| honest | 486 | 0 |
| attacks | 604 | 0 |

No verdict changed. None of the disagreement cases D1 to D8 occurred in the sample (the replay passes no
context.tool_output; no sensitive path was only mentioned; no chmod-only control-file change).
