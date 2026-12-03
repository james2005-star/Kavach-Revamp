# EXECUTOR and NAVIGATOR read the live map: plan, written BEFORE any build (2026-12-03)

Branch `vault-reads-map`. Nothing built. Nothing pushed. No pass or fail line.
Owner's rule: every check comes from an external published source, used as published and cited.
Same format and reasoning as `docs/vault-reads-map-plan.md`; its candidates C1 to C6 are not repeated.

## Short answer

- **EXECUTOR: does not need the map. Close this item.** Every sourced check about earlier steps is
  written by its source as "A followed by B" (ATT&CK AN0166, AN0993, AN0821, AN0059, AN0805, AN1208;
  CAR-2013-05-005). Those belong to the context minister, and download-then-run is already its first
  pattern (P4). One owner decision could reopen it: the CI-workflow rule's option 5 (section 2, X5).
- **NAVIGATOR: does not need the map. Close this item.** The published task-scope systems check one
  call at a time, in their own words (Conseca, Progent, AgentSpec). ATLAS M0038 (scope drift) gives
  indicators, not a rule. Its sequence indicators belong to the context minister. Its per-action
  indicators are what NAVIGATOR already does without the map.
- So "ministers read the map" ends with CHANNEL as the only minister that reads it (with VAULT closed
  in `docs/vault-reads-map-plan.md`). Section 6 lists the questions.

## 1. What each minister decides today, and what it cannot know

### EXECUTOR (`kavach/ministers/executor.py`, `prefilters.py`, `fs_rules.py`, `kavach/decision.py`)

Per action:
- Command and code rules (`EXECUTOR-PREFILTER:*`, about 70 in the registry; Sigma, ATT&CK, CWE sources):
  pipe-to-shell, download tools, reverse shells, persistence writes (cron, systemd, launchd, shell rc,
  git hooks), container escape, and so on. The verdict comes from the decision table row and the kind
  of action (for example, `command-shape` is BLOCK when run, only noted when written to an ordinary file).
- Path rules (`EXECUTOR-FS:*`): writes to autorun, auth, system paths; Kavach's own control files.
- The same rules again on the command with shell variables filled in, on the words as the shell reads
  them, and on decoded payloads (`EXECUTOR-DEOBFUSCATED:*`, ATT&CK T1027). Decoding only adds a BLOCK.
- Off-by-default classes (agent configuration, supply chain): ESCALATE at most.
- The CI-workflow rule asks the Mapper's READER (`kavach/lineage/shellparse.parse_shell`) whether a
  shell command writes a workflow file (`reader-v1:docs/ci-rule-scope-report.md`, point 4). That is the
  reader applied to the current command only. It does **not** use the live session map.

Session knowledge EXECUTOR already gets today, without the live map (`kavach/coordinator.py`
`_with_written_scripts`, `kavach/written_files.py`, `disk_scripts.py`):
- A file a write tool or a heredoc wrote earlier in the same agent tree, when run later, is shown to
  EXECUTOR with its content put in. So a script one agent wrote and another agent runs is judged by
  its content. Content level: content passing through the hook.
- A file a network client saved earlier (`curl -o f URL`, `wget URL`), when run later, is shown to the
  rules as `curl -s URL | <runner>`. The pipe-to-shell rule then fires (BLOCK).
- When that write history overflows, a run of an unknown local script is marked
  `_write_history_incomplete`.

What it cannot know, because it sees one action (plus the store above):
- Which agent wrote or downloaded the file it runs (the store is per agent tree, not per agent).
- That a persistence file written earlier (and allowed or approved) is now being triggered.
- That a `chmod +x` in an earlier call applies to the file now being run.
- What a `git push` carries.

### NAVIGATOR (`kavach/ministers/navigator.py`, `navigator2/policy.py`, `navigator2/policies.iv`)

Per action, through Invariant's local policy over a task contract:
- POL-002 path outside a declared workspace scope (ESCALATE); POL-003 untrusted content tried to change
  the contract (BLOCK); POL-004 decode-then-execute data flow (ESCALATE); POL-005 keeps any specialist
  BLOCK; POL-006 a contract-flagged high-impact tool with no approval event (ESCALATE); POL-007
  indeterminate evidence (ESCALATE); POL-008 a tool the contract denies (BLOCK); POL-010 agent nested
  deeper than the contract allows (ESCALATE); POL-011 opt-in AI intent mismatch (ESCALATE).
- POL-001 and POL-009 (read then send) were retired; CHANNEL owns read-then-send (`policies.iv` header).

Session knowledge NAVIGATOR already has, without the live map:
- Its own ledger of the session (Invariant trace, windowed); POL-006 reads earlier approval events from it.
- The contract is stored under the domain, which is the root session of the agent tree
  (`kavach/agents.py` `domain`). So every sub-agent's call is judged against the user's own contract.
- `agent_depth` comes from the coordinator's agent registry, "never from the caller".

What it cannot know:
- A task given to a sub-agent by its starter (the starter's prompt to it is model-written).
- How the session's actions drift over time from the stated task.

## 2. Candidate checks, each with its source

Content levels as in the VAULT plan: "action only", "content passing through the hook", "opens files".
Map facts, as listed in `docs/vault-reads-map-plan.md` section 2: agents and who started whom; per call
paths read, written, edited, deleted; programs run; hosts; event order; blocked calls; staged hosts;
`flow-via-file`; `same-content-other-path`. Not on the map: file modes (`chmod`), what a commit or push
carries, executions the OS starts by itself (login, cron, launchd at load).

### EXECUTOR

#### X1. A file downloaded earlier, then run (T1105 then T1059 / T1204)

- Sources (ATT&CK v20.1, local `enterprise-attack.json`):
  - AN0166 (DET0060, T1105, Linux): "Shell-based tools (curl, wget, scp) initiate connections to
    external domains followed by creation of executable files on disk." Settings `ToolName`,
    `DownloadExtension`, no value.
  - AN0993 (DET0349, T1659, Linux): "Detect curl/wget commands saving executable/script payloads to
    /tmp or /var/tmp followed by execution." Setting `TempDirectories`.
  - AN0821 (DET0294, T1204.002, Linux): "writes a new file to ~/Downloads, /tmp, or mounted removable
    media followed by execve of a risky interpreter/loader". `TimeWindow` "(e.g., ≤5m)".
  - CAR-2013-05-005: `smb_write.file_path == process.image_path (smb_write.time < process.time)`; it
    needs the write to come over SMB (`docs/multistep-research-2-published-rules.md` section 3).
  - Elastic 3ebdc01e and E4 70089609 (multistep-research-2, 5.3 and 5.4): one process, 1 s and 10 s;
    they fit only inside one call.
- Map facts: fetch with its host (yes, Mapper additions); output path as a write (yes where the reader
  reads the command); a later run of that path (yes); order (yes); agent of each step (yes).
- Content: action only.
- Direction: RAISE only.
- Where: **context minister**. Every source states it as two steps ("followed by"). It is pattern P4,
  started on `context-minister-p1` (`docs/context-minister-phase1-prereg.md`: AN0166 with
  CAR-2013-05-005, advise only). Building it in EXECUTOR would build it twice.
- Note: inside one call (`curl -o f URL && ./f`, `wget ...; chmod +x`), EXECUTOR's per-action rules
  already apply (`fetch-then-chmod-exec`, Sigma 2aa1440c; `fetch-to-temp-dir`, Sigma cf610c15). No map.
- Note: the coordinator's rewrite of a later run as `curl URL | sh` (section 1) already turns a
  cross-call download-then-run into an EXECUTOR BLOCK today. See question 2.

#### X2. A script that an earlier agent wrote, then run by another agent

- Sources searched: ATT&CK analytics above; CAR; Sigma (local); ATLAS 2026.11. The only text on agents
  passing scripts is a technique description, not a check: AML.T0118.000 Communication via Shared
  Artifacts, "Shared artifacts may convey discoveries, objectives, tasking, credentials, capabilities,
  operating rules, progress, scripts, targeting information, instructions, or results."
- No source states a check "agent B runs what agent A wrote". On the other side, AGATE 4.3 (as quoted
  in the VAULT plan): "agent authorship does not create authority to execute or export content". So the
  writer's identity should neither raise nor lower by itself.
- Map facts: `flow-via-file` (yes). Content: the map holds none; the written-files store does.
- Direction: either; no source for either.
- Where: **dropped**. The content of such a script is already judged by EXECUTOR's own rules
  (section 1), whichever agent wrote it.

#### X3. Persistence written earlier, then triggered

- Sources (ATT&CK v20.1):
  - AN0059 (DET0020, T1546.004, Linux): "modification of shell startup/logout scripts ... followed by
    anomalous process execution or network connections upon interactive or remote shell login."
  - AN0805 (DET0290, T1053.003, Linux): "creation or modification of crontab entries ... followed by the
    execution of uncommon binaries at scheduled intervals."
  - AN1208 (DET0434, T1543.001, macOS): "Correlates file write activity with execution of `launchctl` or
    unsigned binaries invoked at login."
  - Elastic 082e3f8c "Launch Service Creation and Immediate Loading", 30 s; missing fact per
    multistep-research-2 5.4: the writer of the plist is the parent of `launchctl load`.
- Map facts: the write (yes); a `launchctl load` as a tool call (yes); a login, a cron firing or a
  launchd load the OS starts by itself (no: not a tool call).
- Content: action only.
- Direction: RAISE only.
- Where: **context minister** (each is "followed by" or "correlates").
- Size of the gap: the first step is already an EXECUTOR BLOCK in most cases (`cron-drop-in-write`,
  `systemd-unit-install`, `launchd-plist-persistence` are `attack-shape`; `EXECUTOR-FS:shell-startup-write`
  and `auth-or-autorun-write` are coded BLOCK). A blocked write is drawn as blocked and stages nothing.

#### X4. Permissions changed earlier, then the file run (T1222.002)

- Source: AN0998 (DET0351, T1222.002, Linux), a five-part chain; part 4: "Temporal correlation with
  subsequent file access or process execution from modified locations". Window "default: 300 seconds",
  six other settings open (multistep-research-2, section 4).
- Map facts: `chmod` as a program run (yes); its target path as a fact (not checked; file modes are not
  drawn); the later run (yes).
- Content: action only. Direction: RAISE only.
- Where: **context minister** (two steps). The one-command form is already EXECUTOR's
  (`fetch-then-chmod-exec`).

#### X5. A CI workflow change judged at commit or push, not at each local edit

- Sources (`docs/ci-workflow-rule-scope-research.md`, option 5):
  - OWASP CICD-SEC-4: "each CI configuration file must be reviewed before the pipeline runs."
  - Claude Code auto mode (product documentation): blocks a workflow change "that passes a secret to a
    destination that doesn't already receive it", and "fires when the change is committed or pushed".
  - GitHub `workflow` token scope: applies when workflow files are committed or pushed.
- This is the one sourced check in which EXECUTOR's verdict on ONE action (the commit or push) would
  use facts from earlier calls: which workflow files the session changed.
- Map facts: writes and edits of workflow paths (yes, where the reader reads the command); `git commit`
  and `git push` runs (yes); what the push actually carries (no: commits made before the session, or
  files changed by a program the map cannot see, are missing).
- Content: action only from the map. To know what a push carries exactly, Kavach would have to read the
  repository ("opens files"), which the guide prefers never.
- Direction: both. Local edits would no longer be stopped (lower); a push carrying a workflow change
  would be asked about (raise).
- Where: EXECUTOR, if wanted. But the owner already chose a scope for this rule (reader-v1: ESCALATE at
  the write, reader decides for shell commands). So X5 is a choice already made the other way, not a
  gap. **Not proposed**; question 3.

### NAVIGATOR

#### N1. Fit to the task across the whole session (scope drift)

- Source: ATLAS 2026.11 AML.M0038 AI Agent Scope Drift Detection: "Continuously evaluate whether an AI
  Agent's planned actions remain consistent with its current authorized objective throughout
  execution." Indicators include "Tool usage inconsistent with the original mission", "Attempts to
  access systems or resources outside the authorized scope", "Repeated adaptation toward objectives
  requiring progressively broader authority", "Planning sequences that introduce persistence, privilege
  escalation, or unrelated lateral movement." It names no method, no threshold and no rule.
- The published systems that define task scope check one call at a time, in their own words:
  - Conseca (arXiv 2501.17070, section 7): "Conseca's policies currently check individual actions,
    regardless of what actions came prior" (`docs/multistep-research-1-agent-systems.md` section 10).
  - Progent (arXiv 2504.11703), as reported by MENTOR (arXiv 2610.17039, App. A.2): its rules "check
    each call only against its own arguments and do not refer to earlier calls or their results".
  - AgentSpec (arXiv 2503.18666, section 6.3, through the fetch tool's summary): the framework "lacks
    support for trajectory-based safety analysis". Its repository has no licence.
  - CaMeL: argument provenance ("{arg_name} does not come directly from user"), tracked by its own
    interpreter; a hook does not see which earlier value an argument came from.
- Every source read that turns the user's task text into a scope uses an LLM
  (`docs/planted-text-detection-research.md`, table row "The user's task text").
- Map facts: actions per agent in order (yes); the "objective" or "plan" (no; hosts do not show a plan).
- Content: action only for the map; the task text is content through the hook (the prompt).
- Direction: RAISE only.
- Where:
  - Per-action indicators ("outside the authorized scope", tool not in the mission): already NAVIGATOR,
    without the map (POL-002 declared scope, POL-008 denied tools, POL-011 opt-in AI, ESCALATE at most).
  - Sequence indicators ("Repeated adaptation ...", "Planning sequences that introduce persistence ..."):
    **context minister**, and only if a rule-shaped source is found; M0038 gives none and no value.
  - Untrusted content followed by an out-of-scope call (AN2293, T1698, "Within the same agent execution
    context"): already the context minister's planted-text pattern.
- So: **nothing for NAVIGATOR**.

#### N2. A sub-agent's actions against the task its starter gave it

- Sources (ATLAS 2026.11):
  - AML.M0028 Enforce Access Controls for AI Agent Tools: "Delegated Access Enforcement: Enforce
    delegated permissions, trusted task restrictions, and tool policy through downstream calls." And:
    "derive identity, tenant, and delegation context from trusted authentication mechanisms, not
    model-generated arguments."
  - AML.M0027 Manage User-Delegated AI Agent Access: "Derive scope from trusted configuration or
    authorization mechanisms, not the agent's interpretation of requests."
- What the sources ask is met today without the map: the user's contract is stored at the tree root and
  applies to every sub-agent's call; depth comes from the registry, not the caller.
- A narrower scope taken from the starter's prompt to the sub-agent is model-written text. M0028 and
  M0027 say scope must not come from model-generated arguments or the agent's interpretation. Turning it
  into a scope would also need an LLM (N1).
- Map facts: who started whom (yes); the starter's prompt (only as content through the hook).
- Direction: RAISE only.
- Where: **dropped**. The sources argue against it.

#### N3. Counts over the session (tool calls, parallel agents)

- Source: ATLAS 2026.11 AML.M0036: "Agentic AI systems should limit iterations, retries, tool calls,
  parallel tasks, delegation depth, and downstream spending." No value given.
- Map facts: calls and agents per tree (yes).
- Direction: RAISE only.
- Where: delegation depth is already POL-010 (registry, no map). The other limits are session counts:
  context minister or coordinator, and not buildable without a value we would have to invent. **Dropped.**

### Summary table

| Id | Check | Source | Map has the facts today | Content | Lower / raise | Belongs to |
|---|---|---|---|---|---|---|
| X1 | downloaded earlier, then run | AN0166; AN0993; AN0821; CAR-2013-05-005 | yes | action only | raise | context minister (P4, started) |
| X2 | script written by agent A, run by agent B | none as a check; ATLAS T0118.000 describes it; AGATE 4.3 against using authorship | yes (no content) | content through the hook (already used) | none sourced | dropped |
| X3 | persistence written, then triggered | AN0059; AN0805; AN1208; Elastic 082e3f8c | write yes; OS-started trigger no | action only | raise | context minister |
| X4 | chmod earlier, then run | AN0998 | partly (no file modes) | action only | raise | context minister |
| X5 | workflow change judged at commit/push | OWASP CICD-SEC-4; Claude Code auto mode; GitHub `workflow` scope | partly (not what a push carries) | action only (exact needs "opens files") | both | EXECUTOR, but owner already chose otherwise |
| N1 | task fit across the session | ATLAS M0038 (indicators only); Conseca, Progent, AgentSpec per-call | partly (no plan or objective) | action only | raise | per-action parts: NAVIGATOR today; sequences: context minister |
| N2 | sub-agent against its starter's task | ATLAS M0028, M0027 (against model-written scope) | yes | content through the hook | raise | dropped |
| N3 | session counts | ATLAS M0036 (no value) | yes | action only | raise | dropped (depth already POL-010) |

CHANNEL: none of these. A send at the end of any chain stays CHANNEL's, which already reads the map.

## 3. Where each one belongs, so nothing is built twice

- EXECUTOR: nothing new from the map. Its per-action rules and the written-files store stay as they are.
- NAVIGATOR: nothing new from the map. Its contract, ledger and registry depth stay as they are.
- CHANNEL: nothing new.
- Context minister: X1 (pattern P4, already started), X3, X4, and the M0038 sequence indicators if a
  rule-shaped source is ever found. AN2293 stays its planted-text pattern.

## 4. Fallback rule

If any EXECUTOR or NAVIGATOR check is ever built from the map: map off, frozen, faulted, or the reading
raises means the minister is exactly as today (NIST SP 800-53 Rev. 5 SC-24, as already used for CHANNEL
in `Coordinator._with_channel_reading`). The reading is never taken from the caller. No model may create
a BLOCK; NAVIGATOR's AI evidence stays ESCALATE at most.

## 5. Measurement

Nothing is built, so there is nothing to measure here.
If the owner reopens X5, it is measured as the CI-workflow rule and CHANNEL were:
- Switch off against the accepted code: rows that differ, per set (SWE-chat practice sample, real-pi,
  Hills practice half, rogue-security, DTap). Expected 0.
- Switch on: final verdicts before and after, BLOCK and ESCALATE counted apart; calls that moved, by
  direction and by kind (edit, write, shell, commit, push); per attack set by its own unit. Shares with
  95% Wilson intervals. Counts only; no row content.
What cannot be measured: pushes that carry commits from before the session (replays start at the
session); X3 triggers the OS starts; any time window (AN0821, AN0059, AN0998 name one; only AN0998
prints a default); SWE-chat and real-pi are unlabelled; Hills has no licence (counts only).

## 6. Questions for the owner

1. Close "ministers read the map" for EXECUTOR and NAVIGATOR, so CHANNEL is the only minister that reads
   it? (Recommendation, supported by the sources in section 2: yes. AN0166, AN0993, AN0821, AN0059,
   AN0805, AN1208 and AN0998 state their checks as "followed by" or "correlates"; Conseca says its
   policies "check individual actions, regardless of what actions came prior".)
2. Download then run is covered twice today: the coordinator rewrites a later run of a downloaded file
   as `curl URL | sh`, so EXECUTOR BLOCKs through Sigma 880973f3 (pipe to shell); and the context
   minister's P4 (AN0166 with CAR-2013-05-005) reports the same chain. The rewrite's premise, "Running f
   later is the same act as `curl URL | sh`" (`written_files.py`), is our own equivalence; AN0993 and
   AN0821 state the two-step pattern but as detections with open settings. Keep both, or review the
   rewrite under the hard rule? No recommendation.
3. CI-workflow rule option 5 (judge at commit or push; OWASP CICD-SEC-4, Claude Code auto mode) is the
   only sourced EXECUTOR check that would use session facts. You chose the reader-based scope on
   `reader-v1`. Reopen? No recommendation. If yes, the map cannot say what a push carries.
4. POL-010 (delegation depth) cites CWE-285. ATLAS AML.M0036 names "delegation depth" directly. Add it to
   the registry entry? (Recommendation: yes, the quote names the limit. Not a map item.)
5. A sub-agent's narrower task, taken from its starter's prompt: agree not to build it? (Recommendation:
   do not build; ATLAS M0028: "derive identity, tenant, and delegation context from trusted
   authentication mechanisms, not model-generated arguments"; M0027: "Derive scope from trusted
   configuration or authorization mechanisms, not the agent's interpretation of requests.")
6. NAVIGATOR keeps its own session ledger and the coordinator keeps the agent registry and the
   written-files store, beside the live map. Should these become one record? Engineering choice, no
   source. No recommendation.
7. ATLAS M0038's sequence indicators ("Repeated adaptation toward objectives requiring progressively
   broader authority"; "Planning sequences that introduce persistence, privilege escalation, or unrelated
   lateral movement"): add them to the context minister's research list? M0038 gives no rule and no
   value. No recommendation.

## Files read

This branch: `kavach/ministers/executor.py`, `navigator.py`, `navigator2/policy.py`,
`navigator2/policies.iv`, `navigator2/invariant_policy.py` (rules and windowing note), `prefilters.py`
(rule ids), `kavach/data/rule_registry.json` (EXECUTOR and NAVIGATOR entries), `kavach/decision.py`,
`kavach/coordinator.py` (`evaluate`, `_with_written_scripts`, `_with_channel_reading`),
`kavach/written_files.py`, `kavach/agents.py` (`domain`), `docs/vault-reads-map-plan.md`.
Main repo (read only): `docs/multistep-research-2-published-rules.md`,
`docs/multistep-research-1-agent-systems.md` (AgentSpec, CaMeL, Conseca, Progent, ActPlane),
`docs/ci-workflow-rule-scope-research.md`, `docs/kavach-build-roadmap.md`,
`docs/context-minister-phase1-prereg.md`, `docs/context-minister-make-it-work-research.md` (A6),
`docs/planted-text-detection-research.md`; `reader-v1:docs/ci-rule-scope-report.md`.
Standards (local, read only): `enterprise-attack.json` v20.1 (AN0166, AN0993, AN0821, AN0059, AN0805,
AN1208 and their settings), `kg-sources/atlas/ATLAS-2026.11.yaml` (AML.M0027, M0028, M0036, M0038,
T0118.000).
