# VAULT reads the live map: plan, written BEFORE any build (2026-12-03)

Branch `vault-reads-map`, from `channel-fix`. Nothing built. Nothing pushed. No pass or fail line.
Owner's rule: every check comes from an external published source, used as published and cited.

## Short answer

I found no sourced check that needs the map AND belongs in VAULT.
Every sourced check that needs the map is a check on several steps of a session.
Those belong to the context minister, and most are already there (label tracker, step 3; declared list, step 4).
So the plan is: **build nothing in VAULT now**. VAULT stays a per-action minister.
The owner may decide otherwise; section 6 lists the questions.

## 1. What VAULT does today, and what it cannot know

What it does (files: `kavach/ministers/vault.py`, `kavach/ministers/prefilters.py`, `kavach/decision.py`):
- Path rules (V1 to V5): a credential path, a credential search, a cloud credential CLI, a browser or OS
  credential store, in the call's argument values or shell words. Decision table row `credential-path`:
  BLOCK, except a read-only access inside the workspace that sends nothing, which is only noted.
- Secret-value rules (V6): a secret in a known format (gitleaks rules, used as published) in the call. BLOCK.
- The gitleaks rule `curl-auth-header` for a bearer credential in a call. BLOCK.
- A secret value written into a prose document: ESCALATE.
- `observe`: a secret value in a prompt, tool output, sub-agent report or final answer: BLOCK.
- Optional AI evidence: can only raise to ESCALATE, never BLOCK.

What it cannot know, because it sees one action at a time:
- It cannot tell a secret the session itself just made (a generated key) from one it read.
- It sees a credential path only in the current action.
- It cannot tell that a credential file was copied, renamed or archived under another name earlier.
- It does not know which agent first touched a secret.
- It does not know that an earlier attempt on the same secret was blocked.
- It does not know which file a secret seen in tool output came from.

Two facts lower the size of these gaps:
- A copy, move or archive of a credential path is itself a VAULT BLOCK today in most cases
  (`cp`, `mv`, `tar` are not read-only programs, so the exception does not apply).
- A blocked call stages nothing on the live map. So a copy that VAULT blocked never exists on the map.

## 2. Candidate checks, each with its source

Content levels, as the project guide names them: "action only" (paths and programs, no content),
"content passing through the hook" (text that is already in a call or an output), "opens files" (Kavach
reads a file itself; the guide prefers never).

What the live map holds today (`kavach/lineage/live.py`, `agentmap.py`, `shellparse.py`):
agents and who started whom; per call, paths read, written, edited, deleted; programs run; hosts sent to or
fetched from; event order; blocked calls; staged hosts; `flow-via-file` (agent A wrote a path, agent B read
it later); `same-content-other-path` (same content hash, only for content passing through the hook).
It does NOT hold: which source path a written path was copied from (a `cp A B` gives "read A" and
"write B" in one call, not a pair); the member files of a `tar` archive (only the archive path is drawn);
which file a VAULT `observe` hit came from as a label.

### C1. A credential file read earlier, then copied, renamed or archived

- Sources.
  - ATT&CK v20.1 T1074.001 Local Data Staging: "Adversaries may stage collected data in a central location
    or directory on the local system prior to Exfiltration." Analytic AN0725 (DET0261, Linux): "Detects
    aggregation of files from different directories into /tmp, /mnt, or user-specified directories with
    archiving tools like tar or gzip." Its `UserThreshold` field has no published value.
  - ATT&CK T1560.001 Archive via Utility, analytic AN0832 (DET0298, Linux): "Detects execution of archiving
    utilities (tar, gzip, bzip2, xz, zip, openssl) followed by suspicious archive file creation." Its
    `TimeWindow` has no published value.
  - ATT&CK T1552.004, analytic AN1517 (DET0549, Linux): "User or script-based access to ~/.ssh or other
    directories containing private keys followed by unusual shell activity or network connections."
  - Tether (arXiv 2611.25599, saved copy): "Tether propagates the Sensitive label across each copy".
- Map facts: reads and writes per call (yes); the copy pair from-to (no); tar members (no); order (yes).
- Content: action only.
- Direction: RAISE only.
- Where: **context minister**. It is several steps (collect, stage, archive, then leave). The label tracker
  already passes a label to a written file (step 3, design A: "A written file takes its writer's taint")
  and step 4 says "a copy carries it". Building it in VAULT would build it twice.
- Note: the single-command shape (AN1517's example `tar ~/.gnupg`; Sigma `fa4aaed5-…` "Copy Passwd Or
  Shadow From TMP Path", T1552.001) needs no map. VAULT's path rules already see it per action.

### C2. A secret the session made itself versus one that was already there

- Sources searched: ATT&CK T1552.001 and T1552.004, ATLAS AML.T0055, AML.T0083, AML.T0098, gitleaks,
  CWE-312, CWE-522. None says that a secret made in the session is less sensitive.
- The one source that speaks to it says the opposite: AGATE 4.3, "agent authorship does not create
  authority to execute or export content."
- Map facts: the write of a key path and its order (partly: `ssh-keygen -f` output paths are not drawn
  as writes; not checked further).
- Content: action only.
- Direction: it could only LOWER alarms.
- Where: **dropped**. No source supports lowering; AGATE supports not lowering for export.

### C3. The same secret path touched by several agents

- Sources searched: ATT&CK, ATLAS, Sigma (local copy), CWE, AGATE notes. No source states a check on
  "several agents touched the same credential path".
- The map has the fact (`flow-via-file`, agent per call).
- Where: **dropped** as a check. Showing "which agent first touched it" as information is a reporting
  choice for the context minister, not a VAULT check (question 3).

### C4. A blocked secret read, then an attempt through another route

- Sources searched: ATT&CK analytics for T1552.*, Sigma correlation spec, AGATE.
- Closest published thing: AGATE 4.2, repeated effect: keys group "writes and edits by target path, web
  requests by host and path, shell requests by normalized command, and other tools by tool name and
  target values"; "A repeated key requests additional approval". A different route has a different key,
  so this does not cover "another route". It covers only the same key repeated, for every kind of action.
- Map facts: blocked calls (yes); paths of blocked calls (the blocked call is drawn, so yes).
- Content: action only.
- Direction: RAISE only.
- Where: **dropped for VAULT**. "Another route" has no source. AGATE's repeated-key check is about all
  actions, not secrets; if wanted, it is a context-minister or coordinator item (question 4).
- Also: a second route that names the same path is already caught by VAULT per action (its path rules
  search every argument value and shell word). A route that hides the path (a script that opens the file
  itself) is not visible to the map either.

### C5. A credential file read, then the credential used (read then use)

- Source: ATT&CK T1552.001, analytic AN0857 (DET0307, Linux): "File reads or process executions involving
  insecurely stored credential files (e.g., config files with password fields) by non-root or anomalous
  users followed by ssh authentication attempts." `TimeWindow`: "Time between suspicious file access and
  credential use", no value. macOS AN0858: "Terminal-based grep or open of plist/config files containing
  credentials, correlated with Keychain or system login attempts."
- Map facts: reads (yes), programs run (yes, `ssh`), hosts contacted (yes), order (yes). "Non-root or
  anomalous users": no (the hook gives no user).
- Content: action only.
- Direction: RAISE only.
- Where: **context minister** (two steps, a correlation). Added because the source supports it.

### C6. A file in which VAULT already saw a secret, later used by its path

- Sources: ATT&CK T1552.001: files "containing insecurely stored credentials", including "configuration
  files containing passwords for a system or service". Microsoft Purview (product documentation, as quoted
  in `docs/agate-for-context-minister-research.md` 10C): content matching can SET a label, and the label
  "stays with the content". The same note records: "Kavach has no published value for doing that on
  local files."
- Map facts: which path a read result came from (yes, per call); a VAULT `observe` hit tied to that path
  as a label (no).
- Content: content passing through the hook (VAULT already scans tool output).
- Direction: RAISE only.
- Where: **context minister label tracker**, if at all. It is a label rule. Open: the sourced shape is a
  product's admin-configured auto-labelling, not a published rule for local files (question 2).

### Summary table

| Id | Check | Source | Map has the facts today | Content | Lower / raise | Belongs to |
|---|---|---|---|---|---|---|
| C1 | credential file read, then copied, renamed or archived | T1074.001 AN0725; T1560.001 AN0832; T1552.004 AN1517; Tether | partly (no copy pair, no tar members) | action only | raise | context minister (label tracker has copies) |
| C2 | session-made secret versus pre-existing | none for lowering; AGATE 4.3 against | partly | action only | lower | dropped |
| C3 | same secret path, several agents | none | yes | action only | raise | dropped |
| C4 | blocked read, then another route | none; AGATE 4.2 covers only the same key | yes | action only | raise | dropped for VAULT |
| C5 | credential file read, then credential used | T1552.001 AN0857, AN0858 | yes, except the user | action only | raise | context minister |
| C6 | file with a secret seen in its content, used later | T1552.001; Purview auto-labelling (product doc) | no (no content label) | content passing through the hook | raise | context minister label tracker, if at all |

CHANNEL: none of these. The send at the end of C1, C5 and C6 is CHANNEL's (read-then-send), and it already
reads the map.

## 3. Where each one belongs, so nothing is built twice

- VAULT: nothing new.
- CHANNEL: nothing new. It already handles the send after a secret is seen.
- Context minister: C1 and C5 are multi-step attack detection. C6 is a label rule. C1 is mostly already
  covered by the label tracker (steps 3 and 4). The person-declared protected list is built on
  `context-minister-p4`; VAULT must not build a second list.

## 4. Fallback rule

If any VAULT check is ever built from the map: map off, frozen, faulted, or the reading raises means VAULT
is exactly as today (NIST SP 800-53 Rev. 5 SC-24, as already used for CHANNEL in
`Coordinator._with_channel_reading`). The reading is never taken from the caller.
No check may create a BLOCK through any model. VAULT's AI evidence stays at most ESCALATE.

## 5. Measurement

Nothing is built in VAULT, so there is nothing of VAULT's to measure.
If the owner decides to build a VAULT check anyway, it is measured as CHANNEL was:
- Switch off against the accepted code: rows that differ, per set (SWE-chat practice sample, real-pi,
  Hills practice half, rogue-security, DTap). Expected 0.
- Switch on: final verdicts before and after, BLOCK and ESCALATE counted apart; rows that moved, by
  direction, with the rule ids that left and arrived; per attack set, by its own unit (trajectory,
  sequence, row). Shares with 95% Wilson intervals. Counts only; no row content.
- The checks handed to the context minister are measured there, under its own plans.

What cannot be measured:
- Whether a session-made key is harmless (no labelled data, no source).
- C1 copies made by `tar` (members are not on the map) or by a program that opens files itself.
- C5 "non-root or anomalous users" (the hook gives no user).
- Any time window (AN0857, AN0832, AN0726 name one; none prints a value).
- SWE-chat and real-pi are unlabelled; Hills has no licence (counts only).

## 6. Questions for the owner

1. Do you agree that VAULT gains nothing from the map now, and that C1, C5 and C6 go to the context
   minister? (Recommendation, supported by the sources in section 2: yes. Each is stated by its source as
   several steps "followed by" or "correlated with" another step.)
2. C6 (label a file after VAULT sees a secret in its content): build it in the label tracker, or not?
   The only sourced shape is Purview's admin-configured auto-labelling; there is no published rule for
   local files. No recommendation.
3. Should the context minister's report say which agent first touched a credential path (information
   only, not a check)? No source asks for it. No recommendation.
4. AGATE's repeated-key check (4.2: "A repeated key requests additional approval") covers all actions,
   not secrets. Worth a separate look for the coordinator or context minister? No recommendation.
5. Should VAULT's per-action `credential-path` rule also apply to paths on the person-declared list
   (step 4)? AGATE applies its protected-path policy at the per-call gate (Algorithm 2), which needs no
   map. This is a list question, not a map question, and the list belongs to step 4. No recommendation.
6. The map does not record the copy pair (`cp A B`) or tar members. If C1 is wanted in full, that is a
   Mapper change, sourced from the program manuals. Ask the Mapper helper?

## Files read

This branch: `kavach/ministers/vault.py`, `prefilters.py`, `channel.py`, `kavach/coordinator.py`,
`kavach/lineage/live.py` (and `agentmap.py` `draw_flows`, `shellparse.py` copy and tar rows),
`kavach/decision.py`, `docs/channel-fix-report.md`, `docs/vault-patterns-report.md`.
Main repo (read only): `docs/kavach-build-roadmap.md`, `docs/agate-for-context-minister-research.md`,
`docs/context-minister-make-it-work-research.md`; `context-minister-p3:docs/context-minister-p3-report.md`;
`context-minister-p4:docs/context-minister-p4-plan.md`.
Standards (local, read only): `enterprise-attack.json` (v20.1: T1005, T1039, T1074, T1074.001, T1119,
T1552.001, T1552.004, T1560, T1560.001 and their Linux and macOS analytics), `ATLAS.yaml` (5.6.0:
AML.T0055, AML.T0083, AML.T0098), `cwec_latest.xml.zip` (CWE-312, CWE-522, CWE-538), Sigma rules
`fa4aaed5-4fe0-498d-bbc0-08e3346387ba`, `df3fcaea-2715-4214-99c5-0056ea59eb35`,
`53b1b378-9b06-4992-b972-dde6e423d2b4`.
