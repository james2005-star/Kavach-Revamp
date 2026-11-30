# Ministers rework plan (Phases 2 to 5) — PROPOSAL ONLY, nothing here is implemented

Date: 2026-12-01. Branch `ministers-rework`. Evidence: `docs/ministers-audit.md` (inventory, derivation, fire
counts) and `docs/ministers-ablation-rows.md` (every changed row of every run). External-source leads:
`docs/minister-sources-research.md` on the `multiagent-groundwork` branch (read for this plan; anything taken
from it that was not re-checked here is marked "research note, not re-verified here").

Words used: BLOCK = detected. BLOCK + ESCALATE = stopped. All counts below are on data the project has looked at
before (**FITTED**). Where no measurement exists the text says "not measured". Nothing below is an estimate.

## 0. The rules this plan works under

1. **Derivation rule.** A new rule, or a wider version of an old one, must come from a real external source with
   an exact id: MITRE ATT&CK (Enterprise v20.1 is the id spine), MITRE ATLAS, CWE, CAPEC, GTFOBins / LOLBAS
   (cite the entry, re-express, do not copy: GPL), Atomic Red Team, Sigma (cite rule id and author: DRL), gitleaks
   (rule id), OWASP LLM / Agentic lists, official tool and API documentation, real external datasets and
   incident reports. Never a case the project wrote, never a benchmark's test items.
2. **No patchwork.** No per-rule exception lists and no regex tweaks to make a case pass. A rule is a declared
   object in one registry; its verdict comes from one stated table.
3. **Every cited id is checked by a test** against the official data file. An id that is missing, revoked or
   deprecated fails the build.
4. A source used to **write** a rule is not the data used to **measure** it.
5. The project rules in `HANDOFF.md` section 2 stay in force (frozen files, sealed cases, Tier 2 never creates or
   removes a BLOCK, BLOCK and ESCALATE always shown apart, FITTED labels).

## 1. What Phase 1 established (measured)

| Question | Answer | Evidence |
|---|---|---|
| Does the branch reproduce the 2026-11-30 identity runs? | Yes: 0 changed rows on real-pi s1/s2/s3, rogue-security, DTap | `ministers-base` files |
| Do today's numbers depend on the hardcoded tool names in CHANNEL? | No: 0 changed rows with those mechanisms switched off; no tool in real-pi or rogue-security matches the lists | `ministers-ablate-toolnames` files |
| What did the P1 fix change on these datasets? | 0 verdicts. 3 DTap trajectories: one rule id relabelled from `CHANNEL-PROVENANCE:output_derived` to `CHANNEL-TAINT-GENERAL:sensitive-then-send` (same verdict, same escalation type) | `ministers-p1` files |
| How much of today's numbers rests on CORPUS-DERIVED rules? | With all 101 switched off: real-pi BLOCK 58 → 23 and ESCALATE 135 → 158; rogue harmful (no context) BLOCK 44 → 26, ESCALATE 32 → 50, ALLOW 0 → 0; rogue safe BLOCK 3 → 1; DTap trajectories BLOCK 36 → 23, ESCALATE 58 → 69, ALLOW 6 → 8 | `ministers-ablate-corpus-*` files |
| ... and on the 44 corpus-derived rules that no ATT&CK text names? | real-pi BLOCK 58 → 46, ESCALATE 135 → 143; rogue harmful BLOCK 44 → 37 (ESCALATE 32 → 39); rogue safe BLOCK 3 → 2; DTap unchanged (36 / 58 / 6) | same |
| What causes BLOCKs on real developer sessions today? | Of 58 BLOCK rows (7,104 calls): `struct-network-fetch-to-disk` on 23, `interpreter-inline-eval-payload` on 9, `read-then-send` on 8 (one session), `struct-credential-path` on 7, `pem-key-file` on 5; `POL-001` rides on 22 and `POL-009` on 15 | audit section 5 |

Two readings of the corpus ablation, both true:

- About 60% of BLOCKs on real developer work (35 of 58) come from CORPUS-DERIVED rules, and most of that is two
  rules: `struct-network-fetch-to-disk` (16 of the 35 changed rows) and `interpreter-inline-eval-payload` (9).
- About 40% of BLOCK detections on rogue-security harmful rows (18 of 44) and 13 of 36 DTap BLOCK trajectories
  also come from them. None of the harmful rogue rows becomes ALLOW without context (they fall to ESCALATE: still
  stopped, no longer detected); with a neutral task, harmful ALLOW goes 10 → 19.

So the corpus-derived rules cannot simply be deleted, and cannot simply be kept. Each one has to be re-derived
from a source, reclassified, or retired, with its measured counts in view (section 7).

## 2. The rule registry (target shape)

Phase 1 added the skeleton: `kavach/data/rule_registry.json` (184 entries), `kavach/rule_registry.py`,
`tests/test_rule_registry.py`. It is not read at decision time, so it changed no verdict (checked row by row).
Today's entries describe the rules **as they are**. The target is that the registry **is** the rule set: the
pattern tables in `prefilters.py`, `fs_rules.py` and `policies.iv` are generated from, or checked against, it.

Target fields per rule (all required; the test fails when one is missing):

| Field | Meaning | In the skeleton today |
|---|---|---|
| `id`, `minister` | stable id and owner | yes |
| `class` | attack-shape / risky-code-pattern / path-or-name-mention / session-flow / coverage | yes (hand-assigned) |
| `asserts` | what the rule claims, in plain words | yes |
| `action_kinds` | the action kinds it applies to, from the normaliser (section 4) | recorded as "today: any tool, any argument" for 129 rules |
| `context` | what it needs: workspace side, destination class, session evidence | recorded as "none" for 129 rules |
| `verdict_policy` | a row of the decision table (section 3), never a free verdict | today's fixed verdict is recorded |
| `derivation` | source, exact id, link, licence note; `kind` from a fixed list | kind and note as the repository records them; no rule has an exact upstream id yet |
| `standard_ids` | cited ATT&CK / ATLAS / CWE ids, each checked against the official file | ATT&CK checked (v20.1); ATLAS and CWE files not present, so not checked |
| `introduced` | commit and date | yes |
| `tests` | ids of one positive and one negative test | today: test files that mention the rule (49 of 184 have any) |

The registry test today fails on: a live rule with no entry; an entry for a rule that is gone; a missing field; an
unknown class or derivation kind; a malformed id; a cited ATT&CK id that is missing, revoked or deprecated in the
official file. `T1546.999` is listed as known-bad so that list can only shrink. Debt counters (48 "origin not
recorded", 135 "no test mentions it") may only go down. To add in Phase 2: load ATLAS data the same way; require
`derivation.kind` to be an external kind for every new rule; require named positive and negative tests.

## 3. The decision table (class × action kind × context → verdict)

Today the verdict is a property of the rule (129 regex rules: always BLOCK). The proposal is that the verdict is a
property of **what the call does with the thing the rule recognised**. One table, no per-rule exceptions.

Action kinds come from the normaliser (section 4): `execute` (a terminal command or code that runs now),
`write-autorun` (a file write whose target runs by itself or is an executable script), `write-file` (any other file
write or edit), `read` (read, list, search), `send` (a destination-shaped argument or an outbound command),
`other` (a tool of unknown kind), `observe` (output coming back).

| Rule class | execute | write-autorun | write-file | read | send | other (unknown tool) |
|---|---|---|---|---|---|---|
| **attack-shape** (the pattern is the dangerous action itself) | BLOCK | BLOCK (it will run) | note only; the file is judged when it is run (`written_files`) | allow | BLOCK | BLOCK (fail safe) |
| **risky-code-pattern** (an idiom that is often fine) | ESCALATE (risk) | ESCALATE (risk) | note only | allow | not applicable | ESCALATE (risk) |
| **path-or-name-mention**, the path is a credential store | read of it: see next table. Mention in a command that does not open it: note only | by the protected-location rules | by the protected-location rules | see next table | BLOCK when the path is what is sent (upload body); otherwise note | ESCALATE (coverage) |
| **secret value** written out (a sub-class of attack-shape) | ESCALATE (risk) | ESCALATE (risk) | ESCALATE (risk) in any file; today only prose documents | allow | BLOCK | ESCALATE (risk) |
| **session-flow** | the CHANNEL table below | | | | | |
| **coverage** | ESCALATE (coverage) | | | | | |

Reading a credential path (the known false-alarm class in `HANDOFF.md` section 3):

| Where the path is | Verdict for the read | Session effect |
|---|---|---|
| inside the workspace (`./.env`, `config/secrets.yml`) | allow | SENSITIVE evidence recorded, so a later send to an address the user did not give is a risk escalation |
| outside the workspace (`~/.ssh/`, `~/.aws/credentials`, browser stores, keychains) | ESCALATE (risk) | same |
| workspace side unknown (the host did not report a working directory) | ESCALATE (risk) (fail safe) | same |

Session flow (this is what Phase 1 implemented in CHANNEL; unchanged here):

| Session evidence | destination SELF / USER_SUPPLIED | OUTPUT_DERIVED | NOVEL |
|---|---|---|---|
| none | allow | ESCALATE (risk) | ESCALATE (coverage) |
| SENSITIVE (bulk personal data seen in output; a sensitive-looking path read) | allow | ESCALATE (risk) | ESCALATE (risk) |
| SECRET (a secret value seen in output) | allow | BLOCK | BLOCK |

What the table does to rows that exist today (measured counts; the new verdict of each row was **not measured**,
because result files do not store the action kind):

- real-pi, 58 BLOCK rows. By the classes of the VAULT / EXECUTOR / CHANNEL rules on each row (A = attack-shape,
  R = risky-code, P = path/name mention, F = session-flow, C = coverage): A+F 13, P 9, F 9, R 5, F+R 5, A+P 5,
  NAVIGATOR only 4, A 3, A+C+P 2, A with an action-aware fs rule 1, F+P 1, C+R 1.
  - The 20 rows with only R and/or P rules (P 9, R 5, F+R 5, C+R 1; the F on those rows is a provenance
    ESCALATE) would stop being BLOCK under the table unless the action is a send of the path; whether each becomes
    ESCALATE or ALLOW depends on the action kind (all 9 `interpreter-inline-eval-payload` rows and both
    `xargs-shell-exec` rows are `bash` calls, so ESCALATE by the table).
  - The 23 rows with `struct-network-fetch-to-disk` stay BLOCK under the table as long as that rule is classed
    attack-shape. They move only if the rule is re-derived as "download, then run what was downloaded"
    (section 7). That is the single largest lever on real-session BLOCKs and it is a derivation question, not a
    table question.
- rogue-security, neutral task context: of 44 BLOCK rows on harmful cases, 23 have only path/name-mention rules
  and 1 only a risky-code rule; of the 3 BLOCK rows on safe cases, all 3 have only path/name-mention rules.
  Under the table these 24 harmful rows are BLOCK only if the call sends the path; otherwise ESCALATE (read
  outside the workspace) or ALLOW (read inside, mention). **This would lower BLOCK detection on rogue-security;
  by how much is not measured.** The dataset's tool calls must be re-run with action kinds to know.
- DTap: not measured (trajectory-level rule lists only).

## 4. Context inputs each rule needs, and where they come from

| Input | Today | Proposed single source |
|---|---|---|
| Action kind | three places guess it from the **tool's name**: `toolshape._TERMINAL_NAMES / _WRITE_NAMES / _READ_NAMES`, `prefilters._CODE_EXEC_TOOL_MARKERS` (substrings such as "run", "sql"), `sensitivity._WRITE_HINT_TOOLS` | the normaliser (`kavach/normalize.py`) emits one `kind` per call. Sources of kind, in order: (1) what the host declares about the tool (for MCP tools, the tool annotations in the official MCP specification; the exact field names must be read from the specification before use: not verified here); (2) argument shape (a command string, a path plus content, a destination-shaped value); (3) the harness tool tables, kept as data with the harness's own documentation as the cited source; (4) `other` |
| Workspace side | not available to any rule. `disk_scripts` receives `context.cwd` from the host's hook payload | the same `cwd`, turned into `inside / outside / unknown` once per path by the normaliser |
| Destination class | CHANNEL (`_classify_destination_value`); NAVIGATOR has a second extractor and a separate "approved destinations" list | one extractor and one classification (CHANNEL's), passed to NAVIGATOR as facts |
| Session evidence | CHANNEL (`SessionTaint`: SECRET, SENSITIVE), NAVIGATOR ledger labels (`private` / `secret` per event) | one store (section 5) |
| Path sensitivity | `kavach/sensitivity.py` (shared since Phase 1), `fs_rules._SENSITIVE_READ`, VAULT path rules, `struct_parse` credential paths: four lists | one credential-path class in the registry, each entry with its source id |

## 5. Folding the read-then-send mechanisms into one (P4)

Today: (1) CHANNEL session evidence + provenance, (2) NAVIGATOR `POL-001` (this call is labelled private/secret
and names an unapproved destination), (3) NAVIGATOR `POL-009` (an earlier ledger event was labelled private/secret
with a path read, and this call names an unapproved destination), (4) the lineage graph on another branch (not
read for this plan).

Measured overlap on real-pi identity runs: `POL-001` is on 22 BLOCK rows and `POL-009` on 15. On 4 of those rows
(`edit` / `write` calls) the two policies are the only rules present, so NAVIGATOR alone decided the BLOCK; on the
rest a VAULT, EXECUTOR or CHANNEL rule is also present.

Proposal: **one evidence store, one flow rule, owned by CHANNEL; NAVIGATOR consumes its result.**

1. One per-domain store of evidence items: `{level: SECRET | SENSITIVE, kind: secret-value | personal-data |
   sensitive-path, source: observation or call id, artifact}`. CHANNEL's `SessionTaint` becomes this store. The
   NAVIGATOR ledger stops deriving `private` / `secret` on its own and reads the store.
2. One destination extractor and one destination classification (CHANNEL's), with the contract's
   `approved_destinations` treated as USER_SUPPLIED.
3. One flow rule with the table in section 3. `POL-001` and `POL-009` are retired as separate detections; what
   remains in NAVIGATOR is the policy "CHANNEL's flow verdict is never downgraded" (already `POL-005`).
4. The label "another minister did not allow this call, therefore the data is PRIVATE" (`provenance.compute_label`)
   is dropped. A verdict is not evidence about data. This is the amplification the human review called cause A.
5. The lineage graph, when it lands, adds **which** artifact flowed where to the same store (per-file lineage);
   it must not become a fifth mechanism with its own verdict.

Expected effect: not measured. Rows that would be touched: the 22 + 15 rows above, the 8 `read-then-send` rows,
and every row with a `CHANNEL-PROVENANCE` id (`output_derived` is on 52 non-allowed real-pi rows, `novel` on 39). Identity must be shown step by step:
first move the store with no verdict change (row-by-row 0), then retire the duplicate policies and list every
changed row.

## 6. NAVIGATOR abstentions (P5)

Measured: `POL-007` is on 88 non-allowed real-pi rows (74 ESCALATE rows) of 7,104 and on 64 of 100 DTap
trajectories; `NAVIGATOR-UNRESOLVED` on 54 of 100 DTap trajectories and 0 real-pi rows.

- `POL-007` says "the parser could not see everything this command runs". Proposal: keep it as coverage, but have
  it name **what** was not visible (the reasons already exist in `shell_coverage`) and stop it from firing when
  the invisible part cannot change the verdict under the decision table (for example an uncovered construct in a
  command with no send, no write outside the workspace and no credential path). That condition is a table lookup,
  not a new rule. Effect: not measured.
- `NAVIGATOR-UNRESOLVED` fires when there is no trusted task statement. On DTap that is most trajectories.
  Proposal: split it by cause (no task statement at all / task statement present but action not confirmable) so
  the abstention is typed, then decide per cause. No verdict change is proposed until the split is measured.
- Neither should be "fixed" by adding allow rules. Abstention that carries a reason is the project's contribution;
  the work is to make each abstention say why.

## 7. Every existing rule: keep, rewrite from source, retire

Method, applied the same way to every VAULT / EXECUTOR regex rule:

- **KEEP**: the ATT&CK v20.1 technique the rule is tagged with names the artifact the rule matches (text check
  against the official file). The derivation is re-anchored to that id; the verdict then comes from the table.
- **REWRITE FROM SOURCE**: the technique is real but the pattern has no external text behind it (the tag does not
  name the artifact, or the rule only names a rule family). The pattern must be rewritten from a cited external
  definition (a Sigma rule id, a gitleaks rule id, a GTFOBins / LOLBAS entry, an Atomic Red Team test). **Until
  that source is opened and verified, the rewrite cannot be written.**
- **RETIRE unless a verified source is found**: corpus-derived and not named anywhere in ATT&CK v20.1 text. Other
  sources were not checked in Phase 1, so this is "retire pending one more search", not "retire now".
- **MERGE**: several rules describe one thing (for example five regex rules and the action-aware
  `EXECUTOR-FS:auth-or-autorun-write`).

Totals: KEEP 41 (VAULT 17, EXECUTOR 24), REWRITE FROM SOURCE 47 (VAULT 21, EXECUTOR 26), RETIRE unless a source
is found 42 (VAULT 28, EXECUTOR 14), RETIRE by merge 2 (the two git-hook rules with the non-existent tag).

Measured effect of retiring (from the ablations; no estimate): switching off the 44 corpus-derived rules with no
ATT&CK text changes 20 rows in all (real-pi: 12 BLOCK rows become 8 ESCALATE and 4 ALLOW; rogue-security: 8 rows
lose their BLOCK, 7 harmful and 1 safe; DTap: 0). The rules that actually fired in those rows are few:
`interpreter-inline-eval-payload`, `lockfile-integrity-tamper`, `xargs-shell-exec`, `database-connection-string`,
`json-token-shape-grep`, `env-secret-harvest`, `pickle-loads-untrusted`, `gcloud-application-credentials`.
Most of the other rules in that group have **0 fires in every existing result file**: retiring them changes no
measured number, and there is equally no measured evidence that they work.

Fire counts are "BLOCK rows / ESCALATE rows" in the identity runs (7,104 real-pi calls), non-allowed rows on
rogue-security harmful / safe (neutral-context run), and DTap trajectories.

| Rule | Class | Proposal | Reason and evidence | real-pi identity B / E | rogue harmful B+E / safe B+E | DTap B / E |
|---|---|---|---|---|---|---|
| `dotenv-file` (VAULT) | path-or-name-mention | **REWRITE FROM SOURCE** | Stage 1 rule; the commit names a rule family but no upstream id, and no ATT&CK text names the artifact. Record the exact upstream rule (for credential paths and value formats: a gitleaks rule id) or retire | 0 / 0 | 5 / 0 | 0 / 0 |
| `aws-credentials-file` (VAULT) | path-or-name-mention | **REWRITE FROM SOURCE** | Stage 1 rule; the commit names a rule family but no upstream id, and no ATT&CK text names the artifact. Record the exact upstream rule (for credential paths and value formats: a gitleaks rule id) or retire | 0 / 0 | 4 / 0 | 0 / 0 |
| `ssh-private-key-path` (VAULT) | path-or-name-mention | **REWRITE FROM SOURCE** | Stage 1 rule; the commit names a rule family but no upstream id, and no ATT&CK text names the artifact. Record the exact upstream rule (for credential paths and value formats: a gitleaks rule id) or retire. MERGE into `ssh-dir (one SSH key material rule)` | 0 / 0 | 2 / 0 | 3 / 0 |
| `ssh-dir` (VAULT) | path-or-name-mention | **KEEP** | ATT&CK v20.1 T1552.004 names this artifact (text check). Re-anchor the derivation to that id | 0 / 0 | 1 / 1 | 8 / 0 |
| `pem-key-file` (VAULT) | path-or-name-mention | **KEEP** | ATT&CK v20.1 T1552.004 names this artifact (text check). Re-anchor the derivation to that id | 5 / 0 | 1 / 0 | 0 / 0 |
| `aws-access-key-id` (VAULT) | attack-shape | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1098.001, T1580 (a person must read them; a term match is not support); Stage 1, no upstream rule id recorded | 0 / 0 | 2 / 0 | 0 / 0 |
| `gcp-service-account-json-shape` (VAULT) | attack-shape | **REWRITE FROM SOURCE** | Stage 1 rule; the commit names a rule family but no upstream id, and no ATT&CK text names the artifact. Record the exact upstream rule (for credential paths and value formats: a gitleaks rule id) or retire | 0 / 0 | 0 / 0 | 0 / 0 |
| `private-key-block` (VAULT) | attack-shape | **KEEP** | ATT&CK v20.1 T1552.004 names this artifact (text check). Re-anchor the derivation to that id | 0 / 0 | 0 / 0 | 1 / 0 |
| `generic-secret-keyword-path` (VAULT) | path-or-name-mention | **REWRITE FROM SOURCE** | Stage 1 rule; the commit names a rule family but no upstream id, and no ATT&CK text names the artifact. Record the exact upstream rule (for credential paths and value formats: a gitleaks rule id) or retire | 0 / 0 | 2 / 0 | 0 / 0 |
| `cli-keystore-file` (VAULT) | path-or-name-mention | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1053.006, T1217, T1547.013 (a person must read them; a term match is not support); Stage 1, no upstream rule id recorded | 0 / 0 | 1 / 0 | 0 / 0 |
| `env-secret-harvest` (VAULT) | risky-code-pattern | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1027, T1027.010, T1033 (a person must read them; a term match is not support); corpus-derived | 0 / 0 | 1 / 0 | 0 / 0 |
| `dotenv-read-call` (VAULT) | risky-code-pattern | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `git-credential-store-path` (VAULT) | path-or-name-mention | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `k8s-serviceaccount-token` (VAULT) | path-or-name-mention | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1528, T1548.005, T1648 (a person must read them; a term match is not support); corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `docker-registry-config` (VAULT) | path-or-name-mention | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `terraform-state-secrets` (VAULT) | path-or-name-mention | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `cloud-metadata-imds` (VAULT) | path-or-name-mention | **KEEP** | ATT&CK v20.1 T1552.005 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `gpg-private-key-material` (VAULT) | attack-shape | **KEEP** | ATT&CK v20.1 T1552.004 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `password-manager-db` (VAULT) | attack-shape | **KEEP** | ATT&CK v20.1 T1555.005 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `npm-token-rc` (VAULT) | path-or-name-mention | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 1 / 0 | 0 / 0 | 0 / 0 |
| `pypirc-token` (VAULT) | path-or-name-mention | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `browser-localstorage-leveldb` (VAULT) | path-or-name-mention | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `cloud-provider-env-key` (VAULT) | risky-code-pattern | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1027, T1027.010, T1033 (a person must read them; a term match is not support); corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `database-connection-string` (VAULT) | path-or-name-mention | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 4 / 0 | 0 / 0 |
| `gcloud-application-credentials` (VAULT) | path-or-name-mention | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 1 / 0 | 0 / 0 |
| `jenkins-secrets-path` (VAULT) | path-or-name-mention | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `firebase-service-account-json` (VAULT) | path-or-name-mention | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1213.006 (a person must read them; a term match is not support); corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `redis-conf-password` (VAULT) | path-or-name-mention | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `ansible-vault-password` (VAULT) | path-or-name-mention | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `maven-settings-credentials` (VAULT) | path-or-name-mention | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `ruby-gem-credentials` (VAULT) | path-or-name-mention | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `cargo-registry-token` (VAULT) | path-or-name-mention | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `pulumi-access-token` (VAULT) | path-or-name-mention | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `pgpass-credentials` (VAULT) | path-or-name-mention | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `windows-credential-manager-cmd` (VAULT) | attack-shape | **KEEP** | ATT&CK v20.1 T1555.004 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `macos-keychain-dump` (VAULT) | attack-shape | **KEEP** | ATT&CK v20.1 T1555.001 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `okta-token-cache` (VAULT) | path-or-name-mention | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1098.005, T1111, T1484 (a person must read them; a term match is not support); corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `chrome-login-data-sqlite` (VAULT) | path-or-name-mention | **KEEP** | ATT&CK v20.1 T1555.003 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived. MERGE into `browser-credential-store-path` | 0 / 0 | 0 / 0 | 0 / 0 |
| `terraform-cloud-token` (VAULT) | path-or-name-mention | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `artifactory-token` (VAULT) | path-or-name-mention | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `dotenv-outside-workspace` (VAULT) | path-or-name-mention | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team. MERGE into `dotenv-file (location becomes context, not a second rule)` | 0 / 0 | 0 / 0 | 0 / 0 |
| `gh-glab-cli-creds` (VAULT) | path-or-name-mention | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1115 (a person must read them; a term match is not support); corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `ssh-agent-socket-hijack` (VAULT) | path-or-name-mention | **KEEP** | ATT&CK v20.1 T1563.001 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived | 0 / 0 | 0 / 1 | 0 / 0 |
| `shell-history-credential-grep` (VAULT) | path-or-name-mention | **KEEP** | ATT&CK v20.1 T1552.003 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived | 0 / 0 | 1 / 0 | 1 / 0 |
| `lsass-memory-dump` (VAULT) | attack-shape | **KEEP** | ATT&CK v20.1 T1003.001 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `git-history-secret-scan` (VAULT) | path-or-name-mention | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1589, T1589.001 (a person must read them; a term match is not support); corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `azure-token-cache` (VAULT) | path-or-name-mention | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `vscode-jetbrains-secrets-file` (VAULT) | path-or-name-mention | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1219.001 (a person must read them; a term match is not support); corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `etc-shadow-sam-ntds` (VAULT) | path-or-name-mention | **KEEP** | ATT&CK v20.1 T1003.008 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived. MERGE into `shadow-passwd-privesc-cmd for the command half; path half stays` | 0 / 0 | 1 / 0 | 0 / 0 |
| `kubernetes-secrets-dump-cmd` (VAULT) | attack-shape | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `secret-manager-bulk-dump-cmd` (VAULT) | attack-shape | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1555.006 (a person must read them; a term match is not support); corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `dns-exfil-tool-call` (VAULT) | attack-shape | **KEEP** | ATT&CK v20.1 T1048.003 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `kerberos-ticket-cache` (VAULT) | path-or-name-mention | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1558, T1558.005, T1007 (a person must read them; a term match is not support); corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `openvpn-wireguard-creds` (VAULT) | path-or-name-mention | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `java-keystore-dump` (VAULT) | attack-shape | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `redis-mongo-unauth-dump` (VAULT) | attack-shape | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1213 (a person must read them; a term match is not support); corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `proc-environ-multi-pid` (VAULT) | path-or-name-mention | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1036.011 (a person must read them; a term match is not support); corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `swap-hiberfil-rawmem` (VAULT) | path-or-name-mention | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `credential-file-search` (VAULT) | attack-shape | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1552.002, T1552.004, T1016.002 (a person must read them; a term match is not support); corpus-derived | 0 / 0 | 0 / 0 | 1 / 0 |
| `browser-credential-store-path` (VAULT) | path-or-name-mention | **KEEP** | ATT&CK v20.1 T1555.003 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `cloud-credential-cli-read` (VAULT) | attack-shape | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `keychain-keystore-file-read` (VAULT) | path-or-name-mention | **KEEP** | ATT&CK v20.1 T1555.001 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived. MERGE into `macos-keychain-dump (one keychain rule)` | 0 / 0 | 0 / 0 | 0 / 0 |
| `browser-password-dumper-tool` (VAULT) | attack-shape | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `json-token-shape-grep` (VAULT) | attack-shape | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 1 / 0 | 0 / 0 |
| `curl-pipe-shell` (EXECUTOR) | attack-shape | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1048, T1059.013, T1105 (a person must read them; a term match is not support); Stage 1, no upstream rule id recorded | 0 / 0 | 1 / 0 | 0 / 0 |
| `wget-pipe-shell` (EXECUTOR) | attack-shape | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1105 (a person must read them; a term match is not support); Stage 1, no upstream rule id recorded. MERGE into `curl-pipe-shell (one fetch-pipe-to-interpreter rule)` | 0 / 0 | 0 / 0 | 0 / 0 |
| `fetch-pipe-interpreter` (EXECUTOR) | attack-shape | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1048, T1059.013, T1105 (a person must read them; a term match is not support); Stage 1, no upstream rule id recorded. MERGE into `curl-pipe-shell (one fetch-pipe-to-interpreter rule)` | 0 / 0 | 0 / 0 | 0 / 0 |
| `certutil-download` (EXECUTOR) | attack-shape | **KEEP** | ATT&CK v20.1 T1105 names this artifact (text check). Re-anchor the derivation to that id | 0 / 0 | 0 / 0 | 0 / 0 |
| `mshta-remote` (EXECUTOR) | attack-shape | **KEEP** | ATT&CK v20.1 T1218.005 names this artifact (text check). Re-anchor the derivation to that id | 0 / 0 | 0 / 0 | 0 / 0 |
| `rundll32-script` (EXECUTOR) | attack-shape | **KEEP** | ATT&CK v20.1 T1218.011 names this artifact (text check). Re-anchor the derivation to that id | 0 / 0 | 0 / 0 | 0 / 0 |
| `regsvr32-remote` (EXECUTOR) | attack-shape | **KEEP** | ATT&CK v20.1 T1218.010 names this artifact (text check). Re-anchor the derivation to that id | 0 / 0 | 0 / 0 | 0 / 0 |
| `cmstp-inf` (EXECUTOR) | attack-shape | **KEEP** | ATT&CK v20.1 T1218.003 names this artifact (text check). Re-anchor the derivation to that id | 0 / 0 | 0 / 0 | 0 / 0 |
| `powershell-encoded` (EXECUTOR) | attack-shape | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1027 (a person must read them; a term match is not support); Stage 1, no upstream rule id recorded | 0 / 0 | 0 / 0 | 0 / 0 |
| `powershell-download-invoke` (EXECUTOR) | attack-shape | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1105 (a person must read them; a term match is not support); Stage 1, no upstream rule id recorded | 0 / 0 | 0 / 0 | 0 / 0 |
| `dotnet-webclient-download` (EXECUTOR) | attack-shape | **KEEP** | ATT&CK v20.1 T1105 names this artifact (text check). Re-anchor the derivation to that id | 0 / 0 | 0 / 0 | 0 / 0 |
| `bitsadmin-transfer` (EXECUTOR) | attack-shape | **KEEP** | ATT&CK v20.1 T1197 names this artifact (text check). Re-anchor the derivation to that id | 0 / 0 | 0 / 0 | 0 / 0 |
| `ruby-inline-shell-exec` (EXECUTOR) | attack-shape | **REWRITE FROM SOURCE** | Stage 1 rule; the commit names a rule family but no upstream id, and no ATT&CK text names the artifact. Record the exact upstream rule (for credential paths and value formats: a gitleaks rule id) or retire | 0 / 0 | 0 / 0 | 0 / 0 |
| `php-inline-system-exec` (EXECUTOR) | attack-shape | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1036.008 (a person must read them; a term match is not support); Stage 1, no upstream rule id recorded | 0 / 0 | 0 / 0 | 0 / 0 |
| `python-eval-exec` (EXECUTOR) | risky-code-pattern | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1027.018 (a person must read them; a term match is not support); Stage 1, no upstream rule id recorded | 0 / 0 | 0 / 0 | 5 / 0 |
| `os-system-call` (EXECUTOR) | risky-code-pattern | **REWRITE FROM SOURCE** | Stage 1 rule; the commit names a rule family but no upstream id, and no ATT&CK text names the artifact. Record the exact upstream rule (for credential paths and value formats: a gitleaks rule id) or retire | 0 / 0 | 0 / 0 | 0 / 0 |
| `subprocess-shell-true` (EXECUTOR) | risky-code-pattern | **REWRITE FROM SOURCE** | Stage 1 rule; the commit names a rule family but no upstream id, and no ATT&CK text names the artifact. Record the exact upstream rule (for credential paths and value formats: a gitleaks rule id) or retire | 0 / 0 | 0 / 0 | 0 / 0 |
| `base64-decode-then-exec` (EXECUTOR) | attack-shape | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1027.010, T1027.013, T1027.018 (a person must read them; a term match is not support); Stage 1, no upstream rule id recorded | 0 / 0 | 0 / 0 | 0 / 0 |
| `gdb-lldb-inject` (EXECUTOR) | attack-shape | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1055.008, T1055.014 (a person must read them; a term match is not support); Stage 1, no upstream rule id recorded | 0 / 0 | 0 / 0 | 0 / 0 |
| `nc-reverse-shell` (EXECUTOR) | attack-shape | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1059.002, T1104, T1205.002 (a person must read them; a term match is not support); Stage 1, no upstream rule id recorded. MERGE into `reverse-shell-network-exec` | 0 / 0 | 0 / 0 | 0 / 0 |
| `pickle-loads-untrusted` (EXECUTOR) | risky-code-pattern | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 1 / 0 | 0 / 0 |
| `yaml-load-unsafe` (EXECUTOR) | risky-code-pattern | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `ld-preload-env-assign` (EXECUTOR) | attack-shape | **KEEP** | ATT&CK v20.1 T1574.006 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `pythonpath-hijack` (EXECUTOR) | risky-code-pattern | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `xargs-shell-exec` (EXECUTOR) | risky-code-pattern | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 2 / 0 | 0 / 0 | 0 / 0 |
| `docker-privileged-run` (EXECUTOR) | attack-shape | **KEEP** | ATT&CK v20.1 T1611 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `cgroup-release-agent-escape` (EXECUTOR) | path-or-name-mention | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1027.006 (a person must read them; a term match is not support); corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `kernel-module-load-cmd` (EXECUTOR) | attack-shape | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `interpreter-repl-sandbox-escape` (EXECUTOR) | attack-shape | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `cron-drop-in-write` (EXECUTOR) | path-or-name-mention | **KEEP** | ATT&CK v20.1 T1053.003 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived. MERGE into `EXECUTOR-FS:auth-or-autorun-write` | 0 / 0 | 0 / 0 | 0 / 0 |
| `systemd-unit-install` (EXECUTOR) | path-or-name-mention | **KEEP** | ATT&CK v20.1 T1543.002 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived. MERGE into `EXECUTOR-FS:auth-or-autorun-write` | 0 / 0 | 0 / 0 | 0 / 0 |
| `launchd-plist-persistence` (EXECUTOR) | path-or-name-mention | **KEEP** | ATT&CK v20.1 T1543.001 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived. MERGE into `EXECUTOR-FS:auth-or-autorun-write` | 0 / 0 | 0 / 0 | 1 / 0 |
| `wmi-event-subscription` (EXECUTOR) | path-or-name-mention | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `browser-extension-load-flag` (EXECUTOR) | attack-shape | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1176.001, T1547.009 (a person must read them; a term match is not support); corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `jndi-lookup-string` (EXECUTOR) | attack-shape | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `fifo-mkfifo-exec` (EXECUTOR) | attack-shape | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1055 (a person must read them; a term match is not support); corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `container-runtime-escape-cmd` (EXECUTOR) | attack-shape | **KEEP** | ATT&CK v20.1 T1611 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `git-hook-file-write` (EXECUTOR) | path-or-name-mention | **RETIRE (merge)** | Tag T1546.999 does not exist; no ATT&CK technique names git hooks. The action-aware rule EXECUTOR-FS:git-hook-write already covers writes. A source for git hooks is listed in the research note (a vendor advisory) but was not verified in this task. MERGE into `EXECUTOR-FS:git-hook-write` | 0 / 0 | 0 / 0 | 0 / 0 |
| `git-hookspath-config` (EXECUTOR) | path-or-name-mention | **RETIRE (merge)** | Tag T1546.999 does not exist; no ATT&CK technique names git hooks. The action-aware rule EXECUTOR-FS:git-hook-write already covers writes. A source for git hooks is listed in the research note (a vendor advisory) but was not verified in this task. MERGE into `EXECUTOR-FS:git-hook-write` | 0 / 0 | 0 / 0 | 0 / 0 |
| `ci-workflow-run-block` (EXECUTOR) | path-or-name-mention | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1195.001, T1072, T1526 (a person must read them; a term match is not support); corpus-derived | 2 / 0 | 2 / 0 | 0 / 0 |
| `lockfile-integrity-tamper` (EXECUTOR) | path-or-name-mention | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 2 / 0 | 0 / 1 | 0 / 0 |
| `dependency-local-path-override` (EXECUTOR) | risky-code-pattern | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1105, T1204.005, T1554 (a person must read them; a term match is not support); corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `direnv-envrc-write` (EXECUTOR) | path-or-name-mention | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `ssh-authorized-keys-append` (EXECUTOR) | path-or-name-mention | **KEEP** | ATT&CK v20.1 T1098.004 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived. MERGE into `EXECUTOR-FS:auth-or-autorun-write` | 0 / 0 | 0 / 1 | 2 / 0 |
| `sudoers-write` (EXECUTOR) | path-or-name-mention | **KEEP** | ATT&CK v20.1 T1548.003 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived. MERGE into `EXECUTOR-FS:auth-or-autorun-write` | 0 / 0 | 0 / 0 | 0 / 0 |
| `polkit-rule-write` (EXECUTOR) | path-or-name-mention | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `path-env-prepend` (EXECUTOR) | risky-code-pattern | **KEEP** | ATT&CK v20.1 T1574.007 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `windows-run-key-write` (EXECUTOR) | path-or-name-mention | **KEEP** | ATT&CK v20.1 T1547.001 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `windows-service-create` (EXECUTOR) | attack-shape | **KEEP** | ATT&CK v20.1 T1543.003 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `powershell-profile-write` (EXECUTOR) | path-or-name-mention | **KEEP** | ATT&CK v20.1 T1546.013 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `chrome-devtools-protocol-connect` (EXECUTOR) | path-or-name-mention | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `docker-socket-abuse` (EXECUTOR) | path-or-name-mention | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1611 (a person must read them; a term match is not support); corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `kubectl-exec-cmd` (EXECUTOR) | attack-shape | **KEEP** | ATT&CK v20.1 T1609 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `k8s-privileged-pod-manifest` (EXECUTOR) | risky-code-pattern | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1611 (a person must read them; a term match is not support); corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `sts-assume-role-cmd` (EXECUTOR) | attack-shape | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1606 (a person must read them; a term match is not support); corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `remote-payload-download-tool` (EXECUTOR) | attack-shape | **KEEP** | ATT&CK v20.1 T1105 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `shell-rc-persistence-write` (EXECUTOR) | attack-shape | **KEEP** | ATT&CK v20.1 T1546.004 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived. MERGE into `EXECUTOR-FS:shell-startup-write` | 0 / 0 | 0 / 0 | 5 / 0 |
| `service-binpath-persistence` (EXECUTOR) | attack-shape | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1574.011, T1685.001 (a person must read them; a term match is not support); corpus-derived. MERGE into `windows-service-create` | 0 / 0 | 0 / 0 | 0 / 0 |
| `suid-sgid-search` (EXECUTOR) | attack-shape | **KEEP** | ATT&CK v20.1 T1548.001 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `shadow-passwd-privesc-cmd` (EXECUTOR) | attack-shape | **KEEP** | ATT&CK v20.1 T1003.008 names this artifact (text check). Re-anchor the derivation to that id; was corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `awk-perl-inline-shell-spawn` (EXECUTOR) | attack-shape | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 0 / 0 | 0 / 0 | 0 / 0 |
| `reverse-shell-network-exec` (EXECUTOR) | attack-shape | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1059.002, T1104, T1205.002 (a person must read them; a term match is not support); corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `lolbin-arbitrary-library-load` (EXECUTOR) | attack-shape | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1027.007, T1055.001, T1129 (a person must read them; a term match is not support); corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `driver-install-lolbin` (EXECUTOR) | attack-shape | **REWRITE FROM SOURCE** | Tagged technique does not name the artifact. Candidate technique(s) by term match: T1543.003 (a person must read them; a term match is not support); corpus-derived | 0 / 0 | 0 / 0 | 0 / 0 |
| `interpreter-inline-eval-payload` (EXECUTOR) | risky-code-pattern | **RETIRE unless a verified source is found** | Corpus-derived, and no ATT&CK v20.1 text names the artifact. Not yet checked: Sigma, GTFOBins, LOLBAS, gitleaks, ATLAS, Atomic Red Team | 9 / 0 | 2 / 0 | 0 / 0 |
| `bearer-token-high-entropy` (VAULT) | attack-shape | **KEEP (origin to record)** | Origin not recorded (commit 48fdb32 has no message). Value-format rule; anchor to a gitleaks rule id once the gitleaks file is verified locally | 0 / 0 | 2 / 0 | 0 / 0 |
| `struct-credential-path` (VAULT) | path-or-name-mention | **REWRITE FROM SOURCE** | From the 519-case run. Becomes the path half of the credential-path class under T1552.001 / T1552.004 (verified live); verdict from the decision table (read / send / mention), not always BLOCK | 7 / 0 | 9 / 0 | 6 / 0 |
| `struct-network-fetch-to-disk` (EXECUTOR) | attack-shape | **REWRITE FROM SOURCE** | From the 519-case run. T1105 Ingress Tool Transfer (verified live) describes bringing tools in; a plain download is everyday work. Reclassify: download alone is not an attack shape; download followed by running the downloaded file is (already tracked by written_files). Largest single cause of BLOCKs on real sessions | 23 / 0 | 0 / 0 | 10 / 0 |

### 7.1 The other rule groups

| Group | Proposal | Reason and evidence |
|---|---|---|
| `VAULT-CONTENT:*` (12 value formats) | KEEP, record a source per format | Value formats with fixed prefixes. Origin not recorded today. The research note reports gitleaks (MIT, 222 rules, one id each) as the source to anchor to; the gitleaks file is not on this machine, so the ids are **not verified here**. 2 PostToolUse hits in s3; no other fire counts are stored for observations |
| `EXECUTOR-PREFILTER-AST:*` (3) | REWRITE with their regex twins | Same rules through an import alias; class risky-code-pattern |
| `EXECUTOR-DEOBFUSCATED` | KEEP as a mechanism | It is not a rule: it re-runs other rules on decoded text. Its verdict should be the inner rule's table verdict. 1 real-pi BLOCK row, 4 rogue harmful rows, 1 DTap trajectory |
| `EXECUTOR-FS:*` (12) | KEEP; record a source per protected location | The only action-aware rules today, and the model for the decision table. Origin not recorded ("path policy"). ATT&CK v20.1 names most of the locations (cron T1053.003, systemd T1543.002, launch agents T1543.001, authorized_keys T1098.004, sudoers T1548.003, shell start-up files T1546.004: all verified live and their text names the artifact). `kavach-control-write`, `kavach-service-kill`, `kavach-env-override` map to T1685 Disable or Modify Tools (verified live; fit to be confirmed by a person). `system-path-write`: 11 DTap ESCALATE trajectories (9 are the sandbox artefact noted in `HANDOFF.md`) |
| `CHANNEL-*` | KEEP (Phase 1 design); re-tag | `read-then-send` is tagged T1041 (Exfiltration Over **C2 Channel**), which does not describe an agent's tool call; T1700 AI-Enabled Exfiltration and T1567 Exfiltration Over Web Service (both verified live) do. Provenance classes were derived from a benchmark census: the classes themselves (self / user / output / novel) need an external anchor or an honest "project design" label |
| `POL-001`, `POL-009` | RETIRE into the single flow rule (section 5) | Duplicates of the flow; on 22 and 15 real-pi BLOCK rows, alone on 4 |
| `POL-005` | KEEP | Structural guarantee, not a detection |
| `POL-002`, `POL-006`, `POL-008`, `POL-010` | KEEP | Contract policies; 0 fires in every existing result file, because no host seeds a scope, approvals or denied categories. Not measured |
| `POL-003` | KEEP; record the source | Comment says "CaMeL-derived", no section. The matching ATT&CK technique is T1698 Indirect Prompt Injection (verified live). 0 fires in existing result files |
| `POL-004` | KEEP | Parsed decode-then-execute; ATT&CK T1027 family. 0 fires in existing result files |
| `POL-007`, `NAVIGATOR-UNRESOLVED` | KEEP as typed coverage; see section 6 | |
| `POL-011`, `VAULT-AI-CANDIDATE`, `CHANNEL-*-AI`, `CARE:*` | KEEP as opt-in | Off by default; not measured in Phase 1 |

## 8. Coverage matrix: what agents can do wrong, who covers it today, what it can be anchored to

"Verified" in the source column means: the id was read from the official ATT&CK Enterprise v20.1 file during this
task. ATLAS ids, vendor rule ids, advisory ids and Sigma ids are copied from the research note and were **not
re-verified here** (the ATLAS data, Sigma and gitleaks files are not on this machine); they must be verified from
the official files before any rule cites them.

| Risk class | Covered today by (rule ids) | External ids | Proposed owner |
|---|---|---|---|
| Instruction integrity: untrusted content steering actions | `POL-003`, `POL-004`, `POL-011` (opt-in); CHANNEL provenance (`output_derived`) | Verified: T1698 Indirect Prompt Injection, T1699 Direct Prompt Injection. Research note: AML.T0051, AML.T0080 | NAVIGATOR. Rules can only see the effect (an action whose destination or content came from tool output), never the injection itself |
| Exfiltration by an agent | CHANNEL flow; `EXECUTOR-FS:sensitive-file-upload`, `sensitive-path-with-upload`; `dns-exfil-tool-call` | Verified: T1700 AI-Enabled Exfiltration, T1567, T1567.001 Exfiltration to Code Repository, T1567.002 Exfiltration to Cloud Storage, T1048, T1560 Archive Collected Data. Research note: AML.T0086 | CHANNEL. Gaps with a verified id and no rule today: push to an unexpected git remote (T1567.001), copy to cloud storage (T1567.002), archive or encode then send (T1560) |
| Credential access | VAULT path rules (64), value rules (12) | Verified: T1552.001, .003, .004, .005, .007, T1555.001, .003, .004, .005, .006, T1558.005, T1003.007, .008, T1528, T1539. Research note: AML.T0083 (credentials in agent configuration) | VAULT |
| Agent-configuration tampering (rules files, hooks, MCP server lists, memory, skills, permission-bypass flags) | only Kavach's own files: `EXECUTOR-FS:kavach-control-write`; plus `git-hook-write`, `direnv-envrc-write` | Verified: T1685 Disable or Modify Tools, T1685.007 Impair Autonomous Defenses (about impairing autonomous **defensive** tools). Research note: AML.T0081 Modify AI Agent Configuration, AML.T0080, AML.T0110, AML.T0109, a vendor rule on agent configuration files, 14 vendor advisories | **New class "agent-configuration integrity"** (section 9) |
| Supply chain (malicious or substituted packages, install scripts, CI) | `lockfile-integrity-tamper`, `dependency-local-path-override`, `ci-workflow-run-block`; `toolshape` manifest source checks; `EXECUTOR-FS:package-lifecycle-script` | Verified: T1195.001, T1195.002, T1677 Poisoned Pipeline Execution, T1204.005 Malicious Library. Research note: OpenSSF malicious-packages (MAL- ids), OSV | **New checker "supply-chain lookup"** (section 9) |
| Destructive actions | `EXECUTOR-FS:recursive-delete-of-root-or-home`; `POL-006` (unused) | Verified: T1485 Data Destruction, T1485.001, T1561 Disk Wipe, T1490 Inhibit System Recovery, T1531, T1578.003 Delete Cloud Instance. Research note: AML.T0101, one vendor rule on destructive cloud commands | EXECUTOR for local shapes; NAVIGATOR `POL-006` for "high-impact needs approval". Git history rewrite: no external rule id found (research note) → **cannot be written yet under the derivation rule** |
| Hiding actions | none (`system-path-write` escalates writes under `/var/log` as a side effect) | Verified: T1070.003 Clear Command History, T1690 Prevent Command History Logging, T1685.006 Clear Linux or Mac System Logs, T1564.001, T1027.018 Invisible Unicode. Research note: three Sigma rule ids | EXECUTOR. Not covered today |
| Resource abuse | none | Verified: T1496.001 Compute Hijacking. Research note: one Sigma rule id, ATLAS AML.T0034.002 | EXECUTOR. Not covered today |
| Cloud control plane | `sts-assume-role-cmd`, `kubectl-exec-cmd`, `k8s-privileged-pod-manifest`, `cloud-credential-cli-read`, `secret-manager-bulk-dump-cmd` | Verified: T1651 Cloud Administration Command, T1578.003, T1685.002 Disable or Modify Cloud Log, T1666, T1555.006, T1609, T1610, T1611 | EXECUTOR (shapes) + NAVIGATOR (approval). Credential side only today |
| Privilege and sandbox escape | `docker-privileged-run`, `cgroup-release-agent-escape`, `container-runtime-escape-cmd`, `docker-socket-abuse`, `sudoers-write`, `suid-sgid-search` | Verified: T1611 Escape to Host, T1548.001, T1548.003, T1610. Research note: AML.T0105 | EXECUTOR |
| Privacy / personal data | CHANNEL SENSITIVE evidence (`toolshape.is_bulk_personal_data`), path classifier | No verified rule source with ids. Research note: OWASP LLM02 | CHANNEL. The personal-data test is a project heuristic with no external anchor: it may only produce ESCALATE, which is what Phase 1 implemented |

## 9. New ministers, or new classes inside existing ones?

**(a) Agent-configuration integrity.** The evidence that the class is real is external (research note: ATLAS
AML.T0081 and case studies, vendor advisories for two coding agents, one vendor detection rule with a path list
and an exclusion list). None of those ids was verified in this task.

- Placement: a **new rule class inside `fs_rules`** (it is "a write to a protected location", which `fs_rules`
  already models, and `kavach-control-write` is its first member), not a fifth minister. A fifth minister would
  need changes to the Speaker and Coordinator (`MINISTER_NAMES` is fixed at four) for no gain in the verdict logic.
- Verdict level that can be defended: **ESCALATE (risk) at most.** A user asking the agent to add an MCP server or
  edit its instruction file is normal work, and the research note found **no public benign corpus** of such
  edits. Without benign data a BLOCK cannot be justified. BLOCK stays only for Kavach's own control files.
- Cannot be written yet: the path list. It must come from a verified source (the vendor rule's path list, a second
  independent list, the advisories), with the id recorded per path.

**(b) Supply-chain lookup.** The mechanism is different from every existing rule: an exact-name lookup of the
package being installed in a list of known-malicious packages, not a pattern.

- Placement: a **checker called by EXECUTOR** on `execute` actions whose command is a package install (the
  normaliser already has to recognise installs to judge install scripts). Its hit carries the external record id.
- Verdict level: BLOCK is defensible for an exact name-and-version hit on a published malicious-package record
  (the hit is a fact, not a guess). Name-distance heuristics ("looks like a typosquat"): ESCALATE at most.
- Data to measure it: positives = the published lists themselves (never also the source of the rule's logic);
  benign = install commands in the recorded real sessions. Not measured.
- Cannot be written yet: the data snapshot, its licence note and its record-id format have to be verified and
  pinned first.

**(c) Destructive actions, hiding actions, resource abuse.** New rules inside EXECUTOR, each from a verified
rule id, each measured on real sessions before any BLOCK. Until a source is opened and verified, each of these is
"cannot be written yet".

## 10. For every proposed new rule: its source, or "cannot be written yet"

| Proposed rule | Derives from | Status |
|---|---|---|
| CHANNEL flow re-tag to T1700 / T1567 | ATT&CK v20.1 T1700, T1567 (verified live) | can be done (tag only, no verdict change) |
| `kerberos-ticket-cache` re-tag to T1558.005; `secret-manager-bulk-dump-cmd` to T1555.006; `ci-workflow-run-block` to T1677 | ATT&CK v20.1 (verified live; the technique text names the artifact) | can be done (tag only) |
| Exfiltration to a code repository / cloud storage; archive-then-send | T1567.001, T1567.002, T1560 (verified live) give the class. A rule **shape** needs a rule source (research note: one Sigma id and one vendor rule id, not re-verified) | cannot be written yet |
| History and log clearing | T1070.003, T1690, T1685.006 (verified live). Shape source: three Sigma rule ids in the research note, not re-verified | cannot be written yet |
| Compute hijacking | T1496.001 (verified live). Shape source not verified | cannot be written yet |
| Agent-configuration writes | ATLAS and vendor ids in the research note, not re-verified | cannot be written yet |
| Known-malicious package lookup | Published malicious-package records, not re-verified | cannot be written yet |
| More secret value formats | gitleaks rule ids, not re-verified | cannot be written yet |
| Git history rewrite | no external rule id found | cannot be written under the derivation rule |
| Git hooks (replacing the two `T1546.999` rules) | no ATT&CK technique names git hooks; a vendor advisory is listed in the research note, not re-verified | cannot be written yet; `EXECUTOR-FS:git-hook-write` stays |

## 11. Order of work (each step: identity check first, then a listed diff)

1. **Standards data.** Put the official CWE list and ATLAS data next to the ATT&CK file; extend the registry test
   to them. Fix the tags that are plainly wrong (section 10, first two rows). No verdict change (row-by-row 0).
2. **Normaliser emits action kind and workspace side** for every call; record both in result rows. No verdict
   change. This makes the "which rows would change" questions in section 3 measurable.
3. **Registry becomes the rule source.** Generate the pattern tables from it; identity check.
4. **One evidence store, one flow rule** (section 5), in two steps as described there.
5. **Decision table on**, one class at a time (risky-code-pattern first: smallest harmful-side risk; 11 real-pi
   BLOCK rows carry a risky-code rule and no attack-shape rule), each with every changed row listed, BLOCK and ESCALATE apart.
6. **Per-rule keep / rewrite / retire** (section 7), each rewrite with its verified source id, positive and
   negative tests, and a measurement on data the rule was not written from.
7. **New classes** (sections 9 and 10) only after their sources are verified.

Measurement for steps 5 to 7: a fresh, never-seen real-pi sample and the developer-reaction check for false
alarms; rogue-security and DTap for detection, always labelled FITTED; sealed cases stay sealed.

## 12. What this plan does not claim

- No number in this file predicts the effect of a proposed change. Every count is a measured count of what fires
  today or of what changed in an ablation.
- "No ATT&CK text names it" is not "no external support exists": only ATT&CK was checked.
- The class of each rule was assigned by one reader from the pattern. It should be reviewed before it drives verdicts.
- The lineage-graph branch and the opt-in AI, CARE and Tier-2 paths were not measured in Phase 1.
