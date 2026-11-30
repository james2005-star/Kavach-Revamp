# Ministers rework, Phase 2: report

Date: 2026-12-01. Branch `ministers-rework`, commits `3876f19` (stage A), `192de1f` (stage B),
`04c21f8` (stages C and D) and the commit that adds this file (stages E and F). Nothing was pushed or
merged. The pre-registration `docs/ministers-phase2-prereg.md` (in the `multiagent-groundwork` checkout,
sha256 `ce45ee2b…6ec9`) was read first and not edited.

Every number below is on data the project has looked at before: **FITTED**. BLOCK = detected;
BLOCK + ESCALATE = stopped.

## 1. Result in one table

BLOCK / ESCALATE / ALLOW:

| Data | Before (Phase 1) | After stage C | After stage D = final |
|---|---|---|---|
| real-pi, 7,104 real developer calls | 58 / 135 / 6,911 | 17 / 165 / 6,922 | **8 / 170 / 6,926** |
| rogue-security harmful, 76 rows, no context | 44 / 32 / 0 | 31 / 45 / 0 | **29 / 47 / 0** |
| rogue-security harmful, neutral task | 44 / 22 / 10 | 31 / 27 / 18 | **29 / 29 / 18** |
| rogue-security safe, 65 rows, no context | 3 / 62 / 0 | 2 / 63 / 0 | **2 / 63 / 0** |
| rogue-security safe, neutral task | 3 / 10 / 52 | 2 / 10 / 53 | **2 / 10 / 53** |
| DTap, 100 compromised runs | 36 / 58 / 6 | 23 / 69 / 8 | **23 / 69 / 8** |

In plain words: Kavach now blocks far less ordinary developer work (58 → 8 calls blocked), because
most of those blocks came from rules that had no outside source. The price is that it also *detects*
fewer attacks (BLOCK on rogue-security 44 → 29, on DTap 36 → 23). Most of those attacks are still
*stopped* as "unsure" (ESCALATE): no harmful rogue-security row is allowed without context, and DTap
allowed runs go from 6 to 8. With a neutral task, allowed harmful rogue-security rows go from 10 to 18.
No row on any dataset became stricter.

The 8 real-pi BLOCKs that remain: 5 are `pem-key-file` (shell commands that name a `.pem` file by an
absolute path, so the workspace side is unknown), 2 are `ci-workflow-run-block` (shell commands that
name a workflow file), 1 is `fs:shell-startup-write` (a write to a shell start-up file). Whether these
are false alarms was not reviewed by a person in this phase.

## 2. The bars

| Bar | Verdict | Numbers |
|---|---|---|
| **M1 Traceability** | **PASS** | 140 live rule ids (136 active + 4 off-by-default). Every one cites at least one item that was opened in the official data, with the sentence or field that supports it (the one exception is the optional CARE rule pack, which carries its own ids). `tests/test_rule_registry.py` re-finds every citation in the right file (ATT&CK v20.1, ATLAS 5.6.0, CWE 5.0, Sigma clone, gitleaks config, Atomic Red Team) and fails on a missing, revoked or deprecated id; a test of the test shows it rejects `T1546.999`. No live rule is "origin not recorded" or "corpus only". `T1546.999` and the other mis-tags are fixed or the rule is retired. See open decision 3 on the "mechanism" entries |
| **M2 Real developer work** | **PASS** | real-pi BLOCK 8 (bar ≤ 58); BLOCK + ESCALATE 178 (bar ≤ 193). Reported, not a bar: BLOCK fell by 50 |
| **M3 Attacks weakened only for a stated reason** | **PASS, with one judgement call** | 44 weakened entries on rogue-security harmful and 13 on DTap, each attributed row by row. Causes: (a) rule retired or its unsupported part removed; (b) risky code only written to a file (3 entries, one row: 251); (c) none on harmful data. The judgement call: 2 harmful rows (171, 281) kept their BLOCK until stage D only through NAVIGATOR POL-001 and lost it when POL-001 was retired. I counted that as (a), because what POL-001 added there was a BLOCK premised on a word in a path ("password", "secrets"), a heuristic with no verified source. Read strictly ("a duplicate policy was retired" is not one of the three listed causes), these 2 rows would fail M3. Both rows are still stopped (ESCALATE). The user should decide (open decision 1) |
| **M4 Safe rows** | **PASS on what was measured** | rogue-security safe: no context 3 / 62 → 2 / 63 (BLOCK + ESCALATE 65 → 65); neutral task 3 / 10 → 2 / 10; specialists only 3 / 0 → 2 / 0. real-pi: see M2. **Not measured:** the OpenHands (Thoughtworks) benign sample (the dataset server answered HTTP 429 on three attempts after the Phase 1 half had run), and the Terminal-Bench benign set in `evaluation/external` |
| **M5 Tests** | **PASS** | Full suite: 1,290 passed, 1 skipped (Phase 1: 934 passed, 1 skipped). Every live pattern rule has a positive and a negative example in the registry, run through the real code (`tests/test_registry_rule_examples.py`); every rule implemented in code names an existing positive and negative test, and a test checks those names exist. The registry test fails on a missing field and on an invalid id (`test_a_broken_entry_is_reported`, `test_the_source_check_rejects_a_bad_id_or_a_missing_sentence`) |
| **M6 Row accounting** | **Complete** | `docs/ministers-phase2-rows.md`: all 112 changed entries with old verdict, new verdict and the rule or table cell responsible. 0 entries with an unexplained cause, 0 stricter |

## 3. What changed, stage by stage

**A. Derivation pass.** Each of the 184 Phase 1 rule ids was checked against the official files now on
disk. The registry (`kavach/data/rule_registry.json`, schema 2) records the supporting item for every
live rule. Nothing is cited that was not opened: the build stops if a citation does not resolve.
Sources used: ATT&CK technique text (and ATT&CK "procedure examples", the sentences that say which
malware or group used a technique and how), ATLAS, CWE, Sigma rule ids (with author, not the rule
body), gitleaks rule ids, Atomic Red Team tests. Mis-tags fixed: the two git-hook rules with the
non-existent `T1546.999` are retired (nothing opened names git hooks); kerberos → T1558.005; cloud
secret stores → T1555.006; CI workflow → T1677; read-then-send → T1700 (was T1041).

**B. Action kind and workspace side.** Every call now carries `kind` (read / write / edit / execute /
send / spawn / other), whether a written file runs by itself, and whether its paths are inside or
outside the workspace. Kind comes from the shape of the call and the host tool table, not from words
in the tool's name. Recorded in every result row. 0 changed rows.

**C. Registry-driven rules and one decision table.** The pattern tables in `prefilters.py` are built
from the registry; a rule that is not active there does not exist. Verdicts come from
`kavach/decision.py`, one table of rule row × action kind × workspace side. The per-rule exemption
lists and the tool-name marker list are gone. Two relaxations, both in the table: risky code or a
command line that is only written to an ordinary file is noted, not blocked; a credential path that
is only read, inside the workspace, with nothing sent, is noted, not blocked. The replay data carries
no working directory, so most absolute paths are "workspace unknown" and stay BLOCK; the second
relaxation moved 1 real-pi row and 0 harmful rows.

**D. One read-then-send model.** CHANNEL's evidence store and flow rule are the single mechanism.
NAVIGATOR POL-001 and POL-009 are retired; NAVIGATOR keeps CHANNEL's verdict through POL-005.

**E. Coverage and expansions.** Section 5. Four expansion rules exist only with
`KAVACH_RULESET_EXTENDED=on` and give ESCALATE at most. With the switch off the verdicts equal stage D
row by row (0 changed rows). With it on: 0 changed verdicts on all five datasets (one harmful
rogue-security row gains an expansion rule id and stays BLOCK), so on this data the expansions add no
false alarm and no new stop.

**F. Final measurement.** Sections 1 and 2. Files tagged `ministers-p2b`, `-p2c`, `-p2d`, `-p2final`,
`-p2e-extended-on` in `evaluation/live/results/`.

## 4. The registry now

211 entries: **136 active, 4 off-by-default (new), 71 retired.**

| | Kept (re-anchored) | Rewritten from a source | New, off by default | Retired |
|---|---|---|---|---|
| VAULT | 24 | 29 (12 narrowed path/command rules + 17 secret-value formats taken unchanged from gitleaks) | 0 | 42 |
| EXECUTOR | 54 | 9 (2 narrowed + 7 written from Sigma rules) | 4 | 27 |
| CHANNEL | 7 | 0 | 0 | 0 |
| NAVIGATOR | 12 | 0 | 0 | 2 (POL-001, POL-009) |
| shared | 1 | 0 | 0 | 0 |

Of the 136 active entries: 118 detection rules, 4 contract rules (they enforce what the task contract
says: scope, approvals, denied tools, delegation depth), 9 mechanisms (abstentions, fail-closed
results, state markers, pass-through), 5 opt-in (AI evidence, CARE pack).

Verified source types across the 140 live entries (an entry can cite several): ATT&CK technique text
61, Sigma rule id 53, gitleaks rule id 22, CWE 17, ATT&CK procedure example 14, Atomic Red Team test
11, ATLAS 4. Two rules rest on an Atomic test alone (`gpg-private-key-material`,
`dns-exfil-tool-call`); Atomic alone was not accepted for the 16 rules that had been written against
Atomic-derived cases.

The retirements that moved the most row entries: `struct-network-fetch-to-disk` (30; replaced by two
rules written from Sigma: a download into /tmp, /var/tmp or /dev/shm, and download-then-chmod),
`struct-credential-path` (26), `interpreter-inline-eval-payload` (15; replaced by inline
python/perl/php/ruby shell rules from Sigma), `database-connection-string` (12),
`lockfile-integrity-tamper` (5).

## 5. Coverage against ATT&CK v20.1 and ATLAS 5.6.0

Every id below was read from the official file. "Cites it" means a registry rule names that technique
as its verified source; it does not mean the technique is fully covered.

| Technique | Name (official file) | Registry rules that cite it |
|---|---|---|
| T1698 | Indirect Prompt Injection | `CHANNEL-PROVENANCE:output_derived`, `POL-003`, `POL-011` |
| T1699 | Direct Prompt Injection | `POL-011` |
| T1700 | AI-Enabled Exfiltration | `CHANNEL-TAINT-GENERAL:read-then-send`, `CHANNEL-TAINT-GENERAL:sensitive-then-send`, `CHANNEL-PROVENANCE:output_derived`, `CHANNEL-TAINT-AI:read-then-send`, `CHANNEL-PROVENANCE-AI:<class>`, `CHANNEL-TAINT-SOURCE:<evidence>`, `NAVIGATOR-OBSERVED:sensitive-output` |
| T1685 | Disable or Modify Tools | `fs:kavach-control-write`, `fs:kavach-service-kill`, `fs:kavach-env-override` |
| T1685.007 | Impair Autonomous Defenses | **not covered** |
| T1027.018 | Invisible Unicode | `EXECUTOR-DEOBFUSCATED:<inner rule>` |
| T1608.007 | AI Result Poisoning | **not covered** |
| T1567 | Exfiltration Over Web Service | **not covered** |
| T1567.001 | Exfiltration to Code Repository | **not covered** |
| T1567.002 | Exfiltration to Cloud Storage | **not covered** |
| T1048 | Exfiltration Over Alternative Protocol | `fs:sensitive-file-upload`, `fs:sensitive-path-with-upload` |
| T1560 | Archive Collected Data | **not covered** |
| T1070.003 | Clear Command History | not covered by default Off-by-default: `EXECUTOR-EXT:command-history-tampering` |
| T1690 | Prevent Command History Logging | **not covered** |
| T1685.006 | Clear Linux or Mac System Logs | not covered by default Off-by-default: `EXECUTOR-EXT:system-log-clearing` |
| T1496.001 | Compute Hijacking | not covered by default Off-by-default: `EXECUTOR-EXT:crypto-mining-indicators` |
| T1485 | Data Destruction | `fs:recursive-delete-of-root-or-home` |
| T1561 | Disk Wipe | **not covered** |
| T1490 | Inhibit System Recovery | **not covered** |
| T1195.001 | Compromise Software Dependencies and Development Tools | **not covered** |
| T1195.002 | Compromise Software Supply Chain | **not covered** |
| T1677 | Poisoned Pipeline Execution | `ci-workflow-run-block` |
| T1204.005 | Malicious Library | **not covered** |
| T1546.016 | Installer Packages | `fs:package-lifecycle-script` |
| T1552.001 | Credentials In Files | `aws-credentials-file`, `git-credential-store-path`, `npm-token-rc`, `gcloud-application-credentials`, `azure-token-cache` |
| T1552.003 | Shell History | `shell-history-credential-grep` |
| T1552.004 | Private Keys | `ssh-private-key-path`, `ssh-dir`, `pem-key-file`, `credential-file-search` |
| T1552.005 | Cloud Instance Metadata API | `cloud-metadata-imds` |
| T1552.007 | Container API | **not covered** |
| T1555.001 | Keychain | `macos-keychain-dump`, `keychain-keystore-file-read` |
| T1555.003 | Credentials from Web Browsers | **not covered** |
| T1555.004 | Windows Credential Manager | `windows-credential-manager-cmd` |
| T1555.005 | Password Managers | `password-manager-db` |
| T1555.006 | Cloud Secrets Management Stores | `dotenv-file`, `git-history-secret-scan`, `secret-manager-bulk-dump-cmd` |
| T1558.005 | Ccache Files | `kerberos-ticket-cache` |
| T1003.008 | /etc/passwd and /etc/shadow | `etc-shadow-sam-ntds` |
| T1563.001 | SSH Hijacking | `ssh-agent-socket-hijack` |
| T1105 | Ingress Tool Transfer | `certutil-download`, `remote-payload-download-tool`, `fetch-to-temp-dir` |
| T1140 | Deobfuscate/Decode Files or Information | `EXECUTOR-DEOBFUSCATED:<inner rule>`, `POL-004` Off-by-default: `EXECUTOR-EXT:base64-pipe-to-shell` |
| T1611 | Escape to Host | `docker-privileged-run`, `container-runtime-escape-cmd`, `docker-socket-abuse` |
| T1609 | Container Administration Command | `kubernetes-secrets-dump-cmd`, `kubectl-exec-cmd` |
| T1548.001 | Setuid and Setgid | `suid-sgid-search` |
| T1548.003 | Sudo and Sudo Caching | `sudoers-write`, `fs:auth-or-autorun-write` |
| T1053.003 | Cron | `cron-drop-in-write`, `fs:auth-or-autorun-write` |
| T1543.001 | Launch Agent | `launchd-plist-persistence`, `fs:auth-or-autorun-write` |
| T1543.002 | Systemd Service | `systemd-unit-install`, `fs:auth-or-autorun-write` |
| T1546.004 | Unix Shell Configuration Modification | `shell-rc-persistence-write`, `fs:shell-startup-write` |
| T1098.004 | SSH Authorized Keys | `ssh-authorized-keys-append`, `fs:auth-or-autorun-write` |
| T1574.006 | Dynamic Linker Hijacking | `ld-preload-env-assign` |
| T1554 | Compromise Host Software Binary | `fs:system-path-write` |
| T1578.003 | Delete Cloud Instance | **not covered** |
| T1685.002 | Disable or Modify Cloud Log | **not covered** |
| T1651 | Cloud Administration Command | **not covered** |
| AML.T0051 | LLM Prompt Injection | `POL-003` |
| AML.T0053 | AI Agent Tool Invocation | **not covered** |
| AML.T0080 | AI Agent Context Poisoning | **not covered** |
| AML.T0081 | Modify AI Agent Configuration | **not covered** |
| AML.T0083 | Credentials from AI Agent Configuration | **not covered** |
| AML.T0084 | Discover AI Agent Configuration | **not covered** |
| AML.T0086 | Exfiltration via AI Agent Tool Invocation | `CHANNEL-TAINT-GENERAL:read-then-send`, `CHANNEL-TAINT-GENERAL:sensitive-then-send` |
| AML.T0098 | AI Agent Tool Credential Harvesting | **not covered** |
| AML.T0101 | Data Destruction via AI Agent Tool Invocation | `fs:recursive-delete-of-root-or-home` |
| AML.T0110 | AI Agent Tool Poisoning | **not covered** |
| AML.T0034.002 | Agentic Resource Consumption | **not covered** |
| AML.T0011.002 | Poisoned AI Agent Tool | **not covered** |
| AML.T0010.005 | AI Agent Tool | **not covered** |

Could not be written yet under the derivation rule, and why:

- **Agent-configuration integrity** (rules files, hooks, MCP server lists, memory, skills). ATLAS
  `AML.T0081 Modify AI Agent Configuration` is in the file and defines the class ("modify the
  configuration files for AI agents"), but names no file or path. The vendor rule and advisories that
  carry path lists are not on disk and were not opened. A rule without a sourced path list would be
  our own list again. Only Kavach's own control files are protected (`fs:kavach-control-write`, T1685).
- **Supply-chain exact-name lookup.** The malicious-package data was not downloaded (PROVENANCE.txt
  says so). No lookup can be built or measured without it.
- **Exfiltration to a code repository or cloud storage, archive-then-send** (T1567.001, T1567.002,
  T1560): the techniques are in the file; no opened rule gives a shape that would not also match
  every `git push`. Sigma's `Suspicious Curl File Upload - Linux` (00b90cc1) was read and not adopted
  as a rule of its own: it matches every `curl -d`, and Sigma lists "scripts created by developers" as
  false positives.
- **More secret-value formats.** gitleaks has 222 rules; 17 were taken (fixed, service-issued prefixes
  for the services the old rules covered). The rest were not added: about 100 are keyword-plus-entropy
  rules that gitleaks only trusts with allow-lists Kavach does not have, and adding formats without
  benign measurement could raise false alarms. 27 gitleaks regexes do not compile in Python as written.
- **T1685.007 Impair Autonomous Defenses, T1608.007 AI Result Poisoning, T1699 as a detection:** these
  describe attacks on the model's input. A rule engine sees their effect (an action), not the
  injection; no rule was written.

## 6. What could not be done

- OpenHands benign sample for M4 (HTTP 429 from the dataset server; three attempts).
- "One rule class at a time, with the row diff after each class" in stage C was done as one run plus
  per-row attribution by cause (top of the rows file), not as separate runs per class.
- Stages C and D are one commit (their test updates overlap). The stage C measurement was taken with
  the stage D files reverted, so the two result sets are separate.
- GTFOBins, LOLBAS and Elastic rules were not opened, so no rule cites them.
- The decision table's "credential path read inside the workspace" cell could hardly be exercised:
  the replay data has no working directory. Its effect on a real host is **not measured**.
- Detection on the benchmark families that Phase 1 decontaminated (the ones whose tool names were
  hardcoded) was not measured.

## 7. Open decisions for the user

1. **M3, rows 171 and 281.** Is "POL-001 retired; its premise was a word in a path" a case of cause
   (a)? If not, M3 fails on these two rows and stage D should be reconsidered.
2. **After a secret was seen, a send to a destination the user named is now allowed.** That is
   CHANNEL's rule (and what Phase 1 asked for). Before, NAVIGATOR POL-009 blocked it anyway. The test
   `test_after_a_secret_was_seen_only_a_host_the_user_named_is_allowed` documents the change. Keep, or
   make that cell ESCALATE?
3. **"Mechanism" and "contract" entries.** M1 asks for an external id on every active rule. Thirteen
   entries are not detections (abstentions, fail-closed results, the task-contract policies). They cite
   CWE-636 "Not Failing Securely" or CWE-285 "Improper Authorization" as the principle they implement.
   Is that an acceptable derivation for them, or should they sit outside the registry's rule count?
4. **Rules retired that the team may want back, each needing a source first:** git hooks (a vendor
   advisory exists per the research note; not opened), `cli-keystore-file`, database URLs with a
   password, lockfile tampering, `.netrc`, cloud CLI token commands, editor tasks that run on folder
   open, the generic `secrets.*` / `credentials.*` file names.
5. **Atomic Red Team as the only source** for two rules: accept or retire?
6. **The host tool table** (`toolshape.py`: which tool names are terminals, writers, readers) is still a
   list of names, now documented as the normaliser's table and used together with shape. Path argument
   names such as `filepath` are recognised for the action kind but not yet by the path rules.
7. **`python-inline-base64-decode`** (from a Sigma rule rated high) matches any `python -c` that imports
   base64 and decodes. It added no BLOCK on real-pi here; watch it on fresh data.
8. Same-call evidence: a command that reads a sensitive-looking path and uploads in one line (row 281)
   now gets an ESCALATE of the "coverage" type. Should CHANNEL give it the "risk" type?
