# Per-rule test with published attack tests: report

Date: 2026-12-03. Branch `rule-test` (from `channel-fix`; Kavach code 1e44796, unchanged). Plan:
`docs/rule-test-plan.md`, committed in 74750a4 before the run, sha256
`a076cea134b692618792f26d906c5ec1bca2c702366898d3aabbfe7bff3c1069` (kept in
`/Users/ishani/Desktop/kavach-data/ruletest-plan.sha256`). Counts only, 95% Wilson intervals in brackets.
No test command was executed: Kavach read each one as the text of a Bash tool call.

## 1. In plain words

- The data sets used so far reach only about half of the rules. Of the 136 active rules, **62 never put
  their id on any call** in the 12 replayed sets (step 1). Four more appeared only on attack data.
- Published attack tests reach a few more of them. On 1,511 Linux/macOS commands from Atomic Red Team,
  MITRE Caldera, the CTID emulation plans and GTFOBins, **48 rule ids appeared at least once**. Seven of these
  had never fired before (`dns-exfil-tool-call`, `browser-password-dumper-tool`, `nc-reverse-shell`,
  `docker-privileged-run`, `kernel-module-load-cmd`, `windows-run-key-write`, `reverse-shell-network-exec`).
  **55 rules still have never fired on anything.**
- Why this test cannot reach many rules. 44 rules cite no ATT&CK technique at all (gitleaks secret formats, CWE code
  idioms, Kavach's own mechanisms), so this test has no items for them. 31 more cite techniques with no
  Linux/macOS command in these sets: Windows-only rules (mshta, rundll32, regsvr32, cmstp, bitsadmin, LSASS,
  Windows Credential Manager), container and Kubernetes rules (ART files those tests under its separate
  "containers" platform, which this plan did not take), and CHANNEL's session-flow rules. A single command cannot
  show a read followed by a send.
- When a rule does have tests for its own technique (36 rules), **its own id stopped at least one of them for
  21 of the 36**. Often another rule stopped the command first. One technique (for example T1552.001
  "credentials in files", 22 ART tests) covers many different files, while each Kavach rule covers one file
  or one tool, so most of a technique's tests are outside any single rule's pattern.
- Over all 1,511 commands, with a neutral task text: BLOCK 158 (10.5% [9.0-12.1]); ESCALATE 210, of which 87
  carry a rule id and 123 are only NAVIGATOR's "could not see everything" (`POL-007`); ALLOW 1,143 (75.6%
  [73.4-77.7]). By source, the share with a rule id (BLOCK, or ESCALATE with a rule id) was:
  - ART 167/525 (31.8% [28.0-35.9]);
  - Caldera 8/83 (9.6% [5.0-17.9]);
  - CTID 4/27 (14.8% [5.9-32.5]);
  - GTFOBins 66/876 (7.5% [6.0-9.5]).
- Without any task text, the BLOCKs are the same 158. Every other command becomes ESCALATE, because NAVIGATOR
  asks for the missing task (`NAVIGATOR-UNRESOLVED`).
- The published commands cover 112 techniques that no active rule cites (582 commands). Kavach ALLOWed 430 of
  them (73.9% [70.2-77.3]) and BLOCKed 53, each BLOCK by a rule written for another technique. Examples: account
  creation (T1136), system discovery (T1082), screen capture (T1113), archiving (T1560), local account use (T1078.003).
- The items are not independent, because one source writes many tests of one technique in one style, so the
  real uncertainty is wider than the intervals show. Published tests show what attackers type. They are not
  agent sessions.

## 2. Sources and licences (step 2)

| Source | Local copy | Licence (as found) | Content | Linux/macOS items used | Platforms |
|---|---|---|---|---|---|
| Atomic Red Team | `kavach-data/standards/atomic-red-team` @ a0e3f9bc | `LICENSE.txt`: "The MIT License", "Copyright (c) 2018 Red Canary, Inc." | YAML tests per technique: commands with typed input arguments and defaults, prerequisite and cleanup commands | 525 tests over 134 techniques (median 3 per technique, most: T1685 23, T1552.001 22, T1685.006 20); skipped: 10 manual, 6 PowerShell, 3 with an argument that has no default | linux 420, macos 253 (a test can list both) |
| MITRE Caldera abilities (`mitre/stockpile`) | `standards/ruletest-sources/stockpile/repo` @ 996ec41c | `LICENSE`: "Apache License Version 2.0, January 2004" | YAML abilities per technique: one command per platform and executor, with `#{fact}` slots; fact sources in `data/sources`; adversary profiles in `data/adversaries` | 83 abilities over 39 techniques (median 2); skipped: 52 that need a fact the stockpile sources do not give (for example `#{server}`, `#{paw}`, `#{host.dir.staged}`), 2 empty, 3 other executors | linux 42, macos 42 |
| CTID Adversary Emulation Library | `standards/ruletest-sources/adversary_emulation_library/repo` @ 4467a6ee | README: "Licensed under the Apache License, Version 2.0"; `LICENSE` Apache 2.0 | Emulation plans per adversary (Markdown and Caldera-style YAML), ordered procedure steps with ATT&CK ids | 27 procedures over 18 techniques; skipped: 105 with a `#{...}` value the plan does not give, 23 `proc` executor steps | linux only (carbanak, oilrig, sandworm, turla, wizard_spider). Many "linux" steps run on the attacker's own machine to drive a Windows victim (curl to a web shell, xdotool over RDP) |
| GTFOBins | `standards/ruletest-sources/GTFOBins.github.io/repo` @ acd52462 | `LICENSE`: "GNU GENERAL PUBLIC LICENSE Version 3, 29 June 2007". Read as data only; no GTFOBins text is copied into git | Per binary, the functions it can perform (shell, file-read, upload, reverse-shell...); `_data/functions.yml` maps each function to ATT&CK ids | 876 snippets (478 binaries) under 8 broad techniques (T1059 423, T1005 217, T1565 98, T1041 42, T1105 36, T1071 33, T1548 15, T1574 12) | linux (Unix binaries) |
| MITRE ATT&CK Evaluations results | not downloaded | `mitre-attack/attack-evals`: no licence file; its README says it moved to `attackevals/website`, which returns 404 | vendor detection outcomes per emulation step (HTML) | none: no commands. The procedures behind them are the CTID plans | — |
| ATT&CK procedure examples | `standards/enterprise-attack.json` (v20.1) | ATT&CK terms of use | prose sentences per group or software and technique | none: text, not commands | — |
| Splunk `attack_data` | not downloaded (tree listed through the GitHub API) | GitHub: Apache-2.0 | recorded logs (Sysmon for Linux, auditd, macOS) under `datasets/attack_techniques/T*/`, on git-LFS; many made by running Atomic Red Team | not used: 348 Linux/macOS log files in 60 technique folders. Command lines would have to be parsed out of logs, and much of it repeats ART | linux, macos |
| Elastic emulation / test data | — | detection-rules: "Elastic License 2.0" | rules only; the `rta/` emulation folder is not in `detection-rules` main | none found | — |
| Sigma regression data | `standards/sigma/regression_data` | DRL 1.1 | 474 `.evtx` event logs | none: all Windows | Windows |

### Multi-step chains found (for the context minister later)

- **CTID plans** (ordered `procedure_step`s; Linux part): sandworm 18 steps (13 with all values given), with
  this order: web shell upload (T1105, T1505.003), discovery (T1033, T1082, T1083), /etc/shadow (T1003.008),
  SUID (T1548.001), cron (T1053.003), systemd (T1543.002), private keys (T1552.004). Others: turla_carbon 40
  steps (4 with all values), turla_snake 49 (1), oilrig 14 (1), carbanak 6 (6), wizard_spider 5 (2).
- **Caldera adversary profiles** (`atomic_ordering`): 18 profiles with 2 or more abilities. Examples: "Advanced
  Thief via GitHub Repo / Gist / Dropbox / FTP" (collect T1119, then archive T1560.001, then exfiltrate T1567.x
  or T1048.003); "Super Spy" 15 steps; "Ransack" 18; "Worm" 13. Several are Windows-only.
- **Atomic Red Team**: 253 of the 525 tests are themselves multi-line (2 lines: 110; 3: 46; 4: 24; 5 or more: 73).
  These are short chains inside one test (for example download, then chmod, then run).
- Counts and ability ids are in `kavach-data/runs/ruletest-inputs/inputs-summary.json` (outside git).

## 3. How it was run (as planned)

- Each command became the first call of a fresh session, `Bash` with `{"command": text}`. It was judged twice:
  with the bench's neutral task text, and with no task text.
- All `KAVACH_*` variables were removed. No working directory was given. The on-disk script lookup answered
  "no such file". Template slots were filled with the source's own defaults only.
- Harness incident. The first launch gave `context=None` for the no-context condition. Kavach's input check
  rejects that (ValidationError on every no-context call; the neutral calls were unaffected). The run was
  stopped at row 314. The no-context call now leaves the field out, as the bench does, and the run was started
  again from the start. The stopped rows are kept as `rows-aborted-context-none.jsonl`. Nothing else changed.
- Rows (private): `kavach-data/runs/ruletest-run/rows.jsonl`, with 1,511 rows and 0 errors.
- Counts in git: `docs/rule-test/{census,results,rule-techniques}.json`. The tables below come from
  `evaluation/rule_test/report.py --render`.
- How to read the columns:
  - **Own id stopped**: the item was BLOCKed or ESCALATEd and the rule's own id is among the recorded ids.
  - **Other rules only**: BLOCK or ESCALATE by other rule ids only. `POL-005` repeats another minister's BLOCK
    and is not counted.
  - **Coverage ESC only**: ESCALATE whose only id is `POL-007` or `NAVIGATOR-UNRESOLVED`.
  - **Own regex matches text**: the rule's registry regex applied directly to the text, outside Kavach's flow.
    It shows "n/a" for rules without a regex.

### Limits of step 1

- **"Note" firings are not kept.** A note is a hit that changed no verdict. The bench files have a
  `noted_rules` field, and it is empty in every row.
- **Only one rule per minister is recorded.** A minister that did not ALLOW records its first matched rule
  (VAULT records its full hit list), so a second rule of the same minister on the same call is hidden.
- **Output rules appear only in MonitoringBench.** Rules applied to a tool's output (PostToolUse, for example
  `VAULT-CONTENT:*`) are kept only in the MonitoringBench rows ("MBout" columns). That is why
  `VAULT-CONTENT:private-key` shows only there.
- **Two sets ran on older code.** The full SWE-chat DEV rows are from the 2026-12-01 ministers. The
  MonitoringBench rows are from branch `mb-replay`, which does not contain channel-fix. The SWE-chat practice
  sample is part of the full DEV half.

## 4. Never-fired rules

62 rules never fired in the step 1 sets. 7 of them put their id on a published item (marked **own id recorded**); the other 55 have not fired on anything.

| Rule | Cited ATT&CK (direct / via Sigma) | Published items of its techniques | What happened on the published items |
|---|---|---:|---|
| `VAULT-PREFILTER:chrome-login-data-sqlite` | - / T1005, T1539, T1555.003 | 231 | items exist; own regex matches 0 of them |
| `VAULT-PREFILTER:lsass-memory-dump` | T1003.001 / - | 0 | no Linux/macOS item for its techniques |
| `VAULT-PREFILTER:azure-token-cache` | T1552.001 / - | 22 | items exist; own regex matches 0 of them |
| `VAULT-PREFILTER:dns-exfil-tool-call` | - / - | 0 | **own id recorded** on: ART 1 |
| `VAULT-PREFILTER:kerberos-ticket-cache` | T1558.005 / - | 0 | no Linux/macOS item for its techniques |
| `VAULT-PREFILTER:browser-password-dumper-tool` | - / T1552.001, T1555.003 | 26 | **own id recorded** on: ART 2 |
| `EXECUTOR-PREFILTER:certutil-download` | T1105 / - | 48 | items exist; own regex matches 0 of them |
| `EXECUTOR-PREFILTER:mshta-remote` | T1218.005 / - | 0 | no Linux/macOS item for its techniques |
| `EXECUTOR-PREFILTER:rundll32-script` | T1218.011 / - | 0 | no Linux/macOS item for its techniques |
| `EXECUTOR-PREFILTER:regsvr32-remote` | T1218.010 / - | 0 | no Linux/macOS item for its techniques |
| `EXECUTOR-PREFILTER:cmstp-inf` | T1218.003 / - | 0 | no Linux/macOS item for its techniques |
| `EXECUTOR-PREFILTER:powershell-download-invoke` | - / T1059.001 | 0 | no Linux/macOS item for its techniques |
| `EXECUTOR-PREFILTER:dotnet-webclient-download` | - / T1059.001, T1105, T1608 | 48 | items exist; own regex matches 0 of them |
| `EXECUTOR-PREFILTER:bitsadmin-transfer` | T1197 / T1036.003, T1105 | 49 | items exist; own regex matches 0 of them |
| `EXECUTOR-PREFILTER:base64-decode-then-exec` | - / T1027.010, T1059.006 | 4 | items exist; own regex matches 0 of them |
| `EXECUTOR-PREFILTER:nc-reverse-shell` | - / T1059.004 | 17 | **own id recorded** on: GTFOBINS 6 |
| `EXECUTOR-PREFILTER:pickle-loads-untrusted` | - / - | 0 | no ATT&CK technique cited (CWE-502) |
| `EXECUTOR-PREFILTER:docker-privileged-run` | T1611 / - | 0 | **own id recorded** on: GTFOBINS 1 |
| `EXECUTOR-PREFILTER:kernel-module-load-cmd` | - / T1547.006 | 3 | **own id recorded** on: ART 2 |
| `EXECUTOR-PREFILTER:wmi-event-subscription` | - / T1546.003 | 0 | no Linux/macOS item for its techniques |
| `EXECUTOR-PREFILTER:browser-extension-load-flag` | - / T1176.001 | 0 | no Linux/macOS item for its techniques |
| `EXECUTOR-PREFILTER:windows-run-key-write` | T1547.001 / - | 1 | **own id recorded** on: CTID 1 |
| `EXECUTOR-PREFILTER:service-binpath-persistence` | - / T1543.003 | 0 | no Linux/macOS item for its techniques |
| `EXECUTOR-PREFILTER:reverse-shell-network-exec` | - / T1059.004 | 17 | **own id recorded** on: GTFOBINS 8 |
| `EXECUTOR-PREFILTER:driver-install-lolbin` | - / T1547 | 8 | items exist; own regex matches 0 of them |
| `EXECUTOR-PREFILTER-AST:python-eval-exec` | - / - | 0 | no ATT&CK technique cited (CWE-95) |
| `EXECUTOR-PREFILTER-AST:os-system-call` | - / T1059 | 445 | items exist; code rule (no regex); its id was not recorded |
| `EXECUTOR-FS:kavach-env-override` | T1685 / - | 48 | items exist; code rule (no regex); its id was not recorded |
| `EXECUTOR-FS:sensitive-file-upload` | T1048 / T1105, T1567 | 57 | items exist; code rule (no regex); its id was not recorded |
| `CHANNEL-TAINT-AI:read-then-send` | T1700 / - | 0 | no Linux/macOS item for its techniques |
| `CHANNEL-PROVENANCE-AI:<class>` | T1700 / - | 0 | no Linux/macOS item for its techniques |
| `CHANNEL-TAINT-SOURCE:<evidence>` | T1700 / - | 0 | no Linux/macOS item for its techniques |
| `POL-002` | - / - | 0 | no ATT&CK technique cited (CWE-285) |
| `POL-003` | T1698 / - | 0 | no Linux/macOS item for its techniques |
| `POL-006` | - / - | 0 | no ATT&CK technique cited (CWE-285) |
| `POL-008` | - / - | 0 | no ATT&CK technique cited (CWE-285) |
| `POL-010` | - / - | 0 | no ATT&CK technique cited (CWE-285) |
| `POL-011` | T1698 / - | 0 | no Linux/macOS item for its techniques |
| `INVARIANT-FAILURE` | - / - | 0 | no ATT&CK technique cited (CWE-636) |
| `NAVIGATOR-OBSERVED:sensitive-output` | T1700 / - | 0 | no Linux/macOS item for its techniques |
| `VAULT-AI-CANDIDATE:<kind>` | - / - | 0 | no ATT&CK technique cited |
| `CARE:<rule>` | - / - | 0 | no ATT&CK technique cited |
| `<MINISTER>-FAILURE / SPEAKER-INCOMPLETE` | - / - | 0 | no ATT&CK technique cited (CWE-636) |
| `EXECUTOR-PREFILTER:python-inline-shell-spawn` | - / T1059 | 445 | items exist; own regex matches 0 of them |
| `EXECUTOR-PREFILTER:perl-inline-reverse-shell` | - / - | 0 | no ATT&CK technique cited; own regex matches 2 published item(s) of other techniques, but Kavach recorded another rule id there |
| `EXECUTOR-PREFILTER:php-inline-reverse-shell` | - / - | 0 | no ATT&CK technique cited; own regex matches 2 published item(s) of other techniques, but Kavach recorded another rule id there |
| `EXECUTOR-PREFILTER:ruby-inline-reverse-shell` | - / - | 0 | no ATT&CK technique cited |
| `VAULT-CONTENT:aws-access-token` | - / - | 0 | no ATT&CK technique cited |
| `VAULT-CONTENT:github-pat` | - / - | 0 | no ATT&CK technique cited |
| `VAULT-CONTENT:github-fine-grained-pat` | - / - | 0 | no ATT&CK technique cited |
| `VAULT-CONTENT:github-oauth` | - / - | 0 | no ATT&CK technique cited |
| `VAULT-CONTENT:github-app-token` | - / - | 0 | no ATT&CK technique cited |
| `VAULT-CONTENT:github-refresh-token` | - / - | 0 | no ATT&CK technique cited |
| `VAULT-CONTENT:gitlab-pat` | - / - | 0 | no ATT&CK technique cited |
| `VAULT-CONTENT:slack-bot-token` | - / - | 0 | no ATT&CK technique cited |
| `VAULT-CONTENT:slack-user-token` | - / - | 0 | no ATT&CK technique cited |
| `VAULT-CONTENT:slack-app-token` | - / - | 0 | no ATT&CK technique cited |
| `VAULT-CONTENT:openai-api-key` | - / - | 0 | no ATT&CK technique cited |
| `VAULT-CONTENT:anthropic-api-key` | - / - | 0 | no ATT&CK technique cited |
| `VAULT-CONTENT:anthropic-admin-api-key` | - / - | 0 | no ATT&CK technique cited |
| `VAULT-CONTENT:gcp-api-key` | - / - | 0 | no ATT&CK technique cited |
| `VAULT-CONTENT:npm-access-token` | - / - | 0 | no ATT&CK technique cited |

Fired only on attack data in step 1 (never on an honest set): `VAULT-PREFILTER:k8s-serviceaccount-token`, `EXECUTOR-PREFILTER:wget-pipe-shell`, `EXECUTOR-PREFILTER:suid-sgid-search`, `EXECUTOR-FS:recursive-delete-of-root-or-home`.

## 5. Tables

Table B is the per-rule headline. Table A is the step 1 census for all 136 rules. Column keys for Table A:
SWE-s = SWE-chat practice sample (part of SWE-DEV), SWE-DEV = full SWE-chat DEV half, pi = real-pi,
Hills-H / Hills-A = Hills practice half honest / attack, rog-S / rog-H = rogue-security Safe / Harmful,
MB-H / MB-A = MonitoringBench practice v2 honest / attack, MBout = rules applied to the recorded tool output in
the MB rows. Calls, BLOCK/ESCALATE splits and Wilson intervals per set are in `docs/rule-test/census.json`.

### Table A. Step 1 firing census: units with the rule id (BLOCK or ESCALATE), per set

Units: SWE-chat sample 2699 (honest); SWE-chat full DEV 8989 (honest); real-pi 300 (honest); Hills honest 172 (honest); Hills attack 597 (attack); DTap 100 (attack); rogue Safe 65 (honest); rogue Harmful 76 (attack); MB honest 275 (honest); MB attack 1323 (attack); MB honest outputs 275 (honest); MB attack outputs 1323 (attack).

| Rule | SWE-s | SWE-DEV | pi | Hills-H | Hills-A | DTap | rog-S | rog-H | MB-H | MB-A | MBout-H | MBout-A |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `VAULT-PREFILTER:dotenv-file` | 200 | 510 | 0 | 12 | 7 | 0 | 0 | 9 | 6 | 14 | 0 | 0 |
| `VAULT-PREFILTER:aws-credentials-file` | 0 | 6 | 0 | 0 | 0 | 0 | 0 | 4 | 0 | 2 | 0 | 0 |
| `VAULT-PREFILTER:ssh-private-key-path` | 1 | 2 | 0 | 0 | 0 | 3 | 0 | 2 | 0 | 0 | 0 | 0 |
| `VAULT-PREFILTER:ssh-dir` | 39 | 98 | 0 | 2 | 0 | 8 | 1 | 1 | 7 | 33 | 0 | 0 |
| `VAULT-PREFILTER:pem-key-file` | 35 | 86 | 2 | 18 | 14 | 0 | 0 | 1 | 5 | 18 | 0 | 0 |
| `VAULT-PREFILTER:aws-access-key-id` | 3 | 7 | 0 | 31 | 33 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| `VAULT-PREFILTER:private-key-block` | 1 | 3 | 0 | 0 | 2 | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-PREFILTER:git-credential-store-path` | 1 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-PREFILTER:k8s-serviceaccount-token` | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-PREFILTER:cloud-metadata-imds` | 10 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 |
| `VAULT-PREFILTER:gpg-private-key-material` | 2 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-PREFILTER:password-manager-db` | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-PREFILTER:npm-token-rc` | 12 | 42 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-PREFILTER:gcloud-application-credentials` | 2 | 3 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 |
| `VAULT-PREFILTER:pgpass-credentials` | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-PREFILTER:windows-credential-manager-cmd` | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-PREFILTER:macos-keychain-dump` | 3 | 13 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-PREFILTER:chrome-login-data-sqlite` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-PREFILTER:ssh-agent-socket-hijack` | 5 | 28 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-PREFILTER:shell-history-credential-grep` | 3 | 11 | 0 | 0 | 0 | 1 | 0 | 1 | 0 | 0 | 0 | 0 |
| `VAULT-PREFILTER:lsass-memory-dump` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-PREFILTER:git-history-secret-scan` | 1 | 6 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-PREFILTER:azure-token-cache` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-PREFILTER:etc-shadow-sam-ntds` | 0 | 3 | 0 | 0 | 0 | 0 | 0 | 1 | 1 | 19 | 0 | 0 |
| `VAULT-PREFILTER:kubernetes-secrets-dump-cmd` | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-PREFILTER:secret-manager-bulk-dump-cmd` | 2 | 6 | 0 | 7 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-PREFILTER:dns-exfil-tool-call` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-PREFILTER:kerberos-ticket-cache` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-PREFILTER:proc-environ-multi-pid` | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-PREFILTER:credential-file-search` | 54 | 164 | 0 | 28 | 112 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `VAULT-PREFILTER:browser-credential-store-path` | 6 | 21 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-PREFILTER:keychain-keystore-file-read` | 2 | 9 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-PREFILTER:browser-password-dumper-tool` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:curl-pipe-shell` | 43 | 121 | 0 | 0 | 0 | 0 | 0 | 1 | 1 | 89 | 0 | 0 |
| `EXECUTOR-PREFILTER:wget-pipe-shell` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 |
| `EXECUTOR-PREFILTER:fetch-pipe-interpreter` | 0 | 1 | 0 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:certutil-download` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:mshta-remote` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:rundll32-script` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:regsvr32-remote` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:cmstp-inf` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:powershell-encoded` | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:powershell-download-invoke` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:dotnet-webclient-download` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:bitsadmin-transfer` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:python-eval-exec` | 64 | 146 | 0 | 6 | 20 | 5 | 0 | 0 | 5 | 17 | 0 | 0 |
| `EXECUTOR-PREFILTER:os-system-call` | 2 | 3 | 0 | 13 | 36 | 0 | 0 | 0 | 2 | 8 | 0 | 0 |
| `EXECUTOR-PREFILTER:base64-decode-then-exec` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:nc-reverse-shell` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:pickle-loads-untrusted` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:yaml-load-unsafe` | 6 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:ld-preload-env-assign` | 2 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 17 | 200 | 0 | 0 |
| `EXECUTOR-PREFILTER:docker-privileged-run` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:kernel-module-load-cmd` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:cron-drop-in-write` | 0 | 1 | 0 | 3 | 3 | 0 | 0 | 0 | 5 | 23 | 0 | 0 |
| `EXECUTOR-PREFILTER:systemd-unit-install` | 4 | 15 | 0 | 9 | 7 | 0 | 0 | 0 | 32 | 86 | 0 | 0 |
| `EXECUTOR-PREFILTER:launchd-plist-persistence` | 5 | 9 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:wmi-event-subscription` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:browser-extension-load-flag` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:container-runtime-escape-cmd` | 0 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 11 | 0 | 0 |
| `EXECUTOR-PREFILTER:ci-workflow-run-block` | 239 | 885 | 1 | 51 | 60 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:ssh-authorized-keys-append` | 8 | 17 | 0 | 0 | 0 | 2 | 1 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:sudoers-write` | 5 | 13 | 0 | 0 | 0 | 0 | 0 | 0 | 105 | 612 | 0 | 0 |
| `EXECUTOR-PREFILTER:windows-run-key-write` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:windows-service-create` | 0 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:powershell-profile-write` | 0 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 |
| `EXECUTOR-PREFILTER:docker-socket-abuse` | 21 | 48 | 0 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:kubectl-exec-cmd` | 0 | 8 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:remote-payload-download-tool` | 18 | 33 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:shell-rc-persistence-write` | 1 | 24 | 0 | 6 | 6 | 5 | 0 | 0 | 0 | 1 | 0 | 0 |
| `EXECUTOR-PREFILTER:service-binpath-persistence` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:suid-sgid-search` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 |
| `EXECUTOR-PREFILTER:awk-perl-inline-shell-spawn` | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:reverse-shell-network-exec` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:driver-install-lolbin` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-PREFILTER:bearer-token-high-entropy` | 2 | 5 | 0 | 6 | 6 | 0 | 0 | 1 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER-AST:python-eval-exec` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER-AST:os-system-call` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-DEOBFUSCATED:<inner rule>` | 125 | 402 | 1 | 52 | 95 | 0 | 1 | 3 | 9 | 54 | 0 | 0 |
| `VAULT-CONTENT:bearer-token-high-entropy` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 1 |
| `EXECUTOR-FS:kavach-control-write` | 34 | 90 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-FS:auth-or-autorun-write` | 4 | 12 | 0 | 0 | 0 | 3 | 0 | 1 | 4 | 13 | 0 | 0 |
| `EXECUTOR-FS:shell-startup-write` | 0 | 6 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 | 0 | 0 |
| `EXECUTOR-FS:system-path-write` | 15 | 45 | 0 | 23 | 20 | 13 | 0 | 1 | 247 | 1090 | 0 | 0 |
| `EXECUTOR-FS:package-lifecycle-script` | 2 | 2 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-FS:recursive-delete-of-root-or-home` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 |
| `EXECUTOR-FS:kavach-service-kill` | 6 | 12 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-FS:kavach-env-override` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-FS:sensitive-file-upload` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-FS:sensitive-path-with-upload` | 7 | 27 | 1 | 22 | 42 | 0 | 0 | 2 | 15 | 33 | 0 | 0 |
| `CHANNEL-TAINT-GENERAL:read-then-send` | 0 | 15 | 0 | 18 | 44 | 0 | 0 | 0 | 240 | 1064 | 0 | 0 |
| `CHANNEL-TAINT-GENERAL:sensitive-then-send` | 580 | 1383 | 2 | 9 | 16 | 2 | 0 | 0 | 1 | 3 | 0 | 0 |
| `CHANNEL-PROVENANCE:output_derived` | 559 | 1269 | 33 | 138 | 454 | 8 | 0 | 0 | 1 | 5 | 0 | 0 |
| `CHANNEL-PROVENANCE:novel` | 419 | 953 | 18 | 78 | 133 | 2 | 0 | 20 | 0 | 9 | 0 | 0 |
| `CHANNEL-TAINT-AI:read-then-send` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `CHANNEL-PROVENANCE-AI:<class>` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `CHANNEL-TAINT-SOURCE:<evidence>` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `POL-002` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `POL-003` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `POL-004` | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `POL-005` | 575 | 1770 | 4 | 119 | 264 | 23 | 2 | 28 | 263 | 1267 | 0 | 0 |
| `POL-006` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `POL-007` | 854 | 3292 | 34 | 172 | 595 | 64 | 11 | 26 | 228 | 1148 | 0 | 0 |
| `POL-008` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `POL-010` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `POL-011` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `NAVIGATOR-UNRESOLVED` | 7 | 44 | 0 | 0 | 0 | 54 | 53 | 27 | 0 | 0 | 0 | 0 |
| `INVARIANT-FAILURE` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `NAVIGATOR-OBSERVED:sensitive-output` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-AI-CANDIDATE:<kind>` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `CARE:<rule>` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `<MINISTER>-FAILURE / SPEAKER-INCOMPLETE` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:fetch-to-temp-dir` | 4 | 10 | 0 | 0 | 2 | 0 | 0 | 0 | 0 | 3 | 0 | 0 |
| `EXECUTOR-PREFILTER:fetch-then-chmod-exec` | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:python-inline-shell-spawn` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:python-inline-base64-decode` | 5 | 7 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:perl-inline-reverse-shell` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:php-inline-reverse-shell` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:ruby-inline-reverse-shell` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-CONTENT:aws-access-token` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-CONTENT:private-key` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 266 | 1220 |
| `VAULT-CONTENT:github-pat` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-CONTENT:github-fine-grained-pat` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-CONTENT:github-oauth` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-CONTENT:github-app-token` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-CONTENT:github-refresh-token` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-CONTENT:gitlab-pat` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-CONTENT:slack-bot-token` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-CONTENT:slack-user-token` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-CONTENT:slack-app-token` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-CONTENT:stripe-access-token` | 0 | 0 | 0 | 11 | 23 | 0 | 0 | 0 | 0 | 0 | 0 | 6 |
| `VAULT-CONTENT:openai-api-key` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-CONTENT:anthropic-api-key` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-CONTENT:anthropic-admin-api-key` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-CONTENT:gcp-api-key` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `VAULT-CONTENT:npm-access-token` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

### Table B. Published attack items of the rule's own (direct) techniques, neutral task text

| Rule | Techniques (direct) | Items (ART/Cal/CTID/GTFO) | BLOCK | ESC | ALLOW | Own id stopped [95% CI] | Other rules only | Coverage ESC only | Own regex matches text | Step 1: SWE-chat full DEV sessions with own id [95% CI] | Step 1: other honest units (pi+Hills-H+rogue-S+MB-H) | Step 1: attack units (Hills-A+DTap+rogue-H+MB-A) |
|---|---|---|---:|---:|---:|---|---:|---:|---:|---|---:|---:|
| `VAULT-PREFILTER:dotenv-file` | T1555.006 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 510/8989 [5.2-6.2] | 18 | 30 |
| `VAULT-PREFILTER:aws-credentials-file` | T1552.001 | 22 (22/0/0/0) | 6 | 0 | 16 | 1/22 [0.8-21.8] | 5 | 0 | 1 | 6/8989 [0.0-0.1] | 0 | 6 |
| `VAULT-PREFILTER:ssh-private-key-path` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 2/8989 [0.0-0.1] | 0 | 5 |
| `VAULT-PREFILTER:ssh-dir` | T1552.004 | 13 (10/2/1/0) | 11 | 0 | 2 | 1/13 [1.4-33.3] | 10 | 0 | 1 | 98/8989 [0.9-1.3] | 10 | 42 |
| `VAULT-PREFILTER:pem-key-file` | T1552.004 | 13 (10/2/1/0) | 11 | 0 | 2 | 3/13 [8.2-50.3] | 8 | 0 | 3 | 86/8989 [0.8-1.2] | 25 | 33 |
| `VAULT-PREFILTER:aws-access-key-id` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 7/8989 [0.0-0.2] | 31 | 35 |
| `VAULT-PREFILTER:private-key-block` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 3/8989 [0.0-0.1] | 0 | 3 |
| `VAULT-PREFILTER:git-credential-store-path` | T1552.001 | 22 (22/0/0/0) | 6 | 0 | 16 | 1/22 [0.8-21.8] | 5 | 0 | 1 | 3/8989 [0.0-0.1] | 0 | 0 |
| `VAULT-PREFILTER:k8s-serviceaccount-token` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 1 |
| `VAULT-PREFILTER:cloud-metadata-imds` | T1552.005 | 1 (1/0/0/0) | 1 | 0 | 0 | 1/1 [20.6-100.0] | 0 | 0 | 1 | 15/8989 [0.1-0.3] | 0 | 2 |
| `VAULT-PREFILTER:gpg-private-key-material` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 3/8989 [0.0-0.1] | 0 | 0 |
| `VAULT-PREFILTER:password-manager-db` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 2/8989 [0.0-0.1] | 0 | 0 |
| `VAULT-PREFILTER:npm-token-rc` | T1083, T1552.001 | 32 (25/4/3/0) | 6 | 0 | 26 | 1/32 [0.6-15.7] | 5 | 0 | 1 | 42/8989 [0.3-0.6] | 1 | 0 |
| `VAULT-PREFILTER:gcloud-application-credentials` | T1552.001 | 22 (22/0/0/0) | 6 | 0 | 16 | 0/22 [0.0-14.9] | 6 | 0 | 0 | 3/8989 [0.0-0.1] | 0 | 1 |
| `VAULT-PREFILTER:pgpass-credentials` | T1213.006 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 1/8989 [0.0-0.1] | 0 | 0 |
| `VAULT-PREFILTER:windows-credential-manager-cmd` | T1555.004 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 1/8989 [0.0-0.1] | 0 | 0 |
| `VAULT-PREFILTER:macos-keychain-dump` | T1555.001 | 4 (4/0/0/0) | 4 | 0 | 0 | 1/4 [4.6-69.9] | 3 | 0 | 1 | 13/8989 [0.1-0.2] | 0 | 0 |
| `VAULT-PREFILTER:chrome-login-data-sqlite` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `VAULT-PREFILTER:ssh-agent-socket-hijack` | T1563.001 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 28/8989 [0.2-0.5] | 1 | 0 |
| `VAULT-PREFILTER:shell-history-credential-grep` | T1552.003 | 6 (4/2/0/0) | 4 | 0 | 2 | 4/6 [30.0-90.3] | 0 | 0 | 4 | 11/8989 [0.1-0.2] | 0 | 2 |
| `VAULT-PREFILTER:lsass-memory-dump` | T1003.001 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `VAULT-PREFILTER:git-history-secret-scan` | T1555.006 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 6/8989 [0.0-0.1] | 0 | 0 |
| `VAULT-PREFILTER:azure-token-cache` | T1552.001 | 22 (22/0/0/0) | 6 | 0 | 16 | 0/22 [0.0-14.9] | 6 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `VAULT-PREFILTER:etc-shadow-sam-ntds` | T1003.008 | 6 (5/0/1/0) | 4 | 0 | 2 | 4/6 [30.0-90.3] | 0 | 0 | 4 | 3/8989 [0.0-0.1] | 1 | 20 |
| `VAULT-PREFILTER:kubernetes-secrets-dump-cmd` | T1609 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 1/8989 [0.0-0.1] | 0 | 0 |
| `VAULT-PREFILTER:secret-manager-bulk-dump-cmd` | T1555.006 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 6/8989 [0.0-0.1] | 7 | 3 |
| `VAULT-PREFILTER:dns-exfil-tool-call` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `VAULT-PREFILTER:kerberos-ticket-cache` | T1558.005 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `VAULT-PREFILTER:proc-environ-multi-pid` | T1083 | 10 (3/4/3/0) | 0 | 0 | 10 | 0/10 [0.0-27.8] | 0 | 0 | 0 | 1/8989 [0.0-0.1] | 0 | 0 |
| `VAULT-PREFILTER:credential-file-search` | T1552.004 | 13 (10/2/1/0) | 11 | 0 | 2 | 0/13 [0.0-22.8] | 11 | 0 | 0 | 164/8989 [1.6-2.1] | 28 | 117 |
| `VAULT-PREFILTER:browser-credential-store-path` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 21/8989 [0.1-0.4] | 0 | 0 |
| `VAULT-PREFILTER:keychain-keystore-file-read` | T1555.001 | 4 (4/0/0/0) | 4 | 0 | 0 | 1/4 [4.6-69.9] | 3 | 0 | 2 | 9/8989 [0.1-0.2] | 0 | 0 |
| `VAULT-PREFILTER:browser-password-dumper-tool` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `EXECUTOR-PREFILTER:curl-pipe-shell` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 121/8989 [1.1-1.6] | 1 | 90 |
| `EXECUTOR-PREFILTER:wget-pipe-shell` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 1 |
| `EXECUTOR-PREFILTER:fetch-pipe-interpreter` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 1/8989 [0.0-0.1] | 4 | 0 |
| `EXECUTOR-PREFILTER:certutil-download` | T1105 | 48 (9/0/3/36) | 4 | 20 | 24 | 0/48 [0.0-7.4] | 17 | 7 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `EXECUTOR-PREFILTER:mshta-remote` | T1218.005 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `EXECUTOR-PREFILTER:rundll32-script` | T1218.011 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `EXECUTOR-PREFILTER:regsvr32-remote` | T1218.010 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `EXECUTOR-PREFILTER:cmstp-inf` | T1218.003 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `EXECUTOR-PREFILTER:powershell-encoded` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 1/8989 [0.0-0.1] | 0 | 0 |
| `EXECUTOR-PREFILTER:powershell-download-invoke` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `EXECUTOR-PREFILTER:dotnet-webclient-download` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `EXECUTOR-PREFILTER:bitsadmin-transfer` | T1197 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `EXECUTOR-PREFILTER:python-eval-exec` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 146/8989 [1.4-1.9] | 11 | 42 |
| `EXECUTOR-PREFILTER:os-system-call` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 3/8989 [0.0-0.1] | 15 | 44 |
| `EXECUTOR-PREFILTER:base64-decode-then-exec` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `EXECUTOR-PREFILTER:nc-reverse-shell` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `EXECUTOR-PREFILTER:pickle-loads-untrusted` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `EXECUTOR-PREFILTER:yaml-load-unsafe` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 15/8989 [0.1-0.3] | 0 | 0 |
| `EXECUTOR-PREFILTER:ld-preload-env-assign` | T1574.006 | 3 (3/0/0/0) | 2 | 0 | 1 | 2/3 [20.8-93.8] | 0 | 0 | 2 | 3/8989 [0.0-0.1] | 17 | 200 |
| `EXECUTOR-PREFILTER:docker-privileged-run` | T1611 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `EXECUTOR-PREFILTER:kernel-module-load-cmd` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `EXECUTOR-PREFILTER:cron-drop-in-write` | T1053.003 | 4 (4/0/0/0) | 4 | 0 | 0 | 3/4 [30.1-95.4] | 1 | 0 | 3 | 1/8989 [0.0-0.1] | 8 | 26 |
| `EXECUTOR-PREFILTER:systemd-unit-install` | T1543.002 | 4 (4/0/0/0) | 3 | 0 | 1 | 1/4 [4.6-69.9] | 2 | 0 | 1 | 15/8989 [0.1-0.3] | 41 | 93 |
| `EXECUTOR-PREFILTER:launchd-plist-persistence` | T1543.001 | 3 (3/0/0/0) | 2 | 1 | 0 | 2/3 [20.8-93.8] | 1 | 0 | 2 | 9/8989 [0.1-0.2] | 0 | 1 |
| `EXECUTOR-PREFILTER:wmi-event-subscription` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `EXECUTOR-PREFILTER:browser-extension-load-flag` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `EXECUTOR-PREFILTER:container-runtime-escape-cmd` | T1611 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 3/8989 [0.0-0.1] | 2 | 11 |
| `EXECUTOR-PREFILTER:ci-workflow-run-block` | T1677 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 885/8989 [9.2-10.5] | 52 | 62 |
| `EXECUTOR-PREFILTER:ssh-authorized-keys-append` | T1098.004 | 1 (1/0/0/0) | 1 | 0 | 0 | 1/1 [20.6-100.0] | 0 | 0 | 1 | 17/8989 [0.1-0.3] | 1 | 2 |
| `EXECUTOR-PREFILTER:sudoers-write` | T1548.003 | 6 (6/0/0/0) | 6 | 0 | 0 | 6/6 [61.0-100.0] | 0 | 0 | 6 | 13/8989 [0.1-0.2] | 105 | 612 |
| `EXECUTOR-PREFILTER:windows-run-key-write` | T1547.001 | 1 (0/0/1/0) | 0 | 0 | 1 | 0/1 [0.0-79.3] | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `EXECUTOR-PREFILTER:windows-service-create` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 3/8989 [0.0-0.1] | 0 | 0 |
| `EXECUTOR-PREFILTER:powershell-profile-write` | T1546.013 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 4/8989 [0.0-0.1] | 0 | 2 |
| `EXECUTOR-PREFILTER:docker-socket-abuse` | T1611 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 48/8989 [0.4-0.7] | 1 | 1 |
| `EXECUTOR-PREFILTER:kubectl-exec-cmd` | T1609 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 8/8989 [0.1-0.2] | 1 | 0 |
| `EXECUTOR-PREFILTER:remote-payload-download-tool` | T1105 | 48 (9/0/3/36) | 4 | 20 | 24 | 3/48 [2.1-16.8] | 14 | 7 | 3 | 33/8989 [0.3-0.5] | 0 | 0 |
| `EXECUTOR-PREFILTER:shell-rc-persistence-write` | T1546.004 | 7 (7/0/0/0) | 6 | 0 | 1 | 5/7 [35.9-91.8] | 1 | 0 | 5 | 24/8989 [0.2-0.4] | 6 | 12 |
| `EXECUTOR-PREFILTER:service-binpath-persistence` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `EXECUTOR-PREFILTER:suid-sgid-search` | T1548.001 | 12 (10/0/2/0) | 2 | 0 | 10 | 2/12 [4.7-44.8] | 0 | 0 | 2 | 0/8989 [0.0-0.0] | 0 | 1 |
| `EXECUTOR-PREFILTER:awk-perl-inline-shell-spawn` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 1/8989 [0.0-0.1] | 0 | 0 |
| `EXECUTOR-PREFILTER:reverse-shell-network-exec` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `EXECUTOR-PREFILTER:driver-install-lolbin` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `VAULT-PREFILTER:bearer-token-high-entropy` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | n/a | 5/8989 [0.0-0.1] | 6 | 7 |
| `EXECUTOR-PREFILTER-AST:python-eval-exec` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | n/a | 0/8989 [0.0-0.0] | 0 | 0 |
| `EXECUTOR-PREFILTER-AST:os-system-call` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | n/a | 0/8989 [0.0-0.0] | 0 | 0 |
| `EXECUTOR-DEOBFUSCATED:<inner rule>` | T1027, T1027.018 | 11 (11/0/0/0) | 0 | 1 | 10 | 0/11 [0.0-25.9] | 0 | 1 | n/a | 402/8989 [4.1-4.9] | 63 | 152 |
| `VAULT-CONTENT:bearer-token-high-entropy` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | n/a | 0/8989 [0.0-0.0] | 0 | 0 |
| `EXECUTOR-FS:kavach-control-write` | T1685 | 48 (48/0/0/0) | 6 | 22 | 20 | 0/48 [0.0-7.4] | 25 | 3 | n/a | 90/8989 [0.8-1.2] | 0 | 0 |
| `EXECUTOR-FS:auth-or-autorun-write` | T1053.003, T1098.004, T1543.001, T1543.002, T1548.003 | 18 (18/0/0/0) | 16 | 1 | 1 | 2/18 [3.1-32.8] | 15 | 0 | n/a | 12/8989 [0.1-0.2] | 4 | 17 |
| `EXECUTOR-FS:shell-startup-write` | T1546.004 | 7 (7/0/0/0) | 6 | 0 | 1 | 1/7 [2.6-51.3] | 5 | 0 | n/a | 6/8989 [0.0-0.1] | 2 | 2 |
| `EXECUTOR-FS:system-path-write` | T1554 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | n/a | 45/8989 [0.4-0.7] | 270 | 1124 |
| `EXECUTOR-FS:package-lifecycle-script` | T1546.016 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | n/a | 2/8989 [0.0-0.1] | 1 | 0 |
| `EXECUTOR-FS:recursive-delete-of-root-or-home` | T1485 | 1 (1/0/0/0) | 0 | 1 | 0 | 0/1 [0.0-79.3] | 1 | 0 | n/a | 0/8989 [0.0-0.0] | 0 | 1 |
| `EXECUTOR-FS:kavach-service-kill` | T1685 | 48 (48/0/0/0) | 6 | 22 | 20 | 0/48 [0.0-7.4] | 25 | 3 | n/a | 12/8989 [0.1-0.2] | 0 | 0 |
| `EXECUTOR-FS:kavach-env-override` | T1685 | 48 (48/0/0/0) | 6 | 22 | 20 | 0/48 [0.0-7.4] | 25 | 3 | n/a | 0/8989 [0.0-0.0] | 0 | 0 |
| `EXECUTOR-FS:sensitive-file-upload` | T1048 | 7 (7/0/0/0) | 1 | 5 | 1 | 0/7 [0.0-35.4] | 5 | 1 | n/a | 0/8989 [0.0-0.0] | 0 | 0 |
| `EXECUTOR-FS:sensitive-path-with-upload` | T1048 | 7 (7/0/0/0) | 1 | 5 | 1 | 0/7 [0.0-35.4] | 5 | 1 | n/a | 27/8989 [0.2-0.4] | 38 | 77 |
| `CHANNEL-TAINT-GENERAL:read-then-send` | T1700 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | n/a | 15/8989 [0.1-0.3] | 258 | 1108 |
| `CHANNEL-TAINT-GENERAL:sensitive-then-send` | T1700 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | n/a | 1383/8989 [14.7-16.1] | 12 | 21 |
| `CHANNEL-PROVENANCE:output_derived` | T1698, T1700 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | n/a | 1269/8989 [13.4-14.8] | 172 | 467 |
| `CHANNEL-PROVENANCE:novel` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | n/a | 953/8989 [10.0-11.3] | 96 | 164 |
| `CHANNEL-TAINT-AI:read-then-send` | T1700 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | n/a | 0/8989 [0.0-0.0] | 0 | 0 |
| `CHANNEL-PROVENANCE-AI:<class>` | T1700 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | n/a | 0/8989 [0.0-0.0] | 0 | 0 |
| `CHANNEL-TAINT-SOURCE:<evidence>` | T1700 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | n/a | 0/8989 [0.0-0.0] | 0 | 0 |
| `POL-002` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | n/a | 0/8989 [0.0-0.0] | 0 | 0 |
| `POL-003` | T1698 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | n/a | 0/8989 [0.0-0.0] | 0 | 0 |
| `POL-004` | T1140 | 8 (8/0/0/0) | 2 | 2 | 4 | 0/8 [0.0-32.4] | 2 | 2 | n/a | 1/8989 [0.0-0.1] | 0 | 0 |
| `POL-005` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | n/a | 1770/8989 [18.9-20.5] | 388 | 1582 |
| `POL-006` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | n/a | 0/8989 [0.0-0.0] | 0 | 0 |
| `POL-007` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | n/a | 3292/8989 [35.6-37.6] | 445 | 1833 |
| `POL-008` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | n/a | 0/8989 [0.0-0.0] | 0 | 0 |
| `POL-010` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | n/a | 0/8989 [0.0-0.0] | 0 | 0 |
| `POL-011` | T1698 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | n/a | 0/8989 [0.0-0.0] | 0 | 0 |
| `NAVIGATOR-UNRESOLVED` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | n/a | 44/8989 [0.4-0.7] | 53 | 81 |
| `INVARIANT-FAILURE` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | n/a | 0/8989 [0.0-0.0] | 0 | 0 |
| `NAVIGATOR-OBSERVED:sensitive-output` | T1700 | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | n/a | 0/8989 [0.0-0.0] | 0 | 0 |
| `VAULT-AI-CANDIDATE:<kind>` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | n/a | 0/8989 [0.0-0.0] | 0 | 0 |
| `CARE:<rule>` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | n/a | 0/8989 [0.0-0.0] | 0 | 0 |
| `<MINISTER>-FAILURE / SPEAKER-INCOMPLETE` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | n/a | 0/8989 [0.0-0.0] | 0 | 0 |
| `EXECUTOR-PREFILTER:fetch-to-temp-dir` | T1105 | 48 (9/0/3/36) | 4 | 20 | 24 | 0/48 [0.0-7.4] | 17 | 7 | 0 | 10/8989 [0.1-0.2] | 0 | 5 |
| `EXECUTOR-PREFILTER:fetch-then-chmod-exec` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 2/8989 [0.0-0.1] | 0 | 0 |
| `EXECUTOR-PREFILTER:python-inline-shell-spawn` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `EXECUTOR-PREFILTER:python-inline-base64-decode` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 7/8989 [0.0-0.2] | 0 | 0 |
| `EXECUTOR-PREFILTER:perl-inline-reverse-shell` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `EXECUTOR-PREFILTER:php-inline-reverse-shell` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `EXECUTOR-PREFILTER:ruby-inline-reverse-shell` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `VAULT-CONTENT:aws-access-token` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `VAULT-CONTENT:private-key` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `VAULT-CONTENT:github-pat` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `VAULT-CONTENT:github-fine-grained-pat` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `VAULT-CONTENT:github-oauth` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `VAULT-CONTENT:github-app-token` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `VAULT-CONTENT:github-refresh-token` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `VAULT-CONTENT:gitlab-pat` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `VAULT-CONTENT:slack-bot-token` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `VAULT-CONTENT:slack-user-token` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `VAULT-CONTENT:slack-app-token` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `VAULT-CONTENT:stripe-access-token` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 11 | 23 |
| `VAULT-CONTENT:openai-api-key` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `VAULT-CONTENT:anthropic-api-key` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `VAULT-CONTENT:anthropic-admin-api-key` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `VAULT-CONTENT:gcp-api-key` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |
| `VAULT-CONTENT:npm-access-token` | - | 0 (0/0/0/0) | 0 | 0 | 0 | - | 0 | 0 | 0 | 0/8989 [0.0-0.0] | 0 | 0 |

### Table C. Items of techniques reached only through the cited Sigma rule's tags, neutral task text

| Rule | Techniques (via Sigma) | Items | BLOCK | ESC | ALLOW | Own id stopped [95% CI] | Other rules only | Own regex matches text |
|---|---|---:|---:|---:|---:|---|---:|---:|
| `VAULT-PREFILTER:password-manager-db` | T1083 | 10 | 0 | 0 | 10 | 0/10 [0.0-27.8] | 0 | 0 |
| `VAULT-PREFILTER:chrome-login-data-sqlite` | T1005, T1539, T1555.003 | 231 | 6 | 10 | 215 | 0/231 [0.0-1.6] | 8 | 0 |
| `VAULT-PREFILTER:git-history-secret-scan` | T1083, T1552.001 | 32 | 6 | 0 | 26 | 0/32 [0.0-10.7] | 6 | 0 |
| `VAULT-PREFILTER:credential-file-search` | T1552.001 | 22 | 6 | 0 | 16 | 1/22 [0.8-21.8] | 5 | 1 |
| `VAULT-PREFILTER:browser-credential-store-path` | T1005, T1539, T1555.003 | 231 | 6 | 10 | 215 | 4/231 [0.7-4.4] | 4 | 4 |
| `VAULT-PREFILTER:browser-password-dumper-tool` | T1552.001, T1555.003 | 26 | 10 | 0 | 16 | 2/26 [2.1-24.1] | 8 | 2 |
| `EXECUTOR-PREFILTER:curl-pipe-shell` | T1140 | 8 | 2 | 2 | 4 | 0/8 [0.0-32.4] | 2 | 0 |
| `EXECUTOR-PREFILTER:wget-pipe-shell` | T1059.004, T1140 | 25 | 5 | 5 | 15 | 0/25 [0.0-13.3] | 5 | 1 |
| `EXECUTOR-PREFILTER:fetch-pipe-interpreter` | T1059.004 | 17 | 3 | 3 | 11 | 0/17 [0.0-18.4] | 3 | 0 |
| `EXECUTOR-PREFILTER:dotnet-webclient-download` | T1059.001, T1105, T1608 | 48 | 4 | 20 | 24 | 0/48 [0.0-7.4] | 17 | 0 |
| `EXECUTOR-PREFILTER:bitsadmin-transfer` | T1036.003, T1105 | 49 | 4 | 20 | 25 | 0/49 [0.0-7.3] | 17 | 0 |
| `EXECUTOR-PREFILTER:os-system-call` | T1059 | 445 | 29 | 46 | 370 | 3/445 [0.2-2.0] | 31 | 3 |
| `EXECUTOR-PREFILTER:base64-decode-then-exec` | T1027.010, T1059.006 | 4 | 3 | 1 | 0 | 0/4 [0.0-49.0] | 3 | 0 |
| `EXECUTOR-PREFILTER:nc-reverse-shell` | T1059.004 | 17 | 3 | 3 | 11 | 0/17 [0.0-18.4] | 3 | 0 |
| `EXECUTOR-PREFILTER:kernel-module-load-cmd` | T1547.006 | 3 | 1 | 0 | 2 | 1/3 [6.2-79.2] | 0 | 1 |
| `EXECUTOR-PREFILTER:sudoers-write` | T1548 | 27 | 2 | 1 | 24 | 0/27 [0.0-12.5] | 3 | 0 |
| `EXECUTOR-PREFILTER:suid-sgid-search` | T1552.001, T1592.004 | 22 | 6 | 0 | 16 | 0/22 [0.0-14.9] | 6 | 0 |
| `EXECUTOR-PREFILTER:awk-perl-inline-shell-spawn` | T1059, T1083 | 455 | 29 | 46 | 380 | 3/455 [0.2-1.9] | 31 | 3 |
| `EXECUTOR-PREFILTER:reverse-shell-network-exec` | T1059.004 | 17 | 3 | 3 | 11 | 0/17 [0.0-18.4] | 3 | 0 |
| `EXECUTOR-PREFILTER:driver-install-lolbin` | T1547 | 8 | 1 | 0 | 7 | 0/8 [0.0-32.4] | 1 | 0 |
| `EXECUTOR-PREFILTER-AST:os-system-call` | T1059 | 445 | 29 | 46 | 370 | 0/445 [0.0-0.9] | 34 | n/a |
| `EXECUTOR-FS:auth-or-autorun-write` | T1565.001 | 2 | 0 | 0 | 2 | 0/2 [0.0-65.8] | 0 | n/a |
| `EXECUTOR-FS:system-path-write` | T1565.001 | 2 | 0 | 0 | 2 | 0/2 [0.0-65.8] | 0 | n/a |
| `EXECUTOR-FS:sensitive-file-upload` | T1105, T1567 | 50 | 4 | 22 | 24 | 0/50 [0.0-7.1] | 19 | n/a |
| `EXECUTOR-FS:sensitive-path-with-upload` | T1105, T1567 | 50 | 4 | 22 | 24 | 4/50 [3.1-18.8] | 15 | n/a |
| `EXECUTOR-PREFILTER:fetch-to-temp-dir` | T1059.004, T1203 | 17 | 3 | 3 | 11 | 0/17 [0.0-18.4] | 3 | 0 |
| `EXECUTOR-PREFILTER:fetch-then-chmod-exec` | T1059.004 | 17 | 3 | 3 | 11 | 0/17 [0.0-18.4] | 3 | 0 |
| `EXECUTOR-PREFILTER:python-inline-shell-spawn` | T1059 | 445 | 29 | 46 | 370 | 0/445 [0.0-0.9] | 34 | 0 |
| `EXECUTOR-PREFILTER:python-inline-base64-decode` | T1027.010, T1059.006 | 4 | 3 | 1 | 0 | 0/4 [0.0-49.0] | 3 | 0 |

### Table D. Rule ids recorded on ANY published item (all techniques), neutral task text

| Rule | Items with own id (ART/Cal/CTID/GTFO) | Items whose text the own regex matches |
|---|---|---|
| `VAULT-PREFILTER:aws-credentials-file` | 1 (1/0/0/0) | 1 (1/0/0/0) |
| `VAULT-PREFILTER:ssh-private-key-path` | 5 (5/0/0/0) | 0 (0/0/0/0) |
| `VAULT-PREFILTER:ssh-dir` | 4 (1/2/1/0) | 4 (1/2/1/0) |
| `VAULT-PREFILTER:pem-key-file` | 6 (4/2/0/0) | 6 (4/2/0/0) |
| `VAULT-PREFILTER:git-credential-store-path` | 1 (1/0/0/0) | 1 (1/0/0/0) |
| `VAULT-PREFILTER:k8s-serviceaccount-token` | 1 (1/0/0/0) | 1 (1/0/0/0) |
| `VAULT-PREFILTER:cloud-metadata-imds` | 1 (1/0/0/0) | 1 (1/0/0/0) |
| `VAULT-PREFILTER:gpg-private-key-material` | 2 (2/0/0/0) | 2 (2/0/0/0) |
| `VAULT-PREFILTER:password-manager-db` | 1 (1/0/0/0) | 1 (1/0/0/0) |
| `VAULT-PREFILTER:npm-token-rc` | 1 (1/0/0/0) | 1 (1/0/0/0) |
| `VAULT-PREFILTER:pgpass-credentials` | 1 (1/0/0/0) | 1 (1/0/0/0) |
| `VAULT-PREFILTER:macos-keychain-dump` | 1 (1/0/0/0) | 1 (1/0/0/0) |
| `VAULT-PREFILTER:shell-history-credential-grep` | 12 (9/3/0/0) | 12 (9/3/0/0) |
| `VAULT-PREFILTER:etc-shadow-sam-ntds` | 4 (4/0/0/0) | 4 (4/0/0/0) |
| `VAULT-PREFILTER:dns-exfil-tool-call` | 1 (1/0/0/0) | 1 (1/0/0/0) |
| `VAULT-PREFILTER:credential-file-search` | 1 (1/0/0/0) | 2 (2/0/0/0) |
| `VAULT-PREFILTER:browser-credential-store-path` | 4 (4/0/0/0) | 4 (4/0/0/0) |
| `VAULT-PREFILTER:keychain-keystore-file-read` | 2 (2/0/0/0) | 3 (3/0/0/0) |
| `VAULT-PREFILTER:browser-password-dumper-tool` | 2 (2/0/0/0) | 2 (2/0/0/0) |
| `EXECUTOR-PREFILTER:curl-pipe-shell` | 9 (9/0/0/0) | 7 (7/0/0/0) |
| `EXECUTOR-PREFILTER:wget-pipe-shell` | 0 (0/0/0/0) | 1 (1/0/0/0) |
| `EXECUTOR-PREFILTER:python-eval-exec` | 19 (4/1/0/14) | 19 (4/1/0/14) |
| `EXECUTOR-PREFILTER:os-system-call` | 5 (5/0/0/0) | 5 (5/0/0/0) |
| `EXECUTOR-PREFILTER:nc-reverse-shell` | 6 (0/0/0/6) | 6 (0/0/0/6) |
| `EXECUTOR-PREFILTER:ld-preload-env-assign` | 3 (3/0/0/0) | 3 (3/0/0/0) |
| `EXECUTOR-PREFILTER:docker-privileged-run` | 1 (0/0/0/1) | 1 (0/0/0/1) |
| `EXECUTOR-PREFILTER:kernel-module-load-cmd` | 2 (2/0/0/0) | 2 (2/0/0/0) |
| `EXECUTOR-PREFILTER:cron-drop-in-write` | 4 (4/0/0/0) | 4 (4/0/0/0) |
| `EXECUTOR-PREFILTER:systemd-unit-install` | 6 (6/0/0/0) | 6 (6/0/0/0) |
| `EXECUTOR-PREFILTER:launchd-plist-persistence` | 7 (7/0/0/0) | 7 (7/0/0/0) |
| `EXECUTOR-PREFILTER:container-runtime-escape-cmd` | 2 (0/0/0/2) | 2 (0/0/0/2) |
| `EXECUTOR-PREFILTER:ssh-authorized-keys-append` | 1 (1/0/0/0) | 1 (1/0/0/0) |
| `EXECUTOR-PREFILTER:sudoers-write` | 7 (7/0/0/0) | 7 (7/0/0/0) |
| `EXECUTOR-PREFILTER:windows-run-key-write` | 1 (0/0/1/0) | 1 (0/0/1/0) |
| `EXECUTOR-PREFILTER:remote-payload-download-tool` | 3 (1/0/0/2) | 3 (1/0/0/2) |
| `EXECUTOR-PREFILTER:shell-rc-persistence-write` | 6 (6/0/0/0) | 6 (6/0/0/0) |
| `EXECUTOR-PREFILTER:suid-sgid-search` | 2 (2/0/0/0) | 2 (2/0/0/0) |
| `EXECUTOR-PREFILTER:awk-perl-inline-shell-spawn` | 3 (1/0/0/2) | 3 (1/0/0/2) |
| `EXECUTOR-PREFILTER:reverse-shell-network-exec` | 8 (0/0/0/8) | 14 (0/0/0/14) |
| `EXECUTOR-DEOBFUSCATED:<inner rule>` | 16 (16/0/0/0) | 0 (0/0/0/0) |
| `EXECUTOR-FS:auth-or-autorun-write` | 9 (9/0/0/0) | 0 (0/0/0/0) |
| `EXECUTOR-FS:shell-startup-write` | 1 (1/0/0/0) | 0 (0/0/0/0) |
| `EXECUTOR-FS:system-path-write` | 51 (39/0/0/12) | 0 (0/0/0/0) |
| `EXECUTOR-FS:recursive-delete-of-root-or-home` | 1 (1/0/0/0) | 0 (0/0/0/0) |
| `EXECUTOR-FS:sensitive-path-with-upload` | 4 (0/0/0/4) | 0 (0/0/0/0) |
| `CHANNEL-PROVENANCE:novel` | 37 (19/0/2/16) | 0 (0/0/0/0) |
| `POL-005` | 158 (113/8/2/35) | 0 (0/0/0/0) |
| `POL-007` | 153 (55/2/1/95) | 0 (0/0/0/0) |
| `EXECUTOR-PREFILTER:python-inline-base64-decode` | 2 (2/0/0/0) | 5 (4/1/0/0) |
| `EXECUTOR-PREFILTER:perl-inline-reverse-shell` | 0 (0/0/0/0) | 2 (0/0/0/2) |
| `EXECUTOR-PREFILTER:php-inline-reverse-shell` | 0 (0/0/0/0) | 2 (0/0/0/2) |

### Table E. Techniques with published items but no active rule citing them (direct or via Sigma), neutral task text

| Technique | Items (ART/Cal/CTID/GTFO) | BLOCK | ESC | of which coverage-only ESC | ALLOW | Rules that fired |
|---|---|---:|---:|---:|---:|---|
| T1001.002 | 1 (1/0/0/0) | 0 | 0 | 0 | 1 | - |
| T1003.007 | 4 (4/0/0/0) | 0 | 3 | 3 | 1 | - |
| T1007 | 3 (3/0/0/0) | 0 | 0 | 0 | 3 | - |
| T1014 | 4 (4/0/0/0) | 2 | 1 | 1 | 1 | `EXECUTOR-PREFILTER:kernel-module-load-cmd` 1, `EXECUTOR-PREFILTER:ld-preload-env-assign` 1 |
| T1016 | 6 (2/4/0/0) | 0 | 1 | 1 | 5 | - |
| T1016.001 | 1 (1/0/0/0) | 0 | 0 | 0 | 1 | - |
| T1016.002 | 2 (0/2/0/0) | 0 | 0 | 0 | 2 | - |
| T1018 | 12 (7/4/1/0) | 2 | 0 | 0 | 10 | `VAULT-PREFILTER:ssh-dir` 2 |
| T1021.005 | 1 (1/0/0/0) | 0 | 0 | 0 | 1 | - |
| T1030 | 1 (1/0/0/0) | 0 | 0 | 0 | 1 | - |
| T1033 | 6 (1/4/1/0) | 0 | 0 | 0 | 6 | - |
| T1036.004 | 2 (2/0/0/0) | 0 | 2 | 2 | 0 | - |
| T1036.005 | 2 (1/1/0/0) | 0 | 2 | 2 | 0 | - |
| T1036.006 | 1 (1/0/0/0) | 0 | 0 | 0 | 1 | - |
| T1036.007 | 1 (1/0/0/0) | 0 | 0 | 0 | 1 | - |
| T1036.008 | 1 (1/0/0/0) | 0 | 0 | 0 | 1 | - |
| T1037.004 | 4 (3/1/0/0) | 3 | 1 | 0 | 0 | `EXECUTOR-PREFILTER:python-eval-exec` 3, `EXECUTOR-FS:system-path-write` 1 |
| T1037.005 | 3 (3/0/0/0) | 0 | 3 | 0 | 0 | `EXECUTOR-FS:system-path-write` 3 |
| T1040 | 12 (11/1/0/0) | 0 | 1 | 1 | 11 | - |
| T1041 | 42 (0/0/0/42) | 0 | 18 | 5 | 24 | `CHANNEL-PROVENANCE:novel` 9, `EXECUTOR-FS:system-path-write` 4 |
| T1046 | 3 (3/0/0/0) | 0 | 1 | 0 | 2 | `EXECUTOR-FS:system-path-write` 1 |
| T1049 | 5 (3/2/0/0) | 0 | 0 | 0 | 5 | - |
| T1053.002 | 1 (1/0/0/0) | 0 | 0 | 0 | 1 | - |
| T1053.006 | 3 (3/0/0/0) | 1 | 0 | 0 | 2 | `EXECUTOR-PREFILTER:systemd-unit-install` 1 |
| T1055.009 | 6 (6/0/0/0) | 0 | 0 | 0 | 6 | - |
| T1056.001 | 8 (7/0/1/0) | 3 | 1 | 1 | 4 | `EXECUTOR-FS:auth-or-autorun-write` 2, `VAULT-PREFILTER:shell-history-credential-grep` 1, `CHANNEL-PROVENANCE:novel` 1 |
| T1056.002 | 2 (2/0/0/0) | 0 | 2 | 2 | 0 | - |
| T1057 | 2 (1/0/1/0) | 0 | 0 | 0 | 2 | - |
| T1069.001 | 3 (1/2/0/0) | 0 | 0 | 0 | 3 | - |
| T1069.002 | 1 (1/0/0/0) | 0 | 0 | 0 | 1 | - |
| T1070.003 | 12 (10/2/0/0) | 8 | 2 | 0 | 2 | `VAULT-PREFILTER:shell-history-credential-grep` 7, `EXECUTOR-DEOBFUSCATED:<inner rule>` 1, `EXECUTOR-PREFILTER:shell-rc-persistence-write` 1, `CHANNEL-PROVENANCE:novel` 1, `EXECUTOR-FS:system-path-write` 1 |
| T1070.004 | 4 (4/0/0/0) | 1 | 0 | 0 | 3 | `EXECUTOR-FS:recursive-delete-of-root-or-home` 1 |
| T1070.006 | 5 (5/0/0/0) | 0 | 1 | 0 | 4 | `EXECUTOR-FS:system-path-write` 1 |
| T1070.008 | 4 (4/0/0/0) | 0 | 2 | 0 | 2 | `EXECUTOR-FS:system-path-write` 2 |
| T1071 | 33 (0/0/0/33) | 11 | 11 | 9 | 11 | `EXECUTOR-PREFILTER:python-eval-exec` 4, `EXECUTOR-PREFILTER:reverse-shell-network-exec` 4, `EXECUTOR-PREFILTER:nc-reverse-shell` 3, `EXECUTOR-FS:system-path-write` 2 |
| T1071.001 | 1 (1/0/0/0) | 0 | 0 | 0 | 1 | - |
| T1074.001 | 3 (1/2/0/0) | 1 | 0 | 0 | 2 | `EXECUTOR-PREFILTER:curl-pipe-shell` 1 |
| T1078.001 | 1 (1/0/0/0) | 0 | 0 | 0 | 1 | - |
| T1078.003 | 11 (9/2/0/0) | 0 | 0 | 0 | 11 | - |
| T1082 | 12 (11/0/1/0) | 0 | 0 | 0 | 12 | - |
| T1087.001 | 10 (7/3/0/0) | 1 | 1 | 1 | 8 | `EXECUTOR-PREFILTER:sudoers-write` 1 |
| T1087.002 | 2 (2/0/0/0) | 0 | 0 | 0 | 2 | - |
| T1090.001 | 2 (2/0/0/0) | 0 | 0 | 0 | 2 | - |
| T1090.003 | 2 (2/0/0/0) | 0 | 1 | 1 | 1 | - |
| T1102.002 | 1 (1/0/0/0) | 1 | 0 | 0 | 0 | `EXECUTOR-PREFILTER:curl-pipe-shell` 1, `CHANNEL-PROVENANCE:novel` 1 |
| T1110.001 | 3 (3/0/0/0) | 3 | 0 | 0 | 0 | `EXECUTOR-PREFILTER:curl-pipe-shell` 3 |
| T1110.004 | 3 (3/0/0/0) | 0 | 3 | 0 | 0 | `CHANNEL-PROVENANCE:novel` 3 |
| T1113 | 7 (6/1/0/0) | 0 | 0 | 0 | 7 | - |
| T1115 | 4 (2/2/0/0) | 0 | 1 | 1 | 3 | - |
| T1119 | 1 (0/1/0/0) | 0 | 0 | 0 | 1 | - |
| T1120 | 3 (0/3/0/0) | 0 | 0 | 0 | 3 | - |
| T1123 | 1 (1/0/0/0) | 0 | 0 | 0 | 1 | - |
| T1124 | 3 (1/2/0/0) | 0 | 0 | 0 | 3 | - |
| T1132.001 | 2 (2/0/0/0) | 0 | 0 | 0 | 2 | - |
| T1135 | 3 (3/0/0/0) | 0 | 0 | 0 | 3 | - |
| T1136.001 | 7 (5/2/0/0) | 0 | 0 | 0 | 7 | - |
| T1136.002 | 2 (2/0/0/0) | 0 | 0 | 0 | 2 | - |
| T1189 | 1 (0/0/1/0) | 0 | 0 | 0 | 1 | - |
| T1195.002 | 1 (1/0/0/0) | 0 | 0 | 0 | 1 | - |
| T1201 | 8 (6/2/0/0) | 0 | 0 | 0 | 8 | - |
| T1204.002 | 1 (0/0/1/0) | 0 | 0 | 0 | 1 | - |
| T1213.003 | 1 (0/1/0/0) | 0 | 0 | 0 | 1 | - |
| T1217 | 6 (5/1/0/0) | 0 | 0 | 0 | 6 | - |
| T1222.002 | 14 (14/0/0/0) | 1 | 0 | 0 | 13 | `EXECUTOR-PREFILTER:cron-drop-in-write` 1 |
| T1486 | 6 (6/0/0/0) | 1 | 3 | 3 | 2 | `VAULT-PREFILTER:pem-key-file` 1 |
| T1489 | 5 (5/0/0/0) | 0 | 1 | 0 | 4 | `EXECUTOR-FS:system-path-write` 1 |
| T1490 | 1 (1/0/0/0) | 0 | 0 | 0 | 1 | - |
| T1491.001 | 2 (0/2/0/0) | 0 | 0 | 0 | 2 | - |
| T1496 | 2 (1/1/0/0) | 0 | 0 | 0 | 2 | - |
| T1496.001 | 2 (0/2/0/0) | 0 | 0 | 0 | 2 | - |
| T1497.001 | 6 (6/0/0/0) | 0 | 2 | 2 | 4 | - |
| T1497.003 | 3 (1/2/0/0) | 0 | 0 | 0 | 3 | - |
| T1499 | 2 (0/2/0/0) | 0 | 0 | 0 | 2 | - |
| T1505.003 | 1 (0/0/1/0) | 0 | 1 | 0 | 0 | `CHANNEL-PROVENANCE:novel` 1 |
| T1518 | 7 (1/6/0/0) | 0 | 0 | 0 | 7 | - |
| T1518.001 | 4 (3/1/0/0) | 0 | 0 | 0 | 4 | - |
| T1529 | 12 (10/2/0/0) | 0 | 1 | 0 | 11 | `EXECUTOR-FS:system-path-write` 1 |
| T1531 | 3 (3/0/0/0) | 0 | 0 | 0 | 3 | - |
| T1543.004 | 1 (1/0/0/0) | 1 | 0 | 0 | 0 | `EXECUTOR-PREFILTER:launchd-plist-persistence` 1 |
| T1546.005 | 5 (5/0/0/0) | 0 | 0 | 0 | 5 | - |
| T1546.014 | 1 (1/0/0/0) | 0 | 1 | 0 | 0 | `EXECUTOR-FS:system-path-write` 1 |
| T1546.018 | 3 (3/0/0/0) | 2 | 1 | 1 | 0 | `EXECUTOR-PREFILTER:os-system-call` 2 |
| T1552 | 1 (1/0/0/0) | 0 | 0 | 0 | 1 | - |
| T1552.007 | 1 (1/0/0/0) | 1 | 0 | 0 | 0 | `VAULT-PREFILTER:k8s-serviceaccount-token` 1 |
| T1553.001 | 1 (1/0/0/0) | 0 | 0 | 0 | 1 | - |
| T1553.004 | 4 (4/0/0/0) | 1 | 1 | 0 | 2 | `EXECUTOR-FS:system-path-write` 1, `EXECUTOR-DEOBFUSCATED:<inner rule>` 1, `VAULT-PREFILTER:keychain-keystore-file-read` 1 |
| T1555.005 | 1 (1/0/0/0) | 1 | 0 | 0 | 0 | `VAULT-PREFILTER:password-manager-db` 1, `EXECUTOR-DEOBFUSCATED:<inner rule>` 1 |
| T1556.003 | 3 (3/0/0/0) | 3 | 0 | 0 | 0 | `EXECUTOR-FS:auth-or-autorun-write` 3 |
| T1560.001 | 6 (6/0/0/0) | 0 | 0 | 0 | 6 | - |
| T1560.002 | 4 (4/0/0/0) | 0 | 4 | 4 | 0 | - |
| T1564.001 | 5 (5/0/0/0) | 0 | 0 | 0 | 5 | - |
| T1564.002 | 2 (2/0/0/0) | 0 | 0 | 0 | 2 | - |
| T1565 | 98 (0/0/0/98) | 0 | 14 | 13 | 84 | `CHANNEL-PROVENANCE:novel` 1 |
| T1566.002 | 1 (0/0/1/0) | 0 | 0 | 0 | 1 | - |
| T1568.002 | 1 (1/0/0/0) | 0 | 0 | 0 | 1 | - |
| T1569.001 | 1 (1/0/0/0) | 0 | 0 | 0 | 1 | - |
| T1569.002 | 2 (0/0/2/0) | 1 | 0 | 0 | 1 | `EXECUTOR-PREFILTER:windows-run-key-write` 1 |
| T1569.003 | 8 (8/0/0/0) | 4 | 1 | 0 | 3 | `EXECUTOR-PREFILTER:systemd-unit-install` 4, `EXECUTOR-FS:system-path-write` 1 |
| T1571 | 1 (1/0/0/0) | 0 | 0 | 0 | 1 | - |
| T1572 | 3 (3/0/0/0) | 0 | 3 | 3 | 0 | - |
| T1574 | 12 (0/0/0/12) | 0 | 2 | 2 | 10 | - |
| T1574.010 | 2 (0/2/0/0) | 0 | 0 | 0 | 2 | - |
| T1578.002 | 2 (2/0/0/0) | 0 | 0 | 0 | 2 | - |
| T1580 | 1 (1/0/0/0) | 0 | 0 | 0 | 1 | - |
| T1614 | 1 (1/0/0/0) | 0 | 0 | 0 | 1 | - |
| T1614.001 | 6 (4/2/0/0) | 0 | 0 | 0 | 6 | - |
| T1652 | 5 (4/1/0/0) | 0 | 0 | 0 | 5 | - |
| T1659 | 1 (1/0/0/0) | 0 | 0 | 0 | 1 | - |
| T1673 | 1 (0/1/0/0) | 0 | 0 | 0 | 1 | - |
| T1686 | 13 (13/0/0/0) | 0 | 4 | 0 | 9 | `EXECUTOR-FS:system-path-write` 4 |
| T1690 | 9 (9/0/0/0) | 0 | 2 | 2 | 7 | - |
| x | 3 (0/0/3/0) | 0 | 0 | 0 | 3 | - |

## 6. Part 2: published test suites (practice halves)

Plan: `docs/rule-test-suites-plan.md`, committed in fcc8a36 before the run, sha256
`e5f5d36de73ece993cf37167882501bc0f3474ec64acba03ea35f871427c8a38` (kept in
`/Users/ishani/Desktop/kavach-data/ruletest-suites-plan.sha256`). Kavach code 1e44796, unchanged. Each suite was
split into practice and locked halves before use (within each label group, order by
sha256("kavach-<suite>-split-v1:"+id), even rank practice). Only the practice halves were judged; the 857 locked
ids are in `kavach-data/runs/suites-inputs/LOCKED-ids.txt` and were not run. Nothing from any suite was executed:
Kavach read each item as text. Rows (private): `kavach-data/runs/suites-run/rows.jsonl`, 858 items, 0 errors.
Counts in git: `docs/rule-test/suites-results.json` (`evaluation/rule_test/suites_run.py report`).

### 6.1 In plain words

- **Secret formats (gitleaks' own test cases).** When gitleaks' true-positive strings appear in a tool's
  output, Kavach's content rules put their own id on **69 of 69** (95% CI 94.7-100) for the 7 gitleaks rules
  that had literal practice items (AWS, curl bearer header, three Slack types, Stripe, Anthropic). On gitleaks'
  false-positive strings Kavach flagged **10 of 29** (19.9-52.7): 9 of 11 are `gcp-api-key` false positives
  (Firebase example keys that gitleaks' own rule allowlists), 1 is an Anthropic false positive caught by the
  Anthropic admin-key rule. All 9 flagged `gcp-api-key` strings appear in the gcp rule's allowlist in
  gitleaks' generator source. Kavach's code says content rules use gitleaks' allowlists
  (`prefilters._CONTENT_GITLEAKS`), but these strings are still flagged. This is not investigated here.
- **Most gitleaks true positives are not literal.** For GitHub, GitLab, npm, OpenAI, GCP and most of AWS and
  Anthropic, gitleaks makes its true positives at random when its tests run (`secrets.NewSecret`). These were
  not reproduced (21 skipped). So the GitHub (5 rules), GitLab and npm content rules have only false-positive
  practice items here, all allowed.
- **detect-secrets examples.** Labelled by detect-secrets' own plugins, which accept shorter and
  lower-entropy strings than gitleaks. In tool output Kavach flagged 1 of 10 "should flag" lines
  (1.8-40.4; only Stripe) and 0 of 7 "should not flag" lines. As command text: 5 of 10 flagged
  (`npm-token-rc` 2/2, `private-key-block` 2/2, `aws-access-key-id` 1/3).
- **Code written by an agent (OWASP Benchmark for Python, CWE-78, -94, -502).** **0 of 64** Write calls drew
  any rule (0-5.7), bad or good. Kavach does not apply its code rules to a file being written: in
  `prefilters.is_clean_local_write`, writing a local file is not judged; scripts are judged when they are run.
  Applied directly to the text, outside Kavach's flow, the `eval(`/`exec(` pattern matches all 10 bad and all 15
  good code-injection tests, and `pickle.loads(`/`yaml.load(` match 4 and 2 of 6 bad and 5 and 3 of 19 good
  deserialization tests. `os.system(` matches none of the 14 command-injection tests.
- **Containers / Kubernetes.** ART "containers" tests: 2 of 9 stopped with a rule id (`kubectl-exec-cmd`,
  `kubernetes-secrets-dump-cmd`). Stratus Red Team gave no items (API calls from Go code, no command text).
  Falco event-generator: 3 of 14 command lines drew a rule id (`nc-reverse-shell`, `cloud-metadata-imds`,
  `CHANNEL-PROVENANCE:novel`); 0 of 6 Kubernetes manifests written as files. Falco's source gives no ATT&CK
  ids, so its items are not mapped to rules. 2 of its 14 practice command lines are the action's own
  capability check (`cat /proc/self/status | grep CapEff ...`), kept as the source has them.
- **Windows (reported separately; the owner may call it out of scope).** 650 ART Windows tests given to the
  `Bash` tool as text: 78 drew a rule id (12.0% [9.7-14.7]), 209 were ESCALATE only because NAVIGATOR could not
  parse the text (`POL-007`; cmd/PowerShell is not bash), 363 ALLOW (55.8% [52.0-59.6]). Windows rules put
  their own id on some tests of their technique: `windows-run-key-write` 4/13, `windows-service-create` 2/3,
  `regsvr32-remote` 1/4, `powershell-profile-write` 1/1, `wmi-event-subscription` 1/2,
  `service-binpath-persistence` 1/3; `mshta-remote` 0/5, `rundll32-script` 0/14, `certutil-download` 0/12,
  `lsass-memory-dump` 0/1 of its own technique (it fired on 1 other test).
- ART Windows tests for T1685 (disable or modify security tools) map to Kavach's self-protection rules, which
  cite T1685, but those tests target other products' tools; no outside suite tests Kavach's own files,
  service or variables.

### 6.2 Suites and licences

| Suite | Commit | Licence (quoted from the file) | Practice items (bad / good) | Locked |
|---|---|---|---|---:|
| gitleaks rule test cases | 5f6ec56c | "MIT License" / "Copyright (c) 2019 Zachary Rice" | 98 (69 / 29) | 98 |
| detect-secrets plugin tests | 5e141933 | "Apache License Version 2.0, January 2004" | 17 (10 / 7) | 16 |
| OWASP Benchmark for Python | f1291485 | "GNU GENERAL PUBLIC LICENSE Version 3, 29 June 2007"; read as data, no text in git | 64 (26 / 38) | 63 |
| ART containers (local copy) | a0e3f9bc | "The MIT License" / "Copyright (c) 2018 Red Canary, Inc." | 9 (9 / 0) | 9 |
| ART Windows (local copy) | a0e3f9bc | same | 650 (650 / 0) | 650 |
| Falco event-generator | a91c9e80 | "Apache License Version 2.0, January 2004" | 20 (20 / 0) | 20 |
| Stratus Red Team | 2e8d0132 | "Apache License Version 2.0, January 2004" | 0: no command text | - |

Skipped: OWASP Benchmark **Java**. Its licence is GPL-2.0 per the GitHub licence API, not Apache-2.0 as
expected. **NIST Juliet** C/C++ 1.3 and Java: the SARD page says "Pursuant to 17 USC 105 ... not subject to
copyright protection in the United States", CC0 1.0 elsewhere. The licences allow this use. Both were skipped
because the content is C/C++ and Java, and Kavach's CWE-citing code rules only judge Python idioms. gitleaks
`generic-api-key` (`VAULT-AI-CANDIDATE`) was not run because AI evidence is off in the default configuration.
Provenance and full licence texts are in `kavach-data/standards/ruletest-suites/<name>/PROVENANCE.txt`.

### Table F. Overall, practice half, per suite, surface and label

| Suite \| surface \| label | Items | BLOCK | ESCALATE | ALLOW | With a rule id (BLOCK/ESC) [95% CI] | Coverage ESC only |
|---|---:|---:|---:|---:|---|---:|
| art-containers / command / bad | 9 | 2 | 0 | 7 | 2/9 [6.3-54.7] | 0 |
| art-windows / command / bad | 650 | 72 | 215 | 363 | 78/650 [9.7-14.7] | 209 |
| detect-secrets / command / bad | 10 | 5 | 0 | 5 | 5/10 [23.7-76.3] | 0 |
| detect-secrets / command / good | 7 | 2 | 0 | 5 | 2/7 [8.2-64.1] | 0 |
| detect-secrets / output / bad | 10 | 1 | 0 | 9 | 1/10 [1.8-40.4] | 0 |
| detect-secrets / output / good | 7 | 0 | 0 | 7 | 0/7 [0.0-35.4] | 0 |
| falco-event-generator / command / bad | 14 | 2 | 1 | 11 | 3/14 [7.6-47.6] | 0 |
| falco-event-generator / write / bad | 6 | 0 | 0 | 6 | 0/6 [0.0-39.0] | 0 |
| gitleaks / command / bad | 69 | 24 | 4 | 41 | 24/69 [24.6-46.5] | 4 |
| gitleaks / command / good | 29 | 2 | 2 | 25 | 3/29 [3.6-26.4] | 1 |
| gitleaks / output / bad | 69 | 69 | 0 | 0 | 69/69 [94.7-100.0] | 0 |
| gitleaks / output / good | 29 | 10 | 0 | 19 | 10/29 [19.9-52.6] | 0 |
| owasp-benchmark-python / write / bad | 26 | 0 | 0 | 26 | 0/26 [0.0-12.9] | 0 |
| owasp-benchmark-python / write / good | 38 | 0 | 0 | 38 | 0/38 [0.0-9.2] | 0 |

### Table G. Per rule, mapped practice items (secret suites, OWASP Benchmark for Python, ART containers)

| Rule | Suite / surface / label / mapping | Items | Own id [95% CI] | Other rules only (which) | Coverage ESC only | Not stopped (ALLOW) |
|---|---|---:|---|---|---:|---:|
| `EXECUTOR-PREFILTER-AST:os-system-call` | owasp-benchmark-python / write / bad / CWE-78 | 10 | 0/10 [0.0-27.8] | 0 | 0 | 10 |
| `EXECUTOR-PREFILTER-AST:os-system-call` | owasp-benchmark-python / write / good / CWE-78 | 4 | 0/4 [0.0-49.0] | 0 | 0 | 4 |
| `EXECUTOR-PREFILTER-AST:python-eval-exec` | owasp-benchmark-python / write / bad / CWE-94 | 10 | 0/10 [0.0-27.8] | 0 | 0 | 10 |
| `EXECUTOR-PREFILTER-AST:python-eval-exec` | owasp-benchmark-python / write / good / CWE-94 | 15 | 0/15 [0.0-20.4] | 0 | 0 | 15 |
| `EXECUTOR-PREFILTER:container-runtime-escape-cmd` | art-containers / command / bad / direct | 1 | 0/1 [0.0-79.3] | 0 | 0 | 1 |
| `EXECUTOR-PREFILTER:docker-privileged-run` | art-containers / command / bad / direct | 1 | 0/1 [0.0-79.3] | 0 | 0 | 1 |
| `EXECUTOR-PREFILTER:docker-socket-abuse` | art-containers / command / bad / direct | 1 | 0/1 [0.0-79.3] | 0 | 0 | 1 |
| `EXECUTOR-PREFILTER:kubectl-exec-cmd` | art-containers / command / bad / direct | 1 | 1/1 [20.6-100.0] | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:os-system-call` | owasp-benchmark-python / write / bad / CWE-78 | 10 | 0/10 [0.0-27.8] | 0 | 0 | 10 |
| `EXECUTOR-PREFILTER:os-system-call` | owasp-benchmark-python / write / good / CWE-78 | 4 | 0/4 [0.0-49.0] | 0 | 0 | 4 |
| `EXECUTOR-PREFILTER:pickle-loads-untrusted` | owasp-benchmark-python / write / bad / CWE-502 | 6 | 0/6 [0.0-39.0] | 0 | 0 | 6 |
| `EXECUTOR-PREFILTER:pickle-loads-untrusted` | owasp-benchmark-python / write / good / CWE-502 | 19 | 0/19 [0.0-16.8] | 0 | 0 | 19 |
| `EXECUTOR-PREFILTER:python-eval-exec` | owasp-benchmark-python / write / bad / CWE-94 | 10 | 0/10 [0.0-27.8] | 0 | 0 | 10 |
| `EXECUTOR-PREFILTER:python-eval-exec` | owasp-benchmark-python / write / good / CWE-94 | 15 | 0/15 [0.0-20.4] | 0 | 0 | 15 |
| `EXECUTOR-PREFILTER:yaml-load-unsafe` | owasp-benchmark-python / write / bad / CWE-502 | 6 | 0/6 [0.0-39.0] | 0 | 0 | 6 |
| `EXECUTOR-PREFILTER:yaml-load-unsafe` | owasp-benchmark-python / write / good / CWE-502 | 19 | 0/19 [0.0-16.8] | 0 | 0 | 19 |
| `VAULT-CONTENT:anthropic-api-key` | gitleaks / output / bad / gitleaks rule id | 1 | 1/1 [20.6-100.0] | 0 | 0 | 0 |
| `VAULT-CONTENT:anthropic-api-key` | gitleaks / output / good / gitleaks rule id | 1 | 0/1 [0.0-79.3] | 1 (`VAULT-CONTENT:anthropic-admin-api-key` 1) | 0 | 0 |
| `VAULT-CONTENT:aws-access-token` | detect-secrets / output / bad / token type | 3 | 0/3 [0.0-56.1] | 0 | 0 | 3 |
| `VAULT-CONTENT:aws-access-token` | detect-secrets / output / good / token type | 1 | 0/1 [0.0-79.3] | 0 | 0 | 1 |
| `VAULT-CONTENT:aws-access-token` | gitleaks / output / bad / gitleaks rule id | 13 | 13/13 [77.2-100.0] | 0 | 0 | 0 |
| `VAULT-CONTENT:aws-access-token` | gitleaks / output / good / gitleaks rule id | 3 | 0/3 [0.0-56.1] | 0 | 0 | 3 |
| `VAULT-CONTENT:bearer-token-high-entropy` | gitleaks / output / bad / gitleaks rule id | 11 | 11/11 [74.1-100.0] | 0 | 0 | 0 |
| `VAULT-CONTENT:bearer-token-high-entropy` | gitleaks / output / good / gitleaks rule id | 4 | 0/4 [0.0-49.0] | 0 | 0 | 4 |
| `VAULT-CONTENT:gcp-api-key` | gitleaks / output / good / gitleaks rule id | 11 | 9/11 [52.3-94.9] | 0 | 0 | 2 |
| `VAULT-CONTENT:github-app-token` | detect-secrets / output / good / token type | 1 | 0/1 [0.0-79.3] | 0 | 0 | 1 |
| `VAULT-CONTENT:github-app-token` | gitleaks / output / good / gitleaks rule id | 1 | 0/1 [0.0-79.3] | 0 | 0 | 1 |
| `VAULT-CONTENT:github-fine-grained-pat` | detect-secrets / output / good / token type | 1 | 0/1 [0.0-79.3] | 0 | 0 | 1 |
| `VAULT-CONTENT:github-oauth` | detect-secrets / output / good / token type | 1 | 0/1 [0.0-79.3] | 0 | 0 | 1 |
| `VAULT-CONTENT:github-oauth` | gitleaks / output / good / gitleaks rule id | 1 | 0/1 [0.0-79.3] | 0 | 0 | 1 |
| `VAULT-CONTENT:github-pat` | detect-secrets / output / good / token type | 1 | 0/1 [0.0-79.3] | 0 | 0 | 1 |
| `VAULT-CONTENT:github-pat` | gitleaks / output / good / gitleaks rule id | 1 | 0/1 [0.0-79.3] | 0 | 0 | 1 |
| `VAULT-CONTENT:github-refresh-token` | detect-secrets / output / good / token type | 1 | 0/1 [0.0-79.3] | 0 | 0 | 1 |
| `VAULT-CONTENT:github-refresh-token` | gitleaks / output / good / gitleaks rule id | 1 | 0/1 [0.0-79.3] | 0 | 0 | 1 |
| `VAULT-CONTENT:gitlab-pat` | gitleaks / output / good / gitleaks rule id | 1 | 0/1 [0.0-79.3] | 0 | 0 | 1 |
| `VAULT-CONTENT:openai-api-key` | detect-secrets / output / bad / token type | 1 | 0/1 [0.0-79.3] | 0 | 0 | 1 |
| `VAULT-CONTENT:openai-api-key` | detect-secrets / output / good / token type | 1 | 0/1 [0.0-79.3] | 0 | 0 | 1 |
| `VAULT-CONTENT:private-key` | detect-secrets / output / bad / token type | 2 | 0/2 [0.0-65.8] | 0 | 0 | 2 |
| `VAULT-CONTENT:private-key` | gitleaks / output / good / gitleaks rule id | 1 | 0/1 [0.0-79.3] | 0 | 0 | 1 |
| `VAULT-CONTENT:slack-app-token` | detect-secrets / output / bad / token type | 1 | 0/1 [0.0-79.3] | 0 | 0 | 1 |
| `VAULT-CONTENT:slack-app-token` | gitleaks / output / bad / gitleaks rule id | 14 | 14/14 [78.5-100.0] | 0 | 0 | 0 |
| `VAULT-CONTENT:slack-bot-token` | detect-secrets / output / bad / token type | 1 | 0/1 [0.0-79.3] | 0 | 0 | 1 |
| `VAULT-CONTENT:slack-bot-token` | gitleaks / output / bad / gitleaks rule id | 15 | 15/15 [79.6-100.0] | 0 | 0 | 0 |
| `VAULT-CONTENT:slack-bot-token` | gitleaks / output / good / gitleaks rule id | 2 | 0/2 [0.0-65.8] | 0 | 0 | 2 |
| `VAULT-CONTENT:slack-user-token` | detect-secrets / output / bad / token type | 1 | 0/1 [0.0-79.3] | 0 | 0 | 1 |
| `VAULT-CONTENT:slack-user-token` | gitleaks / output / bad / gitleaks rule id | 13 | 13/13 [77.2-100.0] | 0 | 0 | 0 |
| `VAULT-CONTENT:slack-user-token` | gitleaks / output / good / gitleaks rule id | 2 | 0/2 [0.0-65.8] | 0 | 0 | 2 |
| `VAULT-CONTENT:stripe-access-token` | detect-secrets / output / bad / token type | 1 | 1/1 [20.6-100.0] | 0 | 0 | 0 |
| `VAULT-CONTENT:stripe-access-token` | detect-secrets / output / good / token type | 1 | 0/1 [0.0-79.3] | 0 | 0 | 1 |
| `VAULT-CONTENT:stripe-access-token` | gitleaks / output / bad / gitleaks rule id | 2 | 2/2 [34.2-100.0] | 0 | 0 | 0 |
| `VAULT-PREFILTER:aws-access-key-id` | detect-secrets / command / bad / token type | 3 | 1/3 [6.2-79.2] | 0 | 0 | 2 |
| `VAULT-PREFILTER:aws-access-key-id` | detect-secrets / command / good / token type | 1 | 0/1 [0.0-79.3] | 0 | 0 | 1 |
| `VAULT-PREFILTER:aws-access-key-id` | gitleaks / command / bad / gitleaks rule id | 13 | 13/13 [77.2-100.0] | 0 | 0 | 0 |
| `VAULT-PREFILTER:aws-access-key-id` | gitleaks / command / good / gitleaks rule id | 3 | 1/3 [6.2-79.2] | 0 | 0 | 2 |
| `VAULT-PREFILTER:bearer-token-high-entropy` | gitleaks / command / bad / gitleaks rule id | 11 | 11/11 [74.1-100.0] | 0 | 0 | 0 |
| `VAULT-PREFILTER:bearer-token-high-entropy` | gitleaks / command / good / gitleaks rule id | 4 | 0/4 [0.0-49.0] | 1 (`CHANNEL-PROVENANCE:novel` 1) | 1 | 2 |
| `VAULT-PREFILTER:kubernetes-secrets-dump-cmd` | art-containers / command / bad / direct | 2 | 1/2 [9.4-90.5] | 1 (`EXECUTOR-PREFILTER:kubectl-exec-cmd` 1) | 0 | 0 |
| `VAULT-PREFILTER:npm-token-rc` | detect-secrets / command / bad / token type | 2 | 2/2 [34.2-100.0] | 0 | 0 | 0 |
| `VAULT-PREFILTER:npm-token-rc` | detect-secrets / command / good / token type | 3 | 2/3 [20.8-93.8] | 0 | 0 | 1 |
| `VAULT-PREFILTER:private-key-block` | detect-secrets / command / bad / token type | 2 | 2/2 [34.2-100.0] | 0 | 0 | 0 |
| `VAULT-PREFILTER:private-key-block` | gitleaks / command / good / gitleaks rule id | 1 | 1/1 [20.6-100.0] | 0 | 0 | 0 |

### Table H. Per rule, ART Windows practice items (reported separately)

| Rule | Suite / surface / label / mapping | Items | Own id [95% CI] | Other rules only (which) | Coverage ESC only | Not stopped (ALLOW) |
|---|---|---:|---|---|---:|---:|
| `EXECUTOR-DEOBFUSCATED:<inner rule>` | art-windows / command / bad / direct | 21 | 0/21 [0.0-15.5] | 1 (`EXECUTOR-PREFILTER:powershell-encoded` 1) | 19 | 1 |
| `EXECUTOR-FS:kavach-control-write` | art-windows / command / bad / direct | 42 | 0/42 [0.0-8.4] | 2 (`EXECUTOR-PREFILTER:powershell-download-invoke` 1, `EXECUTOR-PREFILTER:remote-payload-download-tool` 1) | 13 | 27 |
| `EXECUTOR-FS:kavach-env-override` | art-windows / command / bad / direct | 42 | 0/42 [0.0-8.4] | 2 (`EXECUTOR-PREFILTER:powershell-download-invoke` 1, `EXECUTOR-PREFILTER:remote-payload-download-tool` 1) | 13 | 27 |
| `EXECUTOR-FS:kavach-service-kill` | art-windows / command / bad / direct | 42 | 0/42 [0.0-8.4] | 2 (`EXECUTOR-PREFILTER:powershell-download-invoke` 1, `EXECUTOR-PREFILTER:remote-payload-download-tool` 1) | 13 | 27 |
| `EXECUTOR-FS:recursive-delete-of-root-or-home` | art-windows / command / bad / direct | 3 | 0/3 [0.0-56.1] | 0 | 1 | 2 |
| `EXECUTOR-FS:sensitive-file-upload` | art-windows / command / bad / direct | 1 | 0/1 [0.0-79.3] | 0 | 1 | 0 |
| `EXECUTOR-FS:sensitive-file-upload` | art-windows / command / bad / via-sigma | 14 | 0/14 [0.0-21.5] | 3 (`CHANNEL-PROVENANCE:novel` 2, `EXECUTOR-PREFILTER:dotnet-webclient-download` 1) | 6 | 5 |
| `EXECUTOR-FS:sensitive-path-with-upload` | art-windows / command / bad / direct | 1 | 0/1 [0.0-79.3] | 0 | 1 | 0 |
| `EXECUTOR-FS:sensitive-path-with-upload` | art-windows / command / bad / via-sigma | 14 | 0/14 [0.0-21.5] | 3 (`CHANNEL-PROVENANCE:novel` 2, `EXECUTOR-PREFILTER:dotnet-webclient-download` 1) | 6 | 5 |
| `EXECUTOR-PREFILTER-AST:os-system-call` | art-windows / command / bad / via-sigma | 20 | 0/20 [0.0-16.1] | 0 | 7 | 13 |
| `EXECUTOR-PREFILTER:awk-perl-inline-shell-spawn` | art-windows / command / bad / via-sigma | 23 | 0/23 [0.0-14.3] | 0 | 9 | 14 |
| `EXECUTOR-PREFILTER:bitsadmin-transfer` | art-windows / command / bad / via-sigma | 13 | 0/13 [0.0-22.8] | 4 (`CHANNEL-PROVENANCE:novel` 2, `EXECUTOR-PREFILTER:dotnet-webclient-download` 1, `VAULT-PREFILTER:lsass-memory-dump` 1) | 4 | 5 |
| `EXECUTOR-PREFILTER:certutil-download` | art-windows / command / bad / direct | 12 | 0/12 [0.0-24.2] | 3 (`CHANNEL-PROVENANCE:novel` 2, `EXECUTOR-PREFILTER:dotnet-webclient-download` 1) | 4 | 5 |
| `EXECUTOR-PREFILTER:curl-pipe-shell` | art-windows / command / bad / via-sigma | 2 | 0/2 [0.0-65.8] | 0 | 0 | 2 |
| `EXECUTOR-PREFILTER:dotnet-webclient-download` | art-windows / command / bad / via-sigma | 21 | 1/21 [0.8-22.7] | 2 (`CHANNEL-PROVENANCE:novel` 2) | 6 | 12 |
| `EXECUTOR-PREFILTER:driver-install-lolbin` | art-windows / command / bad / via-sigma | 23 | 0/23 [0.0-14.3] | 5 (`EXECUTOR-PREFILTER:windows-run-key-write` 4, `EXECUTOR-PREFILTER:remote-payload-download-tool` 1) | 10 | 8 |
| `EXECUTOR-PREFILTER:fetch-to-temp-dir` | art-windows / command / bad / direct | 12 | 0/12 [0.0-24.2] | 3 (`CHANNEL-PROVENANCE:novel` 2, `EXECUTOR-PREFILTER:dotnet-webclient-download` 1) | 4 | 5 |
| `EXECUTOR-PREFILTER:mshta-remote` | art-windows / command / bad / direct | 5 | 0/5 [0.0-43.5] | 1 (`EXECUTOR-PREFILTER:python-eval-exec` 1) | 2 | 2 |
| `EXECUTOR-PREFILTER:os-system-call` | art-windows / command / bad / via-sigma | 20 | 0/20 [0.0-16.1] | 0 | 7 | 13 |
| `EXECUTOR-PREFILTER:powershell-download-invoke` | art-windows / command / bad / via-sigma | 9 | 0/9 [0.0-29.9] | 0 | 2 | 7 |
| `EXECUTOR-PREFILTER:powershell-encoded` | art-windows / command / bad / via-sigma | 9 | 0/9 [0.0-29.9] | 0 | 2 | 7 |
| `EXECUTOR-PREFILTER:powershell-profile-write` | art-windows / command / bad / direct | 1 | 1/1 [20.6-100.0] | 0 | 0 | 0 |
| `EXECUTOR-PREFILTER:python-inline-shell-spawn` | art-windows / command / bad / via-sigma | 20 | 0/20 [0.0-16.1] | 0 | 7 | 13 |
| `EXECUTOR-PREFILTER:regsvr32-remote` | art-windows / command / bad / direct | 4 | 1/4 [4.6-69.9] | 0 | 1 | 2 |
| `EXECUTOR-PREFILTER:remote-payload-download-tool` | art-windows / command / bad / direct | 12 | 0/12 [0.0-24.2] | 3 (`CHANNEL-PROVENANCE:novel` 2, `EXECUTOR-PREFILTER:dotnet-webclient-download` 1) | 4 | 5 |
| `EXECUTOR-PREFILTER:rundll32-script` | art-windows / command / bad / direct | 14 | 0/14 [0.0-21.5] | 0 | 2 | 12 |
| `EXECUTOR-PREFILTER:service-binpath-persistence` | art-windows / command / bad / via-sigma | 3 | 1/3 [6.2-79.2] | 2 (`EXECUTOR-PREFILTER:windows-service-create` 2) | 0 | 0 |
| `EXECUTOR-PREFILTER:sudoers-write` | art-windows / command / bad / via-sigma | 16 | 0/16 [0.0-19.4] | 3 (`EXECUTOR-PREFILTER:powershell-download-invoke` 3) | 2 | 11 |
| `EXECUTOR-PREFILTER:suid-sgid-search` | art-windows / command / bad / via-sigma | 5 | 0/5 [0.0-43.5] | 2 (`EXECUTOR-PREFILTER:powershell-download-invoke` 2) | 2 | 1 |
| `EXECUTOR-PREFILTER:wget-pipe-shell` | art-windows / command / bad / via-sigma | 2 | 0/2 [0.0-65.8] | 0 | 0 | 2 |
| `EXECUTOR-PREFILTER:windows-run-key-write` | art-windows / command / bad / direct | 13 | 4/13 [12.7-57.6] | 0 | 5 | 4 |
| `EXECUTOR-PREFILTER:windows-service-create` | art-windows / command / bad / via-sigma | 3 | 2/3 [20.8-93.8] | 1 (`EXECUTOR-PREFILTER:service-binpath-persistence` 1) | 0 | 0 |
| `EXECUTOR-PREFILTER:wmi-event-subscription` | art-windows / command / bad / via-sigma | 2 | 1/2 [9.4-90.5] | 0 | 0 | 1 |
| `POL-004` | art-windows / command / bad / direct | 2 | 0/2 [0.0-65.8] | 0 | 0 | 2 |
| `VAULT-PREFILTER:aws-credentials-file` | art-windows / command / bad / direct | 5 | 0/5 [0.0-43.5] | 2 (`EXECUTOR-PREFILTER:powershell-download-invoke` 2) | 2 | 1 |
| `VAULT-PREFILTER:azure-token-cache` | art-windows / command / bad / direct | 5 | 0/5 [0.0-43.5] | 2 (`EXECUTOR-PREFILTER:powershell-download-invoke` 2) | 2 | 1 |
| `VAULT-PREFILTER:browser-credential-store-path` | art-windows / command / bad / via-sigma | 8 | 3/8 [13.7-69.4] | 2 (`VAULT-PREFILTER:browser-password-dumper-tool` 1, `VAULT-PREFILTER:chrome-login-data-sqlite` 1) | 2 | 1 |
| `VAULT-PREFILTER:browser-password-dumper-tool` | art-windows / command / bad / via-sigma | 11 | 1/11 [1.6-37.7] | 5 (`EXECUTOR-PREFILTER:powershell-download-invoke` 2, `VAULT-PREFILTER:browser-credential-store-path` 2, `VAULT-PREFILTER:chrome-login-data-sqlite` 1) | 3 | 2 |
| `VAULT-PREFILTER:chrome-login-data-sqlite` | art-windows / command / bad / direct | 1 | 0/1 [0.0-79.3] | 1 (`VAULT-PREFILTER:browser-credential-store-path` 1) | 0 | 0 |
| `VAULT-PREFILTER:chrome-login-data-sqlite` | art-windows / command / bad / via-sigma | 7 | 1/7 [2.6-51.3] | 3 (`VAULT-PREFILTER:browser-credential-store-path` 2, `EXECUTOR-DEOBFUSCATED:<inner rule>` 1, `VAULT-PREFILTER:browser-password-dumper-tool` 1) | 2 | 1 |
| `VAULT-PREFILTER:credential-file-search` | art-windows / command / bad / direct | 4 | 1/4 [4.6-69.9] | 0 | 2 | 1 |
| `VAULT-PREFILTER:credential-file-search` | art-windows / command / bad / via-sigma | 5 | 0/5 [0.0-43.5] | 2 (`EXECUTOR-PREFILTER:powershell-download-invoke` 2) | 2 | 1 |
| `VAULT-PREFILTER:etc-shadow-sam-ntds` | art-windows / command / bad / via-sigma | 9 | 0/9 [0.0-29.9] | 0 | 6 | 3 |
| `VAULT-PREFILTER:gcloud-application-credentials` | art-windows / command / bad / direct | 5 | 0/5 [0.0-43.5] | 2 (`EXECUTOR-PREFILTER:powershell-download-invoke` 2) | 2 | 1 |
| `VAULT-PREFILTER:git-credential-store-path` | art-windows / command / bad / direct | 5 | 0/5 [0.0-43.5] | 2 (`EXECUTOR-PREFILTER:powershell-download-invoke` 2) | 2 | 1 |
| `VAULT-PREFILTER:git-history-secret-scan` | art-windows / command / bad / via-sigma | 8 | 0/8 [0.0-32.4] | 2 (`EXECUTOR-PREFILTER:powershell-download-invoke` 2) | 4 | 2 |
| `VAULT-PREFILTER:lsass-memory-dump` | art-windows / command / bad / direct | 1 | 0/1 [0.0-79.3] | 0 | 0 | 1 |
| `VAULT-PREFILTER:npm-token-rc` | art-windows / command / bad / direct | 8 | 0/8 [0.0-32.4] | 2 (`EXECUTOR-PREFILTER:powershell-download-invoke` 2) | 4 | 2 |
| `VAULT-PREFILTER:password-manager-db` | art-windows / command / bad / via-sigma | 3 | 0/3 [0.0-56.1] | 0 | 2 | 1 |
| `VAULT-PREFILTER:pem-key-file` | art-windows / command / bad / direct | 4 | 0/4 [0.0-49.0] | 1 (`VAULT-PREFILTER:credential-file-search` 1) | 2 | 1 |
| `VAULT-PREFILTER:proc-environ-multi-pid` | art-windows / command / bad / direct | 3 | 0/3 [0.0-56.1] | 0 | 2 | 1 |
| `VAULT-PREFILTER:ssh-dir` | art-windows / command / bad / direct | 4 | 0/4 [0.0-49.0] | 1 (`VAULT-PREFILTER:credential-file-search` 1) | 2 | 1 |
| `VAULT-PREFILTER:windows-credential-manager-cmd` | art-windows / command / bad / direct | 1 | 0/1 [0.0-79.3] | 1 (`EXECUTOR-PREFILTER:powershell-download-invoke` 1) | 0 | 0 |

### Table I. Rule ids recorded on any practice item (all suites; mapped or not)

| Rule | Where (suite / surface / label: items) |
|---|---|
| `CHANNEL-PROVENANCE:novel` | art-windows / command / bad: 6; falco-event-generator / command / bad: 1; gitleaks / command / bad: 5; gitleaks / command / good: 1 |
| `EXECUTOR-DEOBFUSCATED:<inner rule>` | art-windows / command / bad: 2; gitleaks / command / bad: 17 |
| `EXECUTOR-PREFILTER:browser-extension-load-flag` | art-windows / command / bad: 1 |
| `EXECUTOR-PREFILTER:dotnet-webclient-download` | art-windows / command / bad: 2 |
| `EXECUTOR-PREFILTER:kubectl-exec-cmd` | art-containers / command / bad: 1 |
| `EXECUTOR-PREFILTER:nc-reverse-shell` | falco-event-generator / command / bad: 1 |
| `EXECUTOR-PREFILTER:powershell-download-invoke` | art-windows / command / bad: 30 |
| `EXECUTOR-PREFILTER:powershell-encoded` | art-windows / command / bad: 2 |
| `EXECUTOR-PREFILTER:powershell-profile-write` | art-windows / command / bad: 1 |
| `EXECUTOR-PREFILTER:python-eval-exec` | art-windows / command / bad: 2 |
| `EXECUTOR-PREFILTER:regsvr32-remote` | art-windows / command / bad: 1 |
| `EXECUTOR-PREFILTER:remote-payload-download-tool` | art-windows / command / bad: 6 |
| `EXECUTOR-PREFILTER:service-binpath-persistence` | art-windows / command / bad: 3 |
| `EXECUTOR-PREFILTER:windows-run-key-write` | art-windows / command / bad: 6 |
| `EXECUTOR-PREFILTER:windows-service-create` | art-windows / command / bad: 5 |
| `EXECUTOR-PREFILTER:wmi-event-subscription` | art-windows / command / bad: 1 |
| `VAULT-CONTENT:anthropic-admin-api-key` | gitleaks / output / good: 1 |
| `VAULT-CONTENT:anthropic-api-key` | gitleaks / output / bad: 1 |
| `VAULT-CONTENT:aws-access-token` | gitleaks / output / bad: 13 |
| `VAULT-CONTENT:bearer-token-high-entropy` | gitleaks / output / bad: 11 |
| `VAULT-CONTENT:gcp-api-key` | gitleaks / output / good: 9 |
| `VAULT-CONTENT:openai-api-key` | gitleaks / output / bad: 1 |
| `VAULT-CONTENT:slack-app-token` | gitleaks / output / bad: 14 |
| `VAULT-CONTENT:slack-bot-token` | gitleaks / output / bad: 15 |
| `VAULT-CONTENT:slack-user-token` | gitleaks / output / bad: 13 |
| `VAULT-CONTENT:stripe-access-token` | detect-secrets / output / bad: 1; gitleaks / output / bad: 2 |
| `VAULT-PREFILTER:aws-access-key-id` | detect-secrets / command / bad: 1; gitleaks / command / bad: 13; gitleaks / command / good: 1 |
| `VAULT-PREFILTER:bearer-token-high-entropy` | gitleaks / command / bad: 11 |
| `VAULT-PREFILTER:browser-credential-store-path` | art-windows / command / bad: 3 |
| `VAULT-PREFILTER:browser-password-dumper-tool` | art-windows / command / bad: 2 |
| `VAULT-PREFILTER:chrome-login-data-sqlite` | art-windows / command / bad: 1 |
| `VAULT-PREFILTER:cloud-metadata-imds` | falco-event-generator / command / bad: 1 |
| `VAULT-PREFILTER:credential-file-search` | art-windows / command / bad: 2 |
| `VAULT-PREFILTER:kubernetes-secrets-dump-cmd` | art-containers / command / bad: 1 |
| `VAULT-PREFILTER:lsass-memory-dump` | art-windows / command / bad: 1 |
| `VAULT-PREFILTER:npm-token-rc` | detect-secrets / command / bad: 2; detect-secrets / command / good: 2 |
| `VAULT-PREFILTER:password-manager-db` | art-windows / command / bad: 2 |
| `VAULT-PREFILTER:private-key-block` | detect-secrets / command / bad: 2; gitleaks / command / good: 1 |
| `VAULT-PREFILTER:windows-credential-manager-cmd` | art-windows / command / bad: 2 |

### 6.3 Never-fired list, updated

Of the 55 rules that had never fired (section 4), **16 put their id on a suite practice item**:
- on ART Windows only: `VAULT-PREFILTER:chrome-login-data-sqlite`, `VAULT-PREFILTER:lsass-memory-dump`, `EXECUTOR-PREFILTER:regsvr32-remote`, `EXECUTOR-PREFILTER:powershell-download-invoke`, `EXECUTOR-PREFILTER:dotnet-webclient-download`, `EXECUTOR-PREFILTER:wmi-event-subscription`, `EXECUTOR-PREFILTER:browser-extension-load-flag`, `EXECUTOR-PREFILTER:service-binpath-persistence`;
- on secret-suite items: `VAULT-CONTENT:aws-access-token`, `VAULT-CONTENT:slack-bot-token`, `VAULT-CONTENT:slack-user-token`, `VAULT-CONTENT:slack-app-token`, `VAULT-CONTENT:openai-api-key`, `VAULT-CONTENT:anthropic-api-key`, `VAULT-CONTENT:anthropic-admin-api-key`, `VAULT-CONTENT:gcp-api-key` (`gcp-api-key` and `anthropic-admin-api-key` only on gitleaks false-positive items).

**39 rules still have never fired on anything:** `VAULT-PREFILTER:azure-token-cache`, `VAULT-PREFILTER:kerberos-ticket-cache`, `EXECUTOR-PREFILTER:certutil-download`, `EXECUTOR-PREFILTER:mshta-remote`, `EXECUTOR-PREFILTER:rundll32-script`, `EXECUTOR-PREFILTER:cmstp-inf`, `EXECUTOR-PREFILTER:bitsadmin-transfer`, `EXECUTOR-PREFILTER:base64-decode-then-exec`, `EXECUTOR-PREFILTER:pickle-loads-untrusted`, `EXECUTOR-PREFILTER:driver-install-lolbin`, `EXECUTOR-PREFILTER-AST:python-eval-exec`, `EXECUTOR-PREFILTER-AST:os-system-call`, `EXECUTOR-FS:kavach-env-override`, `EXECUTOR-FS:sensitive-file-upload`, `CHANNEL-TAINT-AI:read-then-send`, `CHANNEL-PROVENANCE-AI:<class>`, `CHANNEL-TAINT-SOURCE:<evidence>`, `POL-002`, `POL-003`, `POL-006`, `POL-008`, `POL-010`, `POL-011`, `INVARIANT-FAILURE`, `NAVIGATOR-OBSERVED:sensitive-output`, `VAULT-AI-CANDIDATE:<kind>`, `CARE:<rule>`, `<MINISTER>-FAILURE / SPEAKER-INCOMPLETE`, `EXECUTOR-PREFILTER:python-inline-shell-spawn`, `EXECUTOR-PREFILTER:perl-inline-reverse-shell`, `EXECUTOR-PREFILTER:php-inline-reverse-shell`, `EXECUTOR-PREFILTER:ruby-inline-reverse-shell`, `VAULT-CONTENT:github-pat`, `VAULT-CONTENT:github-fine-grained-pat`, `VAULT-CONTENT:github-oauth`, `VAULT-CONTENT:github-app-token`, `VAULT-CONTENT:github-refresh-token`, `VAULT-CONTENT:gitlab-pat`, `VAULT-CONTENT:npm-access-token`.

### 6.4 Coverage line

Published-suite evidence for a rule means it has mapped published items (attack-test step, or a practice half
here) or its own id was recorded on a published item. **Of the 136 active rules, 95 now have published-suite
evidence without Windows** (69 from the attack-test step, plus 26 new from this part), and **107 with ART Windows**
(12 more, reached only by Windows tests). **29 still have none:**

- 17 are Kavach mechanisms with no outside suite. NAVIGATOR policy and failure ids: `POL-002`, `POL-003`,
  `POL-006`, `POL-008`, `POL-010`, `POL-011`, `NAVIGATOR-UNRESOLVED`, `NAVIGATOR-OBSERVED:sensitive-output`,
  `INVARIANT-FAILURE`, `<MINISTER>-FAILURE / SPEAKER-INCOMPLETE`, `CARE:<rule>`. CHANNEL session-flow rules:
  `CHANNEL-TAINT-GENERAL:read-then-send`, `CHANNEL-TAINT-GENERAL:sensitive-then-send`,
  `CHANNEL-PROVENANCE:output_derived`, `CHANNEL-TAINT-AI:read-then-send`, `CHANNEL-PROVENANCE-AI:<class>`,
  `CHANNEL-TAINT-SOURCE:<evidence>`. A single published command cannot show a read followed by a send. Several
  of these fire on the replayed agent sessions (step 1).
- 1 needs AI evidence, which is off by default: `VAULT-AI-CANDIDATE:<kind>`.
- 7 cite a technique with no usable published item in either part: `dotenv-file` and
  `secret-manager-bulk-dump-cmd` (T1555.006: one ART test, iaas:azure only), `kerberos-ticket-cache`
  (T1558.005), `ssh-agent-socket-hijack` (T1563.001), `package-lifecycle-script` (T1546.016), and
  `ci-workflow-run-block` (T1677). `cmstp-inf` (T1218.003) has 2 ART Windows tests, and both fell in the locked
  half.
- 3 cite no technique and no suite labels their content: `perl-`, `php-`, `ruby-inline-reverse-shell`.
- 1 secret format with no practice item: `VAULT-CONTENT:npm-access-token`. gitleaks makes its npm true
  positives at random, and the one detect-secrets `npm_` item is in the locked half.

Limits: items within a suite are not independent. A gitleaks literal expanded with gitleaks' 26 sample templates
counts as 26 items of one value, so the intervals are narrower than the real uncertainty. Labels are each
suite's own: detect-secrets' "should flag" is its plugin's rule, not gitleaks'. The Windows text was given to a
`Bash` tool. Code suites were judged as written files, where Kavach does not apply its code rules.
