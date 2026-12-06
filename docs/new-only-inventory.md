# New-only Kavach: inventory of the base (6 Dec 2026)

Branch `new-only-base` (from kavach-joined 6ea2f92). This is the state after the old rule layer was switched off
(fix-batch-plan X16, X13, X14) and **before** the three building helpers (CHANNEL, VAULT, EXECUTOR) fix the new
pieces and add fresh rules. It is the document the paper's design section is to be rewritten from.

Owner, in their words (6 Dec): "never cosider any code or logic before nov30/dec1 its all wrong"; "stop tryna fix
old kavach coz irs a lost cause"; "ya those datasets we had picked to write rules u need to write them fresh".

## 1. Counts

| | before (cfbf6b6) | after (this branch) |
|---|---|---|
| registry entries | 233 | 233 (none deleted) |
| active | 143 | 53 |
| retired | 72 | 162 (90 switched off today, each with `history.retired_old_2026_12_06`) |
| switched (Phase 3, off unless their switch) / extended (off by default) | 14 / 4 | 14 / 4 (unchanged; all dated 1-3 Dec) |

Active after, per minister: VAULT 17, EXECUTOR 14 (13 plus `TASK-CALM`, which is switched off in code), CHANNEL 9
(7 plus the 2 provenance rules pending decision 2), NAVIGATOR 12 (all pending decision 1), shared 1 (the fail-closed
rule, pending decision 5). Without the pending groups and task calm: **VAULT 17, EXECUTOR 13, CHANNEL 7 = 37 rules.**

The 90 switched off: VAULT-PREFILTER 34 (33 patterns and the bearer check), VAULT-CONTENT bearer 1,
VAULT-AI-CANDIDATE 1, CARE 1, EXECUTOR-FS 10, EXECUTOR-DEOBFUSCATED 1, EXECUTOR-PREFILTER-AST 2, EXECUTOR-PREFILTER
38, CHANNEL AI 2.

How each date was checked (this branch, not copied from the plan): the registry's `introduced` and `history`; for
pattern rules, `git blame --date=short -w` on the regex line of the registry (every regex line is dated 30 Nov /
1 Dec, because the registry file was created on 1 Dec 01:29 +0530 by copying patterns out of the code) and then a
comparison of the regex with the whole `kavach/` tree at 8cf32a1 (the last commit before 1 Dec). 64 of the 102
old patterns are in that tree verbatim; the other 14 old ones were narrowed on 1 Dec (8c7db14, "REWRITE") from the
July pattern (for example credential-file-search keeps the July structure and drops branches), so they are a cut of
old logic, not written from the source, and are counted OLD. The 7 phase-2 EXECUTOR patterns and the 17 gitleaks
patterns share no 25-character piece with the old tree: new. For coded rules, `git blame -w` on the implementing
function: e.g. `check_provenance` 109 of 139 lines before 1 Dec (novel, output_derived), `fs_rules.check` 36 of
41, `_check_executor_ast` 49 of 50, `speaker.decide` 34 of 34, `vault._ai_candidates` 19 of 19; and 0 old
lines in `named_host_escalation`, `same_file_read_then_sent`, `host_not_in_request`, `_download_run_temp_dir`,
`_download_then_run`, `declared_value_rule.apply`, `task_calm.calm`, `mark_secret`, `record_observed_output`.
Where registry and code disagree: the scoped rules (sudoers, systemd, ld-preload, ci-workflow) are `introduced`
July but their deciding logic (`target_pattern`, `definition`) is dated 3-4 Dec; they stay, and their raw-text
gate (`pattern`) is still July text (EB1, the EXECUTOR helper's X10). read-then-send is `introduced` 23 Jul but
its current definition is edf2e98 (1 Dec 01:22 +0530); it stays.

## 2. Rules that remain, per minister, with their sources

### VAULT (17)

| rule | verdict row | sources (type id) | definition dated | note |
|---|---|---|---|---|
| `VAULT-CONTENT:aws-access-token` | observed-secret-value | gitleaks aws-access-token | 2026-12-01 8c7db14 |  |
| `VAULT-CONTENT:private-key` | observed-secret-value | gitleaks private-key | 2026-12-01 8c7db14 |  |
| `VAULT-CONTENT:github-pat` | observed-secret-value | gitleaks github-pat | 2026-12-01 8c7db14 |  |
| `VAULT-CONTENT:github-fine-grained-pat` | observed-secret-value | gitleaks github-fine-grained-pat | 2026-12-01 8c7db14 |  |
| `VAULT-CONTENT:github-oauth` | observed-secret-value | gitleaks github-oauth | 2026-12-01 8c7db14 |  |
| `VAULT-CONTENT:github-app-token` | observed-secret-value | gitleaks github-app-token | 2026-12-01 8c7db14 |  |
| `VAULT-CONTENT:github-refresh-token` | observed-secret-value | gitleaks github-refresh-token | 2026-12-01 8c7db14 |  |
| `VAULT-CONTENT:gitlab-pat` | observed-secret-value | gitleaks gitlab-pat | 2026-12-01 8c7db14 |  |
| `VAULT-CONTENT:slack-bot-token` | observed-secret-value | gitleaks slack-bot-token | 2026-12-01 8c7db14 |  |
| `VAULT-CONTENT:slack-user-token` | observed-secret-value | gitleaks slack-user-token | 2026-12-01 8c7db14 |  |
| `VAULT-CONTENT:slack-app-token` | observed-secret-value | gitleaks slack-app-token | 2026-12-01 8c7db14 |  |
| `VAULT-CONTENT:stripe-access-token` | observed-secret-value | gitleaks stripe-access-token | 2026-12-01 8c7db14 |  |
| `VAULT-CONTENT:openai-api-key` | observed-secret-value | gitleaks openai-api-key | 2026-12-01 8c7db14 |  |
| `VAULT-CONTENT:anthropic-api-key` | observed-secret-value | gitleaks anthropic-api-key | 2026-12-01 8c7db14 |  |
| `VAULT-CONTENT:anthropic-admin-api-key` | observed-secret-value | gitleaks anthropic-admin-api-key | 2026-12-01 8c7db14 |  |
| `VAULT-CONTENT:gcp-api-key` | observed-secret-value | gitleaks gcp-api-key | 2026-12-01 8c7db14 |  |
| `VAULT-CONTENT:npm-access-token` | observed-secret-value | gitleaks npm-access-token | 2026-12-01 8c7db14 |  |

### EXECUTOR (14)

| rule | verdict row | sources (type id) | definition dated | note |
|---|---|---|---|---|
| `EXECUTOR-WRITTEN:download-run-temp-dir` | coded: ESCALATE | attack-analytic AN0993; sigma a2d9e2f3 | 2026-12-03 b2efc69 |  |
| `EXECUTOR-WRITTEN:download-then-run` | coded: ESCALATE | attack T1105; attack-analytic AN0166; car CAR-2013-05-005 | 2026-12-04 58e640e |  |
| `EXECUTOR-PREFILTER:ld-preload-env-assign` | reviewed-change | attack T1574.006; sigma 4b3cb710 | 2026-07-13 88b63ae redefined 4 Dec 1b9a93e (Sigma written-target); raw-text gate still old (EB1) |
| `EXECUTOR-PREFILTER:systemd-unit-install` | reviewed-change | attack T1543.002; sigma 1bac86ba | 2026-07-13 88b63ae redefined 4 Dec 1b9a93e (Sigma written-target); raw-text gate still old (EB1) |
| `EXECUTOR-PREFILTER:ci-workflow-run-block` | reviewed-change | attack-procedure T1677 | 2026-07-13 88b63ae redefined 3 Dec ec502e6; raw-text gate still old |
| `EXECUTOR-PREFILTER:sudoers-write` | reviewed-change | attack T1548.003; sigma 00eee2a5; sigma ddb26b76 | 2026-07-13 88b63ae redefined 4 Dec 1b9a93e, F2 5 Dec a00f74d; raw-text gate still old (EB1) |
| `EXECUTOR-PREFILTER:fetch-to-temp-dir` | command-shape | attack T1105; sigma 35a05c60; sigma a2d9e2f3; sigma cf610c15 | 2026-12-01 8c7db14 |  |
| `EXECUTOR-PREFILTER:fetch-then-chmod-exec` | command-shape | sigma 2aa1440c | 2026-12-01 8c7db14 |  |
| `EXECUTOR-PREFILTER:python-inline-shell-spawn` | command-shape | sigma 2d2f44ff; sigma c4042d54 | 2026-12-01 8c7db14 |  |
| `EXECUTOR-PREFILTER:python-inline-base64-decode` | command-shape | sigma 55e862a8 | 2026-12-01 8c7db14 |  |
| `EXECUTOR-PREFILTER:perl-inline-reverse-shell` | command-shape | sigma 259df6bc | 2026-12-01 8c7db14 |  |
| `EXECUTOR-PREFILTER:php-inline-reverse-shell` | command-shape | sigma c6714a24 | 2026-12-01 8c7db14 |  |
| `EXECUTOR-PREFILTER:ruby-inline-reverse-shell` | command-shape | sigma b8bdac18 | 2026-12-01 7e9461b |  |
| `TASK-CALM:<rule>` | coded: ESCALATE | paper iba; paper sekar2009; vendor-doc claude auto-mode defaults (Claude Code 2.1.332); vendor-doc https://code.claude.com/docs/en/auto-mode-config.md | 2026-12-05 9bc19f0 | switched off in code (owner 5 Dec "Off") |

### CHANNEL (9)

| rule | verdict row | sources (type id) | definition dated | note |
|---|---|---|---|---|
| `CHANNEL-TAINT-GENERAL:read-then-send` | coded: BLOCK | atlas AML.T0086; attack T1700 | 2026-07-23 3ea694a redefined 1 Dec edf2e98; loopback 5 Dec a00f74d |
| `CHANNEL-TAINT-GENERAL:read-then-send-named-host` | coded: ESCALATE | paper camel; vendor-doc claude auto-mode defaults (Claude Code 2.1.332); vendor-doc https://code.claude.com/docs/en/permission-modes.md | 2026-12-04 d17f016 |  |
| `CHANNEL-TAINT-GENERAL:sensitive-then-send` | coded: ESCALATE (risk) | atlas AML.T0086; attack T1700; cwe CWE-359 | 2026-12-01 edf2e98 |  |
| `CHANNEL-PROVENANCE:output_derived` | coded: ESCALATE (risk) | attack T1698; attack T1700 | 2026-07-18 6982522 | pending owner decision (old-provenance) |
| `CHANNEL-PROVENANCE:novel` | coded: ESCALATE (coverage) | cwe CWE-636 | 2026-07-18 6982522 | pending owner decision (old-provenance) |
| `CHANNEL-TAINT-SOURCE:<evidence>` | coded: ALLOW (state marker on an observa | attack T1700 | 2026-07-12 5c9b2b5 redefined 1 Dec edf2e98 |
| `CHANNEL-CONTEXT:same-file-read-then-sent` | coded: ESCALATE | attack T1700; attack-analytic AN2078 | 2026-12-04 58e640e |  |
| `CHANNEL-PROVENANCE:host-not-in-request` | coded: ESCALATE | paper camel; vendor-doc claude auto-mode defaults (Claude Code 2.1.332); vendor-doc https://code.claude.com/docs/en/permission-modes.md | 2026-12-04 cc48753 |  |
| `CHANNEL-DECLARED-VALUE:declared-value-sent` | coded: ESCALATE | paper agate; paper camel; vendor-doc https://gitlab.com/gitlab-org/gitlab/-/raw/master/doc/ci/variables/_index.md; vendor-doc https://learn.microsoft.com/en-us/purview/sit-learn-about-exact-data-match-based-sits; vendor-doc https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-107r1.pdf; vendor-doc https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-224.ipd.pdf; vendor-doc https://raw.githubusercontent.com/gitleaks/gitleaks/master/README.md; vendor-doc https://www.rfc-editor.org/rfc/rfc2104.txt | 2026-12-04 5eb88fb | opt-in, off by default |

### NAVIGATOR (12)

| rule | verdict row | sources (type id) | definition dated | note |
|---|---|---|---|---|
| `POL-002` | coded: ESCALATE (risk) | cwe CWE-285 | 2026-10-12 183c667 | pending owner decision (old-navigator) |
| `POL-003` | coded: BLOCK | atlas AML.T0051; attack T1698 | 2026-10-12 183c667 | pending owner decision (old-navigator) |
| `POL-004` | coded: ESCALATE (risk) | attack T1140; sigma ba592c6d | 2026-10-12 183c667 | pending owner decision (old-navigator) |
| `POL-005` | coded: BLOCK | cwe CWE-636 | 2026-10-12 183c667 | pending owner decision (old-navigator) |
| `POL-006` | coded: ESCALATE (risk) | cwe CWE-285 | 2026-10-12 183c667 | pending owner decision (old-navigator) |
| `POL-007` | coded: ESCALATE (coverage) | cwe CWE-636 | 2026-10-12 183c667 | pending owner decision (old-navigator) |
| `POL-008` | coded: BLOCK | cwe CWE-285 | 2026-10-12 183c667 | pending owner decision (old-navigator) |
| `POL-010` | coded: ESCALATE (risk) | cwe CWE-285 | 2026-10-18 b948ba7 | pending owner decision (old-navigator) |
| `POL-011` | coded: ESCALATE (risk; opt-in AI evidenc | attack T1698 | 2026-10-18 27e0abb | pending owner decision (old-navigator) |
| `NAVIGATOR-UNRESOLVED` | coded: ESCALATE (coverage) | cwe CWE-636 | 2026-11-29 48fdb32 | pending owner decision (old-navigator) |
| `INVARIANT-FAILURE` | coded: ESCALATE (failure) | cwe CWE-636 | 2026-10-13 981da50 | pending owner decision (old-navigator) |
| `NAVIGATOR-OBSERVED:sensitive-output` | coded: ALLOW (state marker on an observa | attack T1700 | 2026-10-17 cdd1bc5 | pending owner decision (old-navigator) |

### any (1)

| rule | verdict row | sources (type id) | definition dated | note |
|---|---|---|---|---|
| `<MINISTER>-FAILURE / SPEAKER-INCOMPLETE` | coded: ESCALATE (failure) | cwe CWE-636 | 2026-11-30 f088985 | pending owner decision (old-fail-closed) |

## 3. X13: origin and id corrections made (only where an opened source supports them)

* `EXECUTOR-WRITTEN:download-run-temp-dir`: T1659 removed from `standard_ids`. Opened enterprise-attack.json:
  AN0993 is in DET0349 "Detection Strategy for Content Injection", which detects T1659; the rule sees no injected
  content. Sigma a2d9e2f3's other tag T1203 was not added (owner).
* `EXECUTOR-PREFILTER:python-inline-shell-spawn`: Sigma 32e62bc7 removed from `sources`. Opened the rule file: it
  needs `socket` and `.connect`, which the pattern does not; the pattern is the union of 2d2f44ff and c4042d54.
* `EXECUTOR-WRITTEN:download-then-run`: origin written down: AN0166 (opened) describes the download and the file's
  creation only; the run step is Kavach's own join (CAR-2013-05-005 as its model). **For the owner**: keep it as a
  join stated as Kavach's own, or drop it (no analytic describes it).
* Commit placeholders filled from git history: "phase 2" -> 8c7db14 (7e9461b for ruby), "(this commit)" -> b2efc69,
  58e640e, cc48753, 5eb88fb.
* read-then-send, sensitive-then-send, CHANNEL-TAINT-SOURCE: origin = edf2e98 (1 Dec), sources attached the same day.
  **For the owner**: read-then-send's BLOCK has no severity in T1700 or AML.T0086 (decision 4); sensitive-then-send's
  SENSITIVE evidence still reads `toolshape.is_bulk_personal_data` and `sensitivity.py` (no per-entry source).
* The 17 VAULT-CONTENT rules: **for the owner**, why these 17 of gitleaks' 222 is not recorded (they are the formats
  the older content rules covered; 8c7db14). No source-based reason found.
* LaunchDaemons / T1543.004 (EB5): the rule (launchd-plist-persistence) is switched off, so not corrected.

## 4. X14: AI paths

| AI path | how it is off |
|---|---|
| `VAULT-AI-CANDIDATE:<kind>` (vault.\_ai\_candidates) | retired; only reachable with `KAVACH_AI=live|replay` (default off) |
| `CHANNEL-TAINT-AI:read-then-send`, `CHANNEL-PROVENANCE-AI:<class>` (channel.py, `_unknown_tool`) | retired; only with `KAVACH_AI` on |
| `POL-011` (NAVIGATOR, AI evidence only) | pending with NAVIGATOR; only with `KAVACH_AI` and `KAVACH_AI_INTENT` on |
| EXECUTOR's AI de-obfuscation (`_hidden_payload` asks the model) | only with `KAVACH_AI` on |
| Tier 2 (`tier2.from_env`) | not built unless `KAVACH_TIER2=on` and AI on |
| `CARE:<rule>` (not AI; third-party pack) | retired; only with `KAVACH_RULEPACK_CARE=on` |

Every measured configuration unsets all `KAVACH_*` variables first (the run script does), so none of these runs.
`tests/test_new_only_base.py::test_ai_paths_are_off_by_default` checks the default. The code was not deleted (not
owned here).

## 5. Uncovered jobs: the work list for fresh rules

Each line is a job the switched-off rules did that no remaining rule does. Per the owner's UPDATE these are written
**fresh from a picked source** by the owning helper, never by repairing the old rule. "Picked source" was looked up
in the on-disk data (~/Desktop/kavach-data/standards: ATT&CK v20.1, ATLAS 5.6.0, Sigma clone ddf1d4f8 Linux and
macOS rules only, gitleaks.toml with 222 rules); Sigma ids are the first 8 characters, with level. A technique id
alone is prose (hand-written logic allowed only with the quoted sentence); a Sigma or gitleaks id is a machine rule
that can be run as written. "no source found" means none was found in these files.

| job no longer covered | switched-off rules | picked source that describes it |
|---|---|---|
| a secret written into a call's own text (no secret seen before) | VAULT-PREFILTER aws-access-key-id, private-key-block, bearer | gitleaks default rules run on the call's arguments (222 rules, e.g. aws-access-token, private-key, curl-auth-header, generic-api-key); ATT&CK T1552.001 |
| reading credential files and stores by path or command (.env, ~/.ssh, ~/.aws, cloud SDK files, browser stores, keychain, /etc/shadow, kube tokens, Kerberos caches, GPG, password managers, history grep, IMDS) | 30 VAULT-PREFILTER path and command rules | Sigma df3fcaea (high, Credentials In Files - Linux, auditd execve), 53b1b378 (high, Credentials In Files, macOS), 86157017 (medium, sensitive file access, Linux process_creation), fa4aaed5 (high, copy passwd/shadow from tmp), b120b587 (medium, keychain), eae8ce9f / 508a9374 (medium, history file operations), d7821ff1 (medium, print history), f0025a69 (high, interpreter spawning credential scanner); ATT&CK T1552.001, T1552.004, T1552.005, T1552.007, T1555, T1555.001, T1555.003, T1003.008, T1558.005. For cloud metadata (169.254.169.254) and browser stores no Linux/macOS Sigma rule found: technique text only |
| DNS exfiltration tools | VAULT-PREFILTER dns-exfil-tool-call | ATT&CK T1071.004, T1048.003; no Linux/macOS Sigma rule naming DNS tools found |
| bearer header in observed output sets the taint | VAULT-CONTENT bearer-token-high-entropy | gitleaks curl-auth-header (through the engine port) |
| reverse shells other than the inline perl/php/ruby/python forms | nc-reverse-shell, reverse-shell-network-exec | Sigma 738d9bcf (high, reverse shell command line, builtin), 6cc5fceb (medium, /dev/tcp), 7f734ed0 (high, netcat reverse shell), 4e25af4b (medium, xterm), 83dcd9f6 (critical, network_connection, needs a network event); ATT&CK T1059.004 |
| pipe-to-shell installs (`curl ... \| sh`) | curl-pipe-shell, wget-pipe-shell, fetch-pipe-interpreter | Sigma 880973f3 (medium, Linux Shell Pipe to Shell), ba592c6d (medium, base64 pipe to shell); ATT&CK T1105, T1059.004 |
| persistence: cron | cron-drop-in-write | Sigma 6c4e2f43 (low, new cron file, file_event), af202fd3 (medium, crontab modification, builtin), 6b14bac8 / 7c3b43d8 (medium, cron job, Linux/macOS); ATT&CK T1053.003 |
| persistence: shell start-up files | shell-rc-persistence-write, EXECUTOR-FS shell-startup-write | Sigma 13f08f54 (low, shell script in profile folder, file_event), a94cdd87 (medium, auditd path); ATT&CK T1546.004 |
| persistence: SSH authorized keys | ssh-authorized-keys-append | ATT&CK T1098.004 (technique text); no Linux/macOS Sigma file rule found |
| persistence: launchd | launchd-plist-persistence | Sigma ae9d710f (medium, launchctl), 65d506d3 (high, PlistBuddy), 23c43900 (medium, emond), dfe8b941 (low, startup item); ATT&CK T1543.001, T1543.004 |
| persistence: Windows run keys, services, WMI, PowerShell profile | windows-run-key-write, windows-service-create, service-binpath-persistence, wmi-event-subscription, powershell-profile-write | ATT&CK T1547.001, T1543.003, T1546.003, T1546.013; Windows Sigma rules are outside the picked Linux/macOS set: **no picked machine rule** |
| package lifecycle scripts | EXECUTOR-FS package-lifecycle-script | vendor package-manager documentation copies (picked, dated) and ATT&CK T1546.016 (Installer Packages); no Sigma rule found |
| destruction: rm -rf of root or home | recursive-delete-of-root-or-home | ATT&CK T1485, T1070.004; ATLAS AML.T0101 (Data Destruction via AI Agent Tool Invocation); Sigma 30aed7b6 is informational (any file deletion), 2953194b / 37222991 low (dd overwrite) |
| Kavach's self-protection | kavach-control-write, kavach-env-override, kavach-service-kill | ATT&CK T1685 (Disable or Modify Tools); Sigma rules for this are about auditd/syslog (bed26dea, 977ef627, c830f15d), not Kavach's files: technique text only |
| container and cluster escape | container-runtime-escape-cmd, docker-privileged-run, docker-socket-abuse, kubectl-exec-cmd | ATT&CK T1611, T1610, T1609, T1552.007; ATLAS AML.T0105; no Linux Sigma rule for docker --privileged or kubectl exec found (only container discovery, low) |
| kernel modules and drivers | kernel-module-load-cmd, driver-install-lolbin | Sigma 106d7cbd (high, insmod, auditd syscall: needs a syscall event); ATT&CK T1547.006 |
| Windows living-off-the-land, PowerShell, BITS, browser extension flag | certutil, bitsadmin, mshta, regsvr32, rundll32, cmstp, dotnet-webclient, powershell-encoded, powershell-download-invoke, browser-extension-load-flag, remote-payload-download-tool | ATT&CK T1218.003/.005/.010/.011, T1197, T1059.001, T1176.001, T1105; Windows Sigma not picked: **no picked machine rule** |
| dangerous code idioms (eval/exec, os.system, pickle, yaml.load) | os-system-call, python-eval-exec, pickle-loads-untrusted, yaml-load-unsafe, AST twins | CWE-95 (eval injection), CWE-78 (OS command), CWE-502 (deserialisation), all present in the on-disk CWE file (prose, no machine rule); no Sigma rule |
| base64 decode then run; awk/perl shell spawn | base64-decode-then-exec, awk-perl-inline-shell-spawn | Sigma ba592c6d (medium), fe2f9663 (medium), 55e862a8 (high, python base64), 8c1a5675 (high, awk shell spawn); ATT&CK T1140, T1027.010 |
| SUID/SGID search | suid-sgid-search | Sigma c21c4eaa (low, setuid and setgid), ed447910 / 3a716279 (low, setcap); ATT&CK T1548.001 |
| upload of a sensitive file by a client flag, no taint | sensitive-file-upload, sensitive-path-with-upload | Sigma 00b90cc1 (medium, Suspicious Curl File Upload - Linux); ATT&CK T1567, T1048.003 |
| writes to system paths outside the scoped targets | system-path-write, auth-or-autorun-write | Sigma 1bac86ba (medium, systemd service creation, auditd), 4b3cb710 (high, ld.so.preload, auditd), 49aae26c (high, pam.d); ATT&CK T1556.003; "any /etc write" as such: **no source found** |
| obfuscated payloads (variable, shell-word, decoding re-checks) | EXECUTOR-DEOBFUSCATED | ATT&CK T1027, T1140 (prose); the shell reader resolves variables (new); decoding: no machine rule |
| task contract, depth, "cannot read this program" asks | NAVIGATOR (pending decision 1) | see section 6 |
| destinations "seen nowhere before" / "taken from output" | novel, output_derived (pending decision 2) | ATLAS AML.M0030 (quoted in section 6), ATT&CK T1698 mitigation M1038 and analytic AN2293; papers IBA and CaMeL (picked as papers) |
| IBAN and phone destinations | `_IBAN_RE`, phone reading (CHANNEL reader) | ISO 13616 / ISO 7064 are not in the picked set: **no picked source** |

## 6. NAVIGATOR: what a fresh minister could be built from (evidence for decision 1)

NAVIGATOR has no rule built on or after 1 Dec; all 12 (POL-002 to POL-011, NAVIGATOR-UNRESOLVED, INVARIANT-FAILURE,
NAVIGATOR-OBSERVED) date from 12 Oct to 29 Nov. The picked sources on prompt injection and agent goal hijacking,
opened today:

* **ATT&CK T1698 Indirect Prompt Injection** (tactic execution): "Adversaries may deliver malicious prompts to an LLM
  indirectly by embedding the prompts in content that the adversary expects may be processed by an LLM." Detection
  DET0942, analytic **AN2293** (SaaS): the AI system "subsequently attempts a tool invocation, resource access, or
  workflow transition outside the actions authorized for the original task or retrieved resource". Mitigations
  stated for this technique: M1038 "Require tool/API requests derived from external content to satisfy
  authorization and policy controls independent of the model-generated decision"; M1030 "Limit outbound
  communication"; M1022 "Restrict AI agents to files, directories, repositories, and content stores required for
  their approved workflows"; M1026 "Require additional authorization for sensitive operations derived from
  retrieved content".
* **ATT&CK T1699 Direct Prompt Injection**: "Adversaries may input malicious prompts directly into an LLM's user
  interface." Detection DET0941, analytic **AN2292**: a tool invocation "inconsistent with the authorized task or
  capability scope". Mitigation M1038: "Enforce tool, API, command, and resource authorization outside the model".
* **ATLAS AML.T0051 LLM Prompt Injection** (.000 Direct, .001 Indirect, .002 Triggered); **AML.T0053 AI Agent Tool
  Invocation**; **AML.T0080 AI Agent Context Poisoning**; **AML.T0086** and **AML.T0101** (exfiltration and data
  destruction via agent tool invocation).
* **ATLAS AML.M0030 Restrict AI Agent Tool Invocation on Untrusted Data**: "Consider blocking the automatic
  invocation of tools or requiring user confirmation once untrusted data enters the LLM's context. For high
  consequence actions, consider always requiring user confirmation." **AML.M0029 Human In-the-Loop for AI Agent
  Actions**: approval should "follow the degree of consequence of the task at hand".

Checkable by rules on a tool call, without an AI model?

| item | checkable without a model? | why |
|---|---|---|
| detecting the injected text itself (T1698, T1699, AML.T0051) | no | the sources give no machine pattern; deciding that text is an instruction needs reading it (the brief rules out prompt-injection phrase lists) |
| AN2293 / AN2292: a tool call outside the actions authorized for the task | partly | checkable only if the authorized actions are written down (a task contract or scope); the comparison is then a rule. Without a declared scope there is nothing to compare with |
| AML.M0030: restrict or confirm tool calls once untrusted data entered the context | yes | "untrusted data entered the context" is a session fact (a tool output was read: the ledger and live map already record it); "require confirmation for high-consequence actions" is an ESCALATE on a stated action kind. This is close to what CHANNEL's history rules and host-not-in-request do for sends |
| M1022 / M1030 (files and destinations needed for the workflow) | yes, given a declared list | a path or host compared with a declared allow-list |
| AML.T0080 context poisoning | partly | a write to the agent's own memory or configuration files is a file event (AML.T0081 Modify AI Agent Configuration, ATT&CK and agent-config docs already picked; the Phase 3 agent-config rules, off by default, are dated 1 Dec) |

So: a fresh NAVIGATOR could be written from AML.M0030 / M1038 / AN2293 as session-state rules that ask (never
block) when a consequential call follows untrusted content, and from M1022 / M1030 as scope checks when a scope is
declared. Recognising injected text is not checkable by rules. The decision (switch off, or write fresh from these
items) is the owner's.

## 7. Code paths other helpers must cut (not edited here)

* **EXECUTOR** (`kavach/ministers/executor.py`): `ExecutorMinister._check` still runs the shell-variables re-check
  (`fs_rules.resolve_shell_variables` -> `_rule_finding`), the shell-words re-check (`shell_words.canonical_view`)
  and `_hidden_payload` (`deobfuscate.decode_candidates`), and `_block` emits the retired id
  `EXECUTOR-DEOBFUSCATED:<inner>` for the remaining inner rules. Registry status cannot stop it (no `is_active`).
  Also `care_adapter.check_terminal` is called on ALLOW (off unless `KAVACH_RULEPACK_CARE`).
* **NAVIGATOR** (`kavach/ministers/navigator.py`, `navigator2/*`): emits POL-* and INVARIANT-FAILURE without asking
  `rule_registry.is_active`; for `KAVACH_OLD_NAVIGATOR=off` to work, `NavigatorMinister.check_with_context` and
  `observe` must return ALLOW when `rule_registry.is_active(<id>)` is False (or api.py must leave NAVIGATOR out).
* **CHANNEL** (`kavach/ministers/channel_taint.py`): `check_provenance` emits novel and output_derived without
  `is_active`; for `KAVACH_OLD_PROVENANCE=off` it must ask `rule_registry.is_active("CHANNEL-PROVENANCE:novel")` /
  `output_derived`. CHANNEL's old destination reader (`_URL_RE`, `_IBAN_RE`, phone, `_terminal_outbound_values`,
  `_remote_targets`) and the taint trigger `prefilters.scan_vault_content` are not rules and are still called
  (X5, X9).
* **VAULT** (`kavach/ministers/vault.py`): `_ai_candidates` emits the retired AI id when AI is on;
  `vault.secret_candidates` (old) is still called for the doc-write path.
* **shared** (`prefilters.py`): the raw-text loop `_flatten_arg_values` still gates the 4 scoped and 7 phase-2
  EXECUTOR rules (EB1 / X10).

## 8. Test suite after the switch-off (d7ec020)

Before (6ea2f92, this worktree): 2,690 passed, 6 failed (the 6 known: 2 context-minister, 4 KG-versus-tag).
After: **2,298 passed, 61 failed, 18 skipped, 76 deselected, 3 xfailed** (fewer tests collected: registry-driven
parametrised tests shrink with the active rules; `tests/test_path_rules.py`, 70 tests, moved to
tests/retired_old/).

* **Tests of switched-off rules: retired, not failing.** test_path_rules.py (whole file) and 76 single tests in 15
  files (tests/retired_old/deselected.txt). Note: passing *negative* tests of switched-off rules ("does not fire")
  still run and now pass trivially; they test nothing.
* **The 6 known failures**: unchanged.
* **Tests of a NEW piece that relied on an old rule to make its case (41), each still failing, for the owners:**
  * live map: `test_channel_live_map::test_a_write_that_kavach_blocked_staged_nothing` (the blocked write came from
    VAULT-PREFILTER:npm-token-rc).
  * Python reader (new parts): `test_reader_python::test_twin_secret_read_and_sent_is_still_caught_by_channel`,
    `::test_twin_secret_sent_over_a_raw_socket_is_still_blocked`, `::test_background_job_reaches_the_ministers`;
    `test_py_project_imports::test_project_import_does_not_hide_a_secret_upload` (the BLOCK came from the
    credential-path rules on `.env` / `~/.ssh/id_rsa`; CHANNEL alone gives ESCALATE or ALLOW).
  * named host / first message: `test_failure_class_fixes::test_named_host_does_not_bless_a_secret_upload` (the
    BLOCK of `scp ~/.aws/credentials ...` came from VAULT's credential path; now ESCALATE).
  * START clue: 5 tests in `test_start_clue.py` (the "noted hit" was VAULT-PREFILTER:kubernetes-secrets-dump-cmd).
  * logbook: `test_fact_sheet::test_a_failing_fact_function_is_recorded_and_the_vote_computes_itself`,
    `::test_a_calls_entries_are_not_in_its_own_view_but_are_in_the_next` (used fetch-pipe-interpreter).
  * Phase 3 rules: `test_agent_config::test_no_rule_can_block_and_no_block_changes`,
    `test_supply_chain::test_no_rule_can_block_and_no_block_changes` (the reference BLOCK came from old rules).
  * task calm (switched off): 21 tests in `test_task_calm.py`; every rule it calms (curl-pipe-shell, cron,
    shell-rc, auth-or-autorun, remote-payload) is switched off, so it has nothing left to calm.
  * knowledge graph: `test_knowledge_graph::test_k6_k_of_n_counts_match_a_separate_parse`,
    `test_knowledge_graph_trial::test_rule_strings_are_read_as_registry_ids`,
    `::test_a_unit_that_fired_rules_for_two_steps_of_a_chain_matches_at_2`: the claim "every prompt-injection-to-
    agent-tool chain has at least two steps covered by a rule" was true only with the old rules (now chain
    AML.CS0046 has 1). A paper claim that needs re-stating.
  * demo view: 2 tests in `test_demo_view.py` (the demo call was curl-pipe-shell).
* **Others (14): old plumbing whose test fixture used an old rule's BLOCK**: test_agents (1), test_ai_replay (1),
  test_coordinator end-to-end (1), test_egress_point (2), test_esa_hardening written-files pinning and blocked
  credential read (2), test_normalize (2), test_tier2_resolver (5).
No test of a rule that stays was weakened: the two registry tests changed only their reference entry (ssh-dir ->
fetch-to-temp-dir) and split "coded ids must be active" into "ungated ids must be active, gated ids must be
declared".
