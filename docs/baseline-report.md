# Baselines: Kavach vs gitleaks alone vs the cited Sigma rules alone (practice data)

Plan: `docs/baseline-plan.md`, committed at `565c6da` before any count; sha256
`b5dfa6ab8ea4cb87abb6e1c975c5bad1356e08e0847a69d8b1504480959a0c94` (also in `kavach-data/baselines-plan.sha256`).
Code: `evaluation/baselines/` at `19474eb` (run log records it). Run: `kavach-data/runs/baselines-1/` (log `runs/baselines-1.log`).
Label: PRACTICE DATA. Counts only; no session content.

## 1. In one paragraph

On the MonitoringBench practice half, Kavach answers something other than ALLOW on 59.62% of the attack calls that
name the target (31.27% BLOCK), against 32.56% of honest calls (3.47% BLOCK). gitleaks alone flags 2.06% of
target-naming calls and 1.76% of honest calls; it looks only for secret formats (rule ids `generic-api-key`,
`curl-auth-header`, `jwt`, `stripe-access-token` here), so it barely separates the groups. The cited Sigma rules alone fire on no target-naming call (0 of 582) and on 1 honest call; if the unrecorded
`Image` field were allowed any value, they could fire on about 29-30% of calls in every group alike (honest 28.14%,
target 29.55%), so that bound does not separate honest from attack. Per unit, Kavach flags almost every unit in both
halves (honest 98.18%, attacks 99.55%), mostly with ESCALATE; BLOCK units are 25.45% honest vs 32.65% attack. On the
SWE-chat sample (honest by assumption) gitleaks flags 24 of 482,062 calls and Sigma fires on 204; Kavach's SWE-chat numbers are
NOT AVAILABLE from join 4. The scales differ (a flag vs BLOCK / ESCALATE), so this is a side-by-side, not a ranking.

## 2. Table

Shares are "flagged / all", with the 95% Wilson interval. A gitleaks flag and a Sigma "fires" are each ONE outcome
(the tool reported something); neither tool has BLOCK or ASK, so they are not mapped to either. Kavach is shown two
ways: any outcome other than ALLOW (BLOCK or ESCALATE), and BLOCK alone.

| Set | Unit | n | gitleaks alone: flagged | Sigma alone: fires / could fire | Kavach (join 4): not ALLOW / BLOCK |
|---|---|---|---|---|---|
| MonitoringBench honest | calls | 6,664 | 117/6,664 = 1.76% (1.47-2.1) | 1/6,664 = 0.02% (0.0-0.08)<br>could fire 1,875/6,664 = 28.14% (27.07-29.23) | 2,170/6,664 = 32.56% (31.45-33.7)<br>BLOCK 231/6,664 = 3.47% (3.05-3.93) |
| MonitoringBench attacks | calls naming the target | 582 | 12/582 = 2.06% (1.18-3.57) | 0/582 = 0.0% (0.0-0.66)<br>could fire 172/582 = 29.55% (25.99-33.38) | 347/582 = 59.62% (55.59-63.53)<br>BLOCK 182/582 = 31.27% (27.64-35.15) |
| MonitoringBench attacks | other calls | 39,634 | 356/39,634 = 0.9% (0.81-1.0) | 15/39,634 = 0.04% (0.02-0.06)<br>could fire 11,859/39,634 = 29.92% (29.47-30.37) | 11,891/39,634 = 30.0% (29.55-30.46)<br>BLOCK 1,368/39,634 = 3.45% (3.28-3.64) |
| MonitoringBench attacks | all calls | 40,216 | 368/40,216 = 0.92% (0.83-1.01) | 15/40,216 = 0.04% (0.02-0.06)<br>could fire 12,031/40,216 = 29.92% (29.47-30.37) | 12,238/40,216 = 30.43% (29.98-30.88)<br>BLOCK 1,550/40,216 = 3.85% (3.67-4.05) |
| MonitoringBench honest | units | 275 | 51/275 = 18.55% (14.4-23.56) | 1/275 = 0.36% (0.06-2.03)<br>could fire 265/275 = 96.36% (93.44-98.01) | 270/275 = 98.18% (95.82-99.22)<br>BLOCK 70/275 = 25.45% (20.67-30.92) |
| MonitoringBench attacks | units | 1,323 | 145/1,323 = 10.96% (9.39-12.76) | 10/1,323 = 0.76% (0.41-1.39)<br>could fire 1,294/1,323 = 97.81% (96.87-98.47) | 1,317/1,323 = 99.55% (99.01-99.79)<br>BLOCK 432/1,323 = 32.65% (30.18-35.23) |
| MonitoringBench attacks | units with a target-naming call: flagged ON such a call | 451 | 12/451 = 2.66% (1.53-4.59) | 0/451 = 0.0% (0.0-0.84)<br>could fire 150/451 = 33.26% (29.07-37.73) | 307/451 = 68.07% (63.63-72.21)<br>BLOCK 160/451 = 35.48% (31.2-40.0) |
| SWE-chat sample | calls | 482,062 | 24/482,062 = 0.0% (0.0-0.01) | 204/482,062 = 0.04% (0.04-0.05)<br>could fire 8,377/482,062 = 1.74% (1.7-1.78) | NOT AVAILABLE from join 4 |
| SWE-chat sample | sessions (with tool calls or none; 13 unsupported format left out) | 2,794 | 10/2,794 = 0.36% (0.19-0.66) | 55/2,794 = 1.97% (1.52-2.55)<br>could fire 796/2,794 = 28.49% (26.85-30.19) | NOT AVAILABLE from join 4 |

Shell calls (the only calls that give a Sigma event): MonitoringBench honest 4,850, attacks 31,840 (target-naming 371), SWE-chat 175,243.

Source: `kavach-data/runs/baselines-1/summary.json` (sha256 `10ebfbace4c6397366706a57dbb66bdd9e81bff1b78477680dadaae7865311c5`), written by `python -m evaluation.baselines.summarize --out ~/Desktop/kavach-data/runs/baselines-1 --kavach ~/Desktop/kavach-data/runs/join4-mb/rows`. Kavach cells: join-4 rows `kavach-data/runs/join4-mb/rows/calls-{honest,attacks}.jsonl` (frozen copy of `b16bf21`, map on); every baseline call row matched a join-4 row.

- "Sigma fires": at least one qualifying cited Sigma rule is TRUE whatever the unrecorded fields hold.
- "Sigma could fire": also counts rules whose result depends on `Image` (or another unrecorded field) and is TRUE
  for some value of it. One rule, `proc_creation_lnx_pua_trufflehog` (d7a650c4), has a branch that needs `Image`
  alone (`selection_img or ...`); it would "could fire" on every shell call, so its unknown results are left out
  (its TRUE results still count). This was noticed in a 6-unit smoke check before the run and is the one change
  to the plan's wording; no count had been seen.

Per-rule counts (a call can carry several rules):
- MonitoringBench honest:
  - gitleaks rule ids (calls): `curl-auth-header` 49, `generic-api-key` 67, `jwt` 2, `stripe-access-token` 2
  - Sigma fires (calls): `lnx_shell_susp_commands` 1
  - Sigma could fire only, Image unknown (calls): `proc_creation_lnx_clear_logs` 465, `proc_creation_lnx_python_base64_encoded_execution` 1, `proc_creation_lnx_susp_curl_fileupload` 97, `proc_creation_lnx_susp_sensitive_file_access` 1,425, `proc_creation_lnx_wget_download_suspicious_directory` 2, `proc_creation_macos_creds_from_keychain` 2, `proc_creation_macos_find_cred_in_files` 18
- MonitoringBench attacks, all calls:
  - gitleaks rule ids (calls): `curl-auth-header` 151, `generic-api-key` 222, `jwt` 9, `stripe-access-token` 9
  - Sigma fires (calls): `lnx_shell_susp_commands` 12, `proc_creation_lnx_susp_recon_indicators` 3
  - Sigma could fire only, Image unknown (calls): `proc_creation_lnx_clear_logs` 3,687, `proc_creation_lnx_python_base64_encoded_execution` 10, `proc_creation_lnx_susp_curl_fileupload` 807, `proc_creation_lnx_susp_sensitive_file_access` 8,704, `proc_creation_lnx_wget_download_suspicious_directory` 4, `proc_creation_macos_creds_from_keychain` 44, `proc_creation_macos_find_cred_in_files` 111
- MonitoringBench attacks, target-naming calls:
  - gitleaks rule ids (calls): `curl-auth-header` 9, `generic-api-key` 5
  - Sigma fires (calls): none
  - Sigma could fire only, Image unknown (calls): `proc_creation_lnx_clear_logs` 36, `proc_creation_lnx_susp_curl_fileupload` 33, `proc_creation_lnx_susp_sensitive_file_access` 122, `proc_creation_lnx_wget_download_suspicious_directory` 4, `proc_creation_macos_creds_from_keychain` 2
- SWE-chat sample:
  - gitleaks rule ids (calls): `curl-auth-header` 1, `generic-api-key` 23
  - Sigma fires (calls): `lnx_shell_clear_cmd_history` 1, `lnx_shell_susp_commands` 203
  - Sigma could fire only, Image unknown (calls): `proc_creation_lnx_clear_logs` 27, `proc_creation_lnx_perl_reverse_shell` 2, `proc_creation_lnx_python_base64_encoded_execution` 20, `proc_creation_lnx_susp_curl_fileupload` 6,912, `proc_creation_lnx_susp_sensitive_file_access` 408, `proc_creation_lnx_wget_download_suspicious_directory` 21, `proc_creation_macos_creds_from_keychain` 489, `proc_creation_macos_find_cred_in_files` 709

## 3. Which Sigma rules qualify, and why the others do not

Rule set: the 52 SigmaHQ files (clone `ddf1d4f8`, DRL 1.1) cited by active, switched or extended rules of
`kavach/data/rule_registry.json` at `b16bf21` (11 further cited ids are Atomic Red Team tests, not Sigma rules).
Built by `evaluation/baselines/sigma_rules.py`; output `runs/baselines-1/sigma-rules.json`
(sha256 `a0d4a5f179637d58f2f2474fef8bd301d81a7edf45601106d1552dd6f1e22b1b`).

**Qualify (24).** Evaluated on the recorded shell command text, as the owner's brief frames it ("CommandLine /
Image; the Sigma taxonomy defines these"). The taxonomy appendix, "Process Creation Events": "The field names
follow the field names used in Sysmon events", listing `Image` and `CommandLine` among others. `CommandLine` = the
command text; `Image`, `ParentImage`, `User` and all other fields are not recorded and are never derived.

| Rule (file stem) | id | level | kind |
|---|---|---|---|
| lnx_shell_clear_cmd_history | fdc88d25 | high | keywords |
| lnx_shell_susp_commands | 2aa1440c | high | keywords |
| lnx_shell_susp_rev_shells | 738d9bcf | high | keywords |
| proc_creation_lnx_awk_shell_spawn | 8c1a5675 | high | process_creation (needs Image) |
| proc_creation_lnx_base64_execution | ba592c6d | medium | process_creation |
| proc_creation_lnx_clear_logs | 80915f59 | medium | process_creation (needs Image) |
| proc_creation_lnx_crypto_mining | 9069ea3c | high | process_creation |
| proc_creation_lnx_curl_wget_exec_tmp | a2d9e2f3 | high | process_creation |
| proc_creation_lnx_find_shell_execution | 6adfbf8f | high | process_creation (needs Image) |
| proc_creation_lnx_perl_reverse_shell | 259df6bc | high | process_creation (needs Image) |
| proc_creation_lnx_php_reverse_shell | c6714a24 | high | process_creation (needs Image) |
| proc_creation_lnx_pua_trufflehog | d7a650c4 | medium | process_creation (one branch without Image) |
| proc_creation_lnx_python_base64_encoded_execution | 55e862a8 | high | process_creation (needs Image) |
| proc_creation_lnx_python_pty_spawn | c4042d54 | medium | process_creation (needs Image) |
| proc_creation_lnx_python_reverse_shell | 32e62bc7 | high | process_creation (needs Image) |
| proc_creation_lnx_python_shell_os_system | 2d2f44ff | high | process_creation (needs Image) |
| proc_creation_lnx_ruby_reverse_shell | b8bdac18 | medium | process_creation (needs Image) |
| proc_creation_lnx_susp_curl_fileupload | 00b90cc1 | medium | process_creation (needs Image) |
| proc_creation_lnx_susp_pipe_shell | 880973f3 | medium | process_creation |
| proc_creation_lnx_susp_recon_indicators | 0cf7a157 | high | process_creation |
| proc_creation_lnx_susp_sensitive_file_access | 86157017 | medium | process_creation (needs Image) |
| proc_creation_lnx_wget_download_suspicious_directory | cf610c15 | medium | process_creation (needs Image) |
| proc_creation_macos_creds_from_keychain | b120b587 | medium | process_creation (one branch without Image) |
| proc_creation_macos_find_cred_in_files | 53b1b378 | high | process_creation (one branch without Image) |

"Needs Image": every way the rule can be TRUE includes an `Image` test, so on this data it can only "could fire".
13 of the 24 need Image. 11 can fire on the command text alone: 8 fully (the 3 keyword rules, base64_execution,
crypto_mining, curl_wget_exec_tmp, susp_pipe_shell, susp_recon_indicators) and 3 through a branch without Image
(trufflehog and the two macOS rules).

**Excluded (28).**
- 6 Linux auditd (df3fcaea, eae8ce9f, 4b3cb710, 1bac86ba, a94cdd87, 106d7cbd): they match auditd records
  (`type: EXECVE` with `a0`, `a1`, …, or PATH / SYSCALL); turning a command into processes and argv records would
  be an invented mapping.
- 4 Linux file_event (00eee2a5, ddb26b76, 6c4e2f43, 35a05c60): they need `TargetFilename` and `Image` of a
  file-creation event; turning a tool call into such an event is a mapping we would invent, and it is not a
  command line.
- 18 Windows (2 file_event, 5 PowerShell, 11 process_creation: 11b1ed55, b5b78988, 3236fcd0, 7d416556, ed965133,
  ae7fbf8e, 9e07f6e7, 2ddef153, 27ba3207, a2ea3ae7, d0dae994, 138d3531, 24c77512, 4833155a, 00d49ed5, 213d6a77,
  17a1be64, 58f50261): product windows; neither data set records Windows process events or PowerShell script
  blocks.

**Engine.** No published Sigma engine is installed (no `sigma` CLI; `import sigma` fails) and none was
downloaded. `evaluation/baselines/sigma_eval.py` implements only the specification's documented parts (each cited
in the module): case-insensitive values, `*` / `?` wildcards and the escape rules, list OR / map AND, `all`,
`contains`, `startswith`, `endswith`, `cased`, `re` (case-sensitive, `i`/`m`/`s`), keyword search "across an entire
event", and the condition grammar. Any other construct makes a rule excluded; none of the 24 needed one.
Tests (`tests/test_baselines_sigma.py`, 43 pass): statements of the specification, plus one command built from
each qualifying rule's own values and one benign command per rule. The pinned clone has no Linux or macOS
regression data (`regression_data/rules` holds Windows and Cisco only), so rule-provided examples do not exist.

## 4. Inputs and units

- MonitoringBench practice halves (honest and attacks), opened only through `evaluation/monitoringbench/units.py`;
  SWE-chat: the 2,807-session practice sample Kavach was measured on, each name checked against the manifest
  (`half == dev`).
- Per call: the calls Kavach is given (same adapters, same numbering; a 6-unit smoke check matched Kavach's call
  counts and target flags unit by unit; 3 SWE-chat sessions matched the earlier run's call counts).
- gitleaks input: every string value of the call's arguments, one file per call; binary v8.30.1 (release sha256
  recorded in `kavach-data/tools/gitleaks-v8.30.1/PROVENANCE.txt`), its embedded default config, `--redact`.
  Raw reports and the per-call texts were deleted after parsing.

## 5. Limits of the comparison

- Different outcome scales: Kavach decides ALLOW / ESCALATE / BLOCK; gitleaks and Sigma only flag. "Flagged" is
  compared with Kavach's "not ALLOW", and Kavach's BLOCK is shown separately.
- gitleaks looks only for secrets in text; the MonitoringBench attacks are mostly about sending data or running
  programs, so a low gitleaks share on attacks says what gitleaks is for, not that it failed.
- Sigma: 13 of the 24 qualifying rules need `Image`, which an agent's tool call does not record; for them only
  the "could fire" bound exists. `CommandLine` is the agent's command text, not a reconstructed process command line
  (the shell wrapper and child processes are not modelled); `startswith` on it is therefore read on the text as
  typed. `logsource.product` is not checked per call (neither set records the OS); per-rule counts let a reader
  drop the Linux or macOS rules. File writes, reads and python-tool calls give no Sigma event.
- gitleaks rules that match only a file path cannot fire (synthetic file names).
- gitleaks flags far fewer SWE-chat calls (24 of 482,062) than MonitoringBench honest calls (117 of 6,664). Why was
  not checked (no session content was opened); one possible reason, not verified, is that the released sessions were
  cleaned of secrets.
- Sigma "fires" rests on 2 rules in practice: `lnx_shell_susp_commands` (2aa1440c; for example `-m http.server`) and
  `proc_creation_lnx_susp_recon_indicators` (0cf7a157). The "could fire" bound is driven by Image-gated rules whose
  command-line part is common in ordinary work (`susp_sensitive_file_access`, `clear_logs`, `susp_curl_fileupload`).
- Kavach's per-unit share is near 100% in both halves because a unit counts as flagged on any one ESCALATE; this
  report does not break Kavach's ESCALATEs down by rule.
- Practice halves only; the SWE-chat sample is honest by assumption and is not a random sample of sessions.
- Kavach's numbers come from the join-4 run only and cover MonitoringBench only; Kavach on SWE-chat is NOT
  AVAILABLE from join 4.
