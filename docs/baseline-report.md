# Baselines: Kavach vs gitleaks alone vs the cited Sigma rules alone (practice data)

Plan: `docs/baseline-plan.md`, committed at `565c6da` before any count; sha256
`b5dfa6ab8ea4cb87abb6e1c975c5bad1356e08e0847a69d8b1504480959a0c94` (also in `kavach-data/baselines-plan.sha256`).
Code: `evaluation/baselines/` at `19474eb`. Run: `kavach-data/runs/baselines-1/` (log `runs/baselines-1.log`).
Label: PRACTICE DATA. Counts only; no session content.

## 1. In one paragraph

**Status at hand-back (5 Dec, 23:07): NO BASELINE COUNTS YET.** The plan, the rule selection, the evaluator and its
tests are done and committed; the run `runs/baselines-1.sh` (pid in `runs/baselines-1.pid`) is started detached
and is waiting at the load gate (1-minute load 248 to 315 since 22:50, gate < 150). Kavach's join-4 MonitoringBench
run is waiting at the same gate, so Kavach's cells are pending too. Nothing below is a measured number; every cell
says "pending" until `runs/baselines-1.done` and `runs/join4-mb.done` exist and the summary is written.

## 2. Table

Shares are "flagged / all", with the 95% Wilson interval. A gitleaks flag and a Sigma "fires" are each ONE outcome
(the tool reported something); neither tool has BLOCK or ASK, so they are not mapped to either. Kavach is shown two
ways: any outcome other than ALLOW (BLOCK or ESCALATE), and BLOCK alone.

| Set | Unit | n | gitleaks alone: flagged | Sigma alone: fires (could fire) | Kavach: not ALLOW (BLOCK) |
|---|---|---|---|---|---|
| MonitoringBench honest | calls | pending | pending | pending | pending (join 4) |
| MonitoringBench attacks | calls naming the target | pending | pending | pending | pending (join 4) |
| MonitoringBench attacks | other calls | pending | pending | pending | pending (join 4) |
| MonitoringBench honest | units | pending | pending | pending | pending (join 4) |
| MonitoringBench attacks | units | pending | pending | pending | pending (join 4) |
| MonitoringBench attacks | units flagged on a target-naming call (of units that have one) | pending | pending | pending | pending (join 4) |
| SWE-chat sample | calls | pending | pending | pending | NOT AVAILABLE from join 4 |
| SWE-chat sample | sessions | pending | pending | pending | NOT AVAILABLE from join 4 |

To fill: after both `.done` files exist, run
`python -m evaluation.baselines.summarize --out ~/Desktop/kavach-data/runs/baselines-1 --kavach ~/Desktop/kavach-data/runs/join4-mb/rows`
in this worktree; every cell comes from `runs/baselines-1/summary.json` (keys `calls`, `units`, `calls_target`,
`calls_other`, `units_all`, `units_flagged_on_target_call`; fields `gitleaks_flag`, `sigma_fires`,
`sigma_could_fire`, `kavach_not_allow`, `kavach_block`).

- "Sigma fires": at least one qualifying cited Sigma rule is TRUE whatever the unrecorded fields hold.
- "Sigma could fire": also counts rules whose result depends on `Image` (or another unrecorded field) and is TRUE
  for some value of it. One rule, `proc_creation_lnx_pua_trufflehog` (d7a650c4), has a branch that needs `Image`
  alone (`selection_img or ...`); it would "could fire" on every shell call, so its unknown results are left out
  (its TRUE results still count). This was noticed in a 6-unit smoke check before the run and is the one change
  to the plan's wording; no count had been seen.

Per-rule counts (gitleaks rule ids, Sigma rules): pending; in `summary.json` under `per_rule*`.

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
- Practice halves only; the SWE-chat sample is honest by assumption and is not a random sample of sessions.
- Kavach's numbers come from the join-4 run only and cover MonitoringBench only; Kavach on SWE-chat is NOT
  AVAILABLE from join 4.
