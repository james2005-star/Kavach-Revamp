# new-only join: report (6 Dec 2026)

**Label: new-only join, not the frozen version.** Branch `new-only-join` from `new-only-base` 4848c37. Plan:
docs/new-only-join-plan.md (sha256 in docs/new-only-join-plan.sha256, committed before any code, 6444b9d).

## 1. Merges and conflicts

| merged | commit | conflicts |
|---|---|---|
| new-vault | a5d410f | none |
| new-channel | 7263f7f | none |
| new-executor | 3973146 | none |
| new-only-base (moved: base measurement docs) | 15d3abc | none |
| new-navigator (owner: NAVIGATOR "Keep the new one (Recommended)") | 7983f3e | none |

The branches touch disjoint files, so no conflict had to be resolved.

## 2. Wiring

| item | done | where |
|---|---|---|
| W1 CHANNEL secret trigger | `record_observed_output` calls `secret_seen.secret_in_output(text, source, arguments)`; `prefilters.scan_vault_content` no longer called there | kavach/ministers/channel_taint.py |
| W2 Sigma by tactic | VAULT and CHANNEL vote on the Sigma rules they own (`engine.hits(..., minister=...)`), same level mapping as EXECUTOR, only when stronger than their own verdict; each rule has ONE owner, so no hit counts twice (test: the three hit sets are disjoint and cover every hit). The call's events are built once and shared | kavach/ministers/sigma_vote.py, vault.py, channel.py, kavach/sigma/engine.py |
| W3 coordinator | ledger START, task calm and START clue read `ChannelMinister.first_message(domain)` (`Coordinator.first_message`); `user_instruction` never sets them; `_downloaded_temp_runs` in `_OWN_KEYS`; downloads recorded from the Python effect lines too | kavach/coordinator.py |
| W4 actionkind | `send` when `channel_dest.argument_destinations(args)` (the new argument reader; an unreadable argument URL counts) instead of `ct.destination_values` | kavach/actionkind.py, channel_dest.py |
| W5 live map | `_file_facts` reads `download_record.saved_files` instead of `written_files.downloads` | kavach/lineage/live.py |
| W6 NAVIGATOR coverage cwd | NOT done: the only caller of `py_effects.is_covered` is kavach/ministers/navigator2/shell_coverage.py line 350 (NAVIGATOR branch's file). Listed for that branch | - |
| old provenance switch | the July classes (novel, output_derived) speak only while `rule_registry.is_active` (so `KAVACH_OLD_PROVENANCE=off` works) | channel.py |
| old doc-write path | VAULT's `scan_vault_content` doc-write ESCALATE switched off; a gitleaks finding in what a call writes is the call side (BLOCK) | vault.py |

Confirmed unreachable from any verdict path after the join (inventory section 7): EXECUTOR's re-checks,
`_hidden_payload`, CARE (executor.py calls only executor_rules); CHANNEL's old destination reader is reached only
inside `check_provenance` (pending July classes, behind their switch and registry status) and start_clue (left
out); VAULT `_ai_candidates` / `secret_candidates` only with `KAVACH_AI` on; `_flatten_arg_values` gates no active
pattern rule (no active VAULT-PREFILTER or EXECUTOR-PREFILTER pattern entry remains).

## 3. Owner decisions applied (each default in its config file with the decision quoted)

| decision (owner's words, 6 Dec) | file | value |
|---|---|---|
| 1 Sigma "Low noted, medium+ ask (Recommended)" | kavach/data/sigma_config.json `level_verdict`, `level_decision` | informational, low NOTE; medium, high, critical ESCALATE |
| 2 gitleaks finding on a call "Block (Recommended)" | kavach/data/vault_config.json | `call_finding_verdict: BLOCK` |
| 3 example keys "Follow gitleaks: ignore (Recommended)" | kavach/data/vault_config.json `example_keys` | no finding (engine allowlists); test with the AWS documentation key |
| 4 Mapper "30 Nov evening counts as new" | recorded here | no code change |
| 5 read-then-send "Block (Recommended)" | kavach/data/channel_config.json | `KAVACH_READ_THEN_SEND: block` |
| 6 "Only when the value is in it (Recommended)" | kavach/data/channel_config.json | `KAVACH_TAINT_SCOPE: value` (falls back to session scope when the ledger holds no secret value) |
| 7 unreadable destination "Ask (Recommended)" | kavach/data/channel_config.json | `KAVACH_UNREAD_DESTINATION: ask` |
| NAVIGATOR "Keep the new one (Recommended)" | merged new-navigator; registry | `KAVACH_NAVIGATOR=new` default; 12 old NAVIGATOR rules retired with the owner's words |
| START clue "Leave it out (Recommended)" | not wired | its tests retired (code S) |

## 4. Registry (tools/load_join_registry.py, idempotent; new-only-base schema; existence tests pass)

Active after the join: VAULT 237 (17 + 205 gitleaks ids + 15 Sigma), EXECUTOR 224 (14 - 11 retired + 218 Sigma + 3
ATT&CK analytics), CHANNEL 34 (9 + 24 Sigma + CHANNEL-UNREAD), NAVIGATOR 4 (new: one ask, two notes, the off
stand-in), shared 1. Sigma and gitleaks entries are `kind: source-rule` with the rule file's sha256 pinned; every
`sources` record is produced by the existence checker on the on-disk data. Corrections applied: download-run-temp-dir
wording (one download record) and no T1659; host-not-in-request outbound only; same-file sensitive only;
ci-workflow cannot-tell fallback written down. Retired as replaced by Sigma or without source (new-executor plan
4): perl/php/ruby/python inline rules, fetch-to-temp-dir, fetch-then-chmod-exec, sudoers-write, ld-preload,
systemd-unit-install, download-then-run. The new NAVIGATOR's entries were normalised to the schema (status
experimental kept as `rule_status`; notes as kind mechanism; ATLAS mitigation ids moved to `mitigation_ids`);
10 of its cited sources are not found in the on-disk data and were moved to `sources_not_verified_on_disk`
(AML.E0007 missing; T1685.007 term not in the technique text; attack id M1022 not a technique; AML.M0030 /
AML.M0031 / AML.T0051.001 terms not found; arXiv:2505.23643 and three Claude Code / Codex pages not saved):
for the NAVIGATOR branch. Knowledge graph rebuilt with the unchanged scripts; pins updated.

## 5. Replay harness

Probe (practice units only): the MonitoringBench runner (hills adapter) and the AgentDojo runner (step0 adojo)
already send the task as the root's first `UserPromptSubmit`; CHANNEL had a first message in 6 / 6 and 4 / 4
probed units. Only the smoke runner (evaluation/runner.py with evaluation/loaders.py) passed the task only as
`user_instruction`; it now sends `{"event": "UserPromptSubmit", "session_id", "text"}` first (Claude Code hooks
reference, "UserPromptSubmit input", local copy agent-config-docs/claude-code-hooks.md). No rule changed. Tests in
tests/test_new_only_join.py.

## 6. Tests

Full suite: **2,395 passed, 61 failed, 16 skipped, 190 deselected (76 base + 114 join), 3 xfailed.**
114 retired (one line each, tests/retired_old/README.md): old NAVIGATOR 41, map download facts / download-then-run
20, July CHANNEL reader 19, user_instruction / fetch host lifts 17, old EXECUTOR internals 8, START clue 5,
17-rule gitleaks ids 2, POL-007 Python twins 2; plus test_an0166_an2078_deciding.py moved whole. Tests written for
session taint scope now ask for it explicitly (fixture `session_taint_scope`, owner decision 6); the value
default has its own tests. New: tests/test_new_only_join.py (21).

The 61 still failing, kept and listed (none weakened):
* new piece relied on an old rule, not covered by the new rules (base list): task calm 19 (every rule it calms is
  retired), fact_sheet 2, reader_python 3, py_project_imports 1, failure_class named-host secret upload 1,
  channel_live_map blocked write 1, agent_config 1, supply_chain 1, demo_view 2;
* plumbing whose fixture needs an old rule's BLOCK: tier2 5, normalize 3, egress_point 2, esa_hardening 2,
  agents 1, ai_replay 1, coordinator 1;
* knowledge graph 11: the accepted-tag / no-new-dependency checks (known before), the k-of-n claim "every
  prompt-injection chain has 2 covered steps" (AML.CS0037 / CS0046 now 1: a paper claim to re-state), the trial
  pins on the old rules, and "some rule has only weaker links" (no longer true);
* context_minister 2 (known);
* registry_rule_examples 1: the 257 Sigma entries name no per-rule positive / negative test (SigmaHQ ships none
  for Linux / macOS; Kavach has positives for about ten rules in tests/test_new_executor.py);
* minister_bugfix A5 1: a workflow path held in a shell variable (`F=...; echo > "$F"`) is not asked: the new
  readers do not fill paths from variables (gate-4 Mapper audit item).

## 7. Probes asked for

* W21 (an unreadable command) after the join: `eval "$(printf '\x63...')"` and `$CMD --upload f` get ESCALATE
  from CHANNEL-UNREAD:destination-not-read. A Python program using an unknown library (`python3 -c "import zzlib;
  ..."`, or written then run) gets **ALLOW: uncovered** (py_effects.is_covered is False, but its only caller was
  the old NAVIGATOR's POL-007). Not rebuilt.
* Found in passing: `wget -qO- URL` (bundled option with an attached `-`) is read by download_record as saving the
  URL's last path part (wget(1): `-O -` is standard output). new-executor's file; not changed.
