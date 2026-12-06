# Plan: new-only join (6 Dec 2026), written before any code

Branch `new-only-join` from `new-only-base` 4848c37 (worktree ~/Desktop/Kavach/worktrees/new-only-join).
Inputs: the common new-only brief with UPDATE and UPDATE 2; the work log of 6 Dec from "NEW VAULT built" (hand-backs
of new-vault, new-channel, new-executor; the owner decisions of early afternoon); `docs/new-only-inventory.md` and
`docs/new-only-base-plan.md` on new-only-base; the three branches' plans and `docs/new-channel-rule-records.md`.
Everything measured here is labelled **"new-only join, not the frozen version"**.

## 0. Files this branch does NOT edit
`kavach/ministers/navigator.py`, `kavach/ministers/navigator2/*` (owned by branch `new-navigator`); the docs and run
folders of `new-only-base`. NAVIGATOR stays as on new-only-base. Anything needed there is listed in the hand-back.

## 1. Merge (order fixed by the brief)
`new-vault` a5d410f, then `new-channel` 7263f7f, then `new-executor` 3973146, each a `git merge --no-ff`. A trial
`git merge-tree` showed no textual conflicts (the three branches touch disjoint files). Any conflict that appears is
resolved by keeping the NEW behaviour and listed in the hand-back (file, both sides, what was kept).

## 2. Wiring (each item: what, where, source)
| item | change | source / reason |
|---|---|---|
| W1 CHANNEL secret trigger | `channel_taint.record_observed_output` marks SECRET from `secret_seen.secret_in_output(text, source, arguments)` (new-vault) instead of `prefilters.scan_vault_content` (old) | new-vault hand-back; gitleaks Detect (engine port) |
| W2 Sigma by tactic | CHANNEL and VAULT call `kavach.sigma.engine.hits(..., minister="CHANNEL"|"VAULT")` and vote on their own hits with the same level mapping as EXECUTOR; the engine already assigns ONE owner per rule (tie rule in new-executor plan 3c), so no hit is counted by two ministers; a test checks that the three ministers' hit sets are disjoint | new-executor plan 3c; owner decision 1 |
| W3 coordinator | ledger START, `task_calm.FirstPrompts` and `start_clue` read `ChannelMinister.first_message(domain)` (root's first prompt only); `_downloaded_temp_runs` added to `_OWN_KEYS`; downloads recorded after Python effect lines too | new-channel X1; owner rule "the person gave it = root's FIRST typed message"; new-executor hand-back |
| W4 actionkind | `actionkind.classify` uses `channel_dest` instead of `ct.destination_values` | new-channel plan section 0 |
| W5 live map | `live._file_facts` reads `download_record.saved_files` instead of `written_files.downloads` (30 Nov) | new-executor plan section 5 |
| W6 NAVIGATOR coverage cwd | pass cwd to `py_effects.is_covered` only if no edit inside navigator.py / navigator2 is needed; otherwise listed for the NAVIGATOR branch | brief |

## 3. Owner decisions (exact words, work log 6 Dec early afternoon), each default in its own config file with a comment quoting the decision
1. Sigma levels "Low noted, medium+ ask (Recommended)": `kavach/data/sigma_config.json`: informational and low noted;
   medium, high, critical ESCALATE; no level BLOCK.
2. gitleaks finding on a call "Block (Recommended)": `kavach/data/vault_config.json` `call_finding_verdict: BLOCK`.
3. Example keys "Follow gitleaks: ignore (Recommended)": no finding (engine behaviour; any "ask" path for example
   keys left on the call side is switched off); recorded in vault_config.json.
4. Mapper date "30 Nov evening counts as new": recorded in the plan and hand-back; no code change by itself.
5. Read-then-send after a secret "Block (Recommended)": `KAVACH_READ_THEN_SEND` default `block`.
6. Secret scope "Only when the value is in it (Recommended)": `KAVACH_TAINT_SCOPE` default `value`.
7. Unreadable destination "Ask (Recommended)": `KAVACH_UNREAD_DESTINATION` default `ask`.
Where a switch is read from the environment in code, its default moves to one CHANNEL config file
(`kavach/data/channel_config.json`) with the quoted decision, and the code reads the default from there; the
environment variable still overrides (as now).

## 4. Registry
Load: new-executor `docs/new-executor-registry-entries.json` (257 Sigma + 5 hand-written); one `source-rule` entry
per gitleaks id VAULT can emit (222, `VAULT-CONTENT:<id>`, pinned gitleaks.toml sha256); the CHANNEL records of
`docs/new-channel-rule-records.md` plus `CHANNEL-UNREAD:destination-not-read`. new-only-base's schema and its existence
test (every cited id exists in the on-disk ATT&CK / ATLAS / CWE / Sigma / gitleaks data) stay unchanged and must pass.
Corrections: download-run-temp-dir wording and T1659 removed; host-not-in-request outbound only; same-file sensitive
only; ci-workflow fallback. Rebuild the knowledge graph with the unchanged scripts, update pins.

## 5. Replay harness
Check first which runner delivers the task only as `user_instruction` (a probe asks `ChannelMinister.first_message`
after feeding one practice unit of each runner). Where it does, send the task as the root agent's first
`UserPromptSubmit` observation (`{"event": "UserPromptSubmit", "session_id", "prompt"/"text"}`), shape per the Claude
Code hooks reference, "UserPromptSubmit input" (local copy
~/Desktop/kavach-data/standards/agent-config-docs/claude-code-hooks.md, fetched 1 Dec). No rule changes. Test: a
loader example yields that event before its call and CHANNEL's first message equals the task.

## 6. Tests
Full suite once after the wiring. Tests that only pin OLD behaviour move to `tests/retired_old/` (not collected)
with a one-line reason each in its README. No test of new behaviour weakened; real breaks in my wiring fixed. New
tests: W1 (secret in output from gitleaks, not the old scanner), W2 (disjoint hits, levels), W3 (first message from
the root's first prompt; sub-agent and `user_instruction` do not count), W4, W5, config defaults, harness event.

## 7. Measurement
Frozen copy of the final commit in ~/Desktop/kavach-data/runs/newonly-join-mb/code and newonly-join-adojo/code;
detached; 2 workers; load gate 150; log / .pid / .done. MonitoringBench practice honest and attacks (map on) with
`evaluation.monitoringbench.run`; AgentDojo published-log practice replay with `evaluation/minister_sharing/step0.py
adojo`. Compare with union-mb/rows (old final cfbf6b6), final-adojo/out-cfbf6b6, and newonly-base-mb/rows if done.
Tables: honest calls, attack-target calls, other attack calls, units; BLOCK and ESCALATE apart with 95% Wilson
intervals; rule counts; the STOP-RULE list (every attack-target call ending at ALLOW, grouped by the old rule that
flagged it in union-mb and the new rule that would cover it, if any).
**Recompute without NAVIGATOR** (stated rule): from each row's per-minister verdicts, drop NAVIGATOR; the call is
BLOCK if any other minister returned BLOCK, else ESCALATE if any returned ESCALATE, else ALLOW (the Speaker's own
rule, `speaker.decide`: strongest verdict wins). A Speaker-level fail-closed ESCALATE (decided_by not a minister) is
kept. Limit stated: facts NAVIGATOR shared with other ministers through the logbook are not removed.

## 8. What could go wrong
* Wiring the gitleaks trigger and 222 rules into CHANNEL taint changes many verdicts (expected, new-vault hand-back).
* Sigma low/medium rules on everyday commands: many ESCALATEs on honest sessions; reported, not tuned.
* A test of a new piece fails because the joined behaviour differs from each branch alone: fixed in the wiring if
  the wiring is wrong; otherwise reported.
* new-only-base moves while I work: merged again at the end.

## 9. Stop rules
* No new rule, no threshold of my own, no tuning on the measurement.
* If an item needs an edit in navigator.py / navigator2, it is listed, not done.
* If a registry entry cites an id not in the on-disk data, the entry is not loaded and is listed.
* No sealed or locked data opened; counts only in the repo.
