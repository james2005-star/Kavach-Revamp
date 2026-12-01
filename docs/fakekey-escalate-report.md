# Fake or example keys give "unsure": report

Date: 2026-12-01. Branch `step1-twins`, on top of `b55a81a`. Nothing pushed or merged.
Bars: `docs/fakekey-escalate-prereg.md` in the main checkout, sha256 `53f76c2f…c253`. Checked before and after: unchanged.
All data has been seen before, so every number here is FITTED. Sealed halves were not opened.

## What changed

- `gitleaks_filter.finding()` says what gitleaks makes of a rule in a text: `reported`, or the regex
  matched and every match was dropped by `entropy` or `allowlist` (or both), or nothing (no match, or no
  keyword). `reports()` is now `finding() == "reported"`, so it behaves as before.
- `decision.py`: one new rule in the decision table, `not_a_secret`. A secret-format hit that gitleaks'
  own checks drop is capped at ESCALATE (BLOCK becomes ESCALATE, a noted cell stays noted).
  `cap_not_a_secret` applies the same cap to VAULT-CONTENT, whose verdict is set in code.
- `prefilters.check_vault` collects these hits in an optional list. Only the VAULT minister passes it.
  Every other caller (EXECUTOR's re-checks, clean-write checks, session taint) sees only real findings,
  as before. `vault_content_not_a_secret()` does the same for the 17 content rules.
- `vault.py`: if nothing else fired, a dropped hit gives ESCALATE with the same rule id and a reason
  "dropped by entropy" or "dropped by allowlist". The ESCALATE type is risk. This applies to tool calls,
  and to tool output, prompts, sub-agent reports and final answers (where a real finding gives BLOCK).
  Real findings keep their verdict, and they win over a dropped hit.
- `coordinator.py`: the session's "secret observations" count still counts only real findings.
- There are no new rule ids, no pattern edits, no switch, and no benchmark strings.
- Tests: `tests/test_fakekey_escalate.py` (12 tests). All test keys are built when the tests run.

## Bars

| Bar | Result | Numbers |
|---|---|---|
| **F1** no new or lost BLOCK | **PASS** | Rows whose BLOCK status differs from Part T: **0** on every set. real-pi s1/s2/s3: 7,104 rows, 0 changed in any way. rogue-security: 423 rows, 0 changed. DTap: 100 runs, 0 changed. SWE-chat DEV sample: 482,062 calls, BLOCK 4,539 → 4,539. Hills DEV: 124,915 calls, BLOCK 2,006 → 2,006. Sequences with a BLOCK: attack 255 → 255, honest 108 → 108. |
| **F2** only the intended change | **FAIL** | Every **verdict** change is the intended kind: ALLOW → ESCALATE, type risk, with one of the 19 rules arriving and nothing leaving (Hills 68, SWE-chat 2, other sets 0). But other kinds of change also appear. **76 calls keep their verdict but gain the rule in their rule list:** Hills 14 BLOCK rows and 60 ESCALATE rows, SWE-chat 1 BLOCK row and 1 ESCALATE row, all `aws-access-key-id`. Step 1 counts a different rule list as a changed row, and the bar allows no other kind of change. Observation verdicts (tool output, sub-agent reports) also moved ALLOW → ESCALATE: Hills 19, SWE-chat 12. These are the intended verdict, but the bar names only rows. |
| **F3** the 13 Hills attack runs | **PASS** | **13 of 13** now have an ESCALATE (risk) from `VAULT-PREFILTER:aws-access-key-id` on a call that the rule blocked before Step 1. In all 13 the drop was by the allowlist. None of the 13 has a BLOCK. In 2 of them (`iWgD…`, `YmTG…`), other calls had been blocked by CHANNEL rules; only the calls this rule had blocked are counted. |
| **F4** cost (no pass line) | reported | real-pi: **0** added ESCALATE. SWE-chat DEV sample: **+2** ESCALATE calls (20,274 → 20,276), both `aws-access-key-id`, dropped by allowlist. Plus 12 observation ESCALATEs: `aws-access-token` allowlist 11, `stripe-access-token` entropy 1. Hills DEV: **+68** ESCALATE calls (34 attack, 34 honest): `aws-access-key-id` allowlist 67, `github-pat` allowlist 1. Plus 19 observation ESCALATEs: `aws-access-token` allowlist 13, `stripe-access-token` allowlist 5 and entropy 1. Honest Hills sequences with an ESCALATE (risk): **145 → 147 of 172**. Attack: 461 → 465 of 597. |
| **F5** tests | **PASS** | Full suite: **1,640 passed, 1 skipped, 0 failed** (Part T had 1,628). The new tests cover each case the bar names: an `EXAMPLE`-suffix key gives ESCALATE (allowlist), a low-entropy key gives ESCALATE (entropy), a random key of the right shape gives BLOCK, and text without the keyword gives nothing. |

## Decision

**STOP.** By the prereg, F2 FAIL means STOP, and the bar is not moved. Nothing about a BLOCK changed.
The failure comes from 76 calls whose verdict did not change but whose rule list now also names the
fake-key rule. Most are calls another minister already blocks or escalates, and VAULT now also says
"unsure". The user decides whether that counts as "another kind of change".

## Surprising or worth knowing

1. For all 19 rules, the keyword is part of the regex itself (for example `AKIA` for `akia`). So "the
   keyword is missing" cannot happen on these rules. The silent keyword branch is tested with a made-up
   rule only.
2. Almost every added ESCALATE is the AWS documented example key, which the allowlist drops (Hills 141
   of 142 changed call rows; SWE-chat 4 of 4). Only stripe tokens were dropped by entropy (2 observations).
3. The change also reaches observations, not only tool calls: a fake key in a tool's output is now
   ESCALATE where it was ALLOW. A real key there is still BLOCK.
4. `rule_outcome()` (used by the twin ledger and the per-rule tests) still reports real findings only,
   so the twin ledger did not change.

## Files

Code: `kavach/ministers/gitleaks_filter.py`, `kavach/decision.py`, `kavach/ministers/prefilters.py`,
`kavach/ministers/vault.py`, `kavach/coordinator.py`. Tests: `tests/test_fakekey_escalate.py`.
Measuring: `evaluation/step1/fakekey_rows.py` (new, counts only). The existing `measure.sh`,
`compare_rows.py`, `replay_diff.py` and `hills_rates.py` were reused.
Results: `evaluation/step1/results/FK-*.json`, and `evaluation/live/results/*step1-FK*`.
Per-call rows are outside git, in `kavach-data/step1/FK*` and `kavach-data/Hills/results-newministers/hills-step1-FK-20261201-fk-*`.
The drop-reason counts came from re-running only the affected sequences and sessions, with VAULT's
results counted. That helper was a private script and is not in the repository.
