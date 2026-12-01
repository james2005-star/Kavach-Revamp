# Fake or example keys give "unsure": clearer mark F2, version 2 (2026-12-01)

## Honest note on timing
The first set of marks (`docs/fakekey-escalate-prereg.md`, sha256 `53f76c2f…c253`) was written before
the change. On it the change got **STOP: F2 FAIL**, and that result stays on record and is not
changed. This file is written **after** those results were seen, at the user's decision (chat,
2026-12-01: "New clearer mark, re-measure"). A result on this file is therefore a second look with a
revised mark, and must always be reported together with the original F2 FAIL.

## Why F2 is revised
F2 said every changed row must go ALLOW -> ESCALATE. It did not say what happens when a call that is
already BLOCK or ESCALATE for another reason also contains a fake key. In that case the verdict stays
the same and the fake-key rule is added to the list of reasons. The first F2 counted that as a
forbidden change.

## F2 version 2
The code measured is commit `6a1befe` on `step1-twins`, unchanged. Baseline: Step 1 Part T.

Every changed row must be exactly one of these kinds:
- **(a)** verdict ALLOW -> ESCALATE, type risk, and the only rule that arrives is one of the 19
  secret-format rules; no rule leaves.
- **(b)** verdict unchanged, escalation type unchanged, the only rule that arrives is one of the 19
  secret-format rules, and no rule leaves.

**PASS** only if no changed row is of any other kind, on real-pi, rogue-security, DTap, the SWE-chat
DEV sample and Hills DEV. Observation verdicts (tool output, prompts) may move ALLOW -> ESCALATE from
the same rules and are reported.

F1, F3, F4 and F5 are unchanged and keep their first results.

## Decision
- **GO** if F2 version 2 passes (with F1, F3 and F5 already passing).
- **STOP** otherwise.
