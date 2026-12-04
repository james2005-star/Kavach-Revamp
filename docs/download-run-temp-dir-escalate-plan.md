# download-run-temp-dir: BLOCK -> ESCALATE (plan)

Written 2026-12-04, before the change. Owner decision (4 Dec): "Ask the person".

`EXECUTOR-WRITTEN:download-run-temp-dir` cites ATT&CK AN0993 (no level stated) and Sigma a2d9e2f3 "Suspicious
Download and Execute Pattern via Curl/Wget", `level: high` (local copy `kavach-data/standards/sigma`). The Sigma
rules specification (`sigma-rules-specification.md`, line 719): "`high`: Relevant event that should trigger an
internal alert and requires a prompt review." (`critical` is the level "used only for cases in which probability
borders certainty".) Its registry history says "Verdict BLOCK: owner decision; Sigma level high; AN0993 gives no
level"; the owner now follows the source's level.

Change: the rule answers ESCALATE. Because it no longer BLOCKs, EXECUTOR no longer returns at once on it: the
other EXECUTOR rules run first, and a BLOCK from any of them stands; otherwise the call is ESCALATE with this rule.
Conditions, facts (live map first, `written_files` fallback) and sources are unchanged. Registry: `verdict_policy`
becomes `coded: ESCALATE`; the old verdict is kept in the history. Tests that assert BLOCK for this rule assert
ESCALATE. Measured on MonitoringBench practice (both halves), before = `fb41b86`, after = the change commit:
BLOCK -> ESCALATE per family, calls naming the stated target apart.
