"""EXECUTOR: what a call runs or changes on the machine. New-only since 6 Dec 2026 (docs/new-executor-plan.md).

The vote is kavach/ministers/executor_rules.py: the SigmaHQ Linux and macOS rules whose ATT&CK tactic maps to
EXECUTOR, run as written by the Sigma engine on events from the new shell reader (kavach/sigma), the
ci-workflow analytic rule (ATT&CK T1677 / AN1473) and download-run-temp-dir (ATT&CK AN0993) on the one download
record (kavach/download_record.py).

No longer called (logic from before 1 Dec 2026, listed for the switch-off helper): the raw-text pattern loop
`prefilters.check_executor`, the AST checks, `fs_rules.check` (own tokenizer, wrapper list, path sets, upload
rules), the variable / shell-word / decoding re-checks (`deobfuscate`, `shell_words`, EXECUTOR-DEOBFUSCATED),
`agent_config`, `supply_chain`, CARE, AI decoding, and EXECUTOR-WRITTEN:download-then-run (no source, EB5).
"""

from __future__ import annotations

from typing import Optional

from . import executor_rules
from ..ai import AIEvidence
from ..schemas import MinisterResult, ToolCall

DOWNLOAD_RUN_TEMP_DIR = executor_rules.DOWNLOAD_RUN_TEMP_DIR


class ExecutorMinister:
    name = "EXECUTOR"

    def __init__(self, ai: Optional[AIEvidence] = None) -> None:
        # AI evidence is not used by any EXECUTOR verdict (owner rule: no AI model casts a verdict).
        self.ai = ai or AIEvidence("off")

    def facts(self, call: ToolCall, action=None, view=None):
        """EXECUTOR's fact function (kavach/facts.py, level 1): the rule hits of the new-only vote. Pure: reads the
        call and the logbook (the call's reading, its Sigma hits and the download-run fact, all written by the
        coordinator; logbook-v2)."""
        from .. import facts as F
        result = executor_rules.vote(call, view)
        out = []
        if result.verdict != "ALLOW":
            out.append(F.Fact("rule-hit", self.name, {"rule": result.matched_id, "cell": result.verdict}))
        for h in result.diagnostics.get("sigma_hits") or []:
            if h.get("rule") != result.matched_id:
                out.append(F.Fact("noted", self.name, {"rule": h.get("rule"), "cell": h.get("verdict")}))
        return F.FactOutput(facts=out, private=result)

    def check(self, call: ToolCall) -> MinisterResult:
        return self.vote(call, None)

    def vote(self, call: ToolCall, private=None) -> MinisterResult:
        """EXECUTOR's vote. `private` is its own fact function's output for this call; None computes it here."""
        if isinstance(private, MinisterResult):
            return private
        return executor_rules.vote(call)
