"""
NAVIGATOR: intent and trajectory security backed by Invariant Guardrails.

The runtime uses Invariant's local deterministic policy interpreter over the
current tool call and append-ordered session history. It does not load BGE,
ChromaDB, remote detectors, or an LLM.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from . import observed_source
from .. import start_clue
from ..ai import AIEvidence
from .navigator2 import Navigator2
from ..schemas import MinisterResult, Observation, ToolCall


CHANNEL_DESTINATIONS_SWITCH = "KAVACH_NAVIGATOR_CHANNEL_DESTINATIONS"


class NavigatorMinister:
    name = "NAVIGATOR"

    def __init__(self, navigator: Optional[Navigator2] = None, ai: Optional[AIEvidence] = None) -> None:
        if navigator is None and ai is not None and ai.enabled:
            from ..ai.intent import AIIntentChecker
            from ..ai.reasoner import AIReasonerProvider
            navigator = Navigator2(reasoner_provider=AIReasonerProvider(ai),
                                   reasoner_timeout_seconds=ai.timeout + 1.0,
                                   intent_checker=AIIntentChecker(ai) if ai.intent_checks else None)
        self.navigator2 = navigator or Navigator2()
        # A5 fix (docs/minister-evidence-sharing.md section 10.3; switch KAVACH_NAVIGATOR_CHANNEL_DESTINATIONS, off by
        # default, read once here): the destinations of NAVIGATOR's event are CHANNEL's `destination` facts for the
        # call (one reading for all) instead of its own regex. Needs the fact sheet; without it nothing changes.
        import os
        self.reads_fact_sheet = os.environ.get(CHANNEL_DESTINATIONS_SWITCH, "off").strip().lower() in ("1", "true", "yes", "on")

    def start_session(self, session_id: str, *, goal: str, **contract_fields: Any):
        """Seed a trusted contract from the trusted orchestrator before tool execution."""
        return self.navigator2.contract_store.start_session(
            session_id, goal=goal, **contract_fields
        )

    def facts(self, call: ToolCall, action=None, view=None):
        """NAVIGATOR's fact function (kavach/facts.py, level 1). Pure: reads the call only. Its destinations (its own
        heuristic, `navigator2/evidence.extract_destinations`) and the artifacts it reads as read and written. Kept so
        the open bug A5 (POL-001's destinations can disagree with CHANNEL's) can be counted; the vote is unchanged."""
        from .. import facts as F
        from .navigator2 import evidence as nav_evidence
        from .navigator2.core import _extract_artifacts
        reads, writes = _extract_artifacts(call)
        out = [F.Fact("destination", self.name, {"value": d}) for d in nav_evidence.extract_destinations(call)]
        out += [F.Fact("artifact-read", self.name, {"path": p}) for p in reads]
        out += [F.Fact("artifact-written", self.name, {"path": p}) for p in writes]
        return F.FactOutput(facts=out, private=None)

    def check(self, call: ToolCall) -> MinisterResult:
        return self.check_with_context(call, {})

    def observe(self, obs: Observation, prior_results: Dict[str, MinisterResult]) -> Optional[MinisterResult]:
        """Record content VAULT found secret material in (a tool's output, a
        sub-agent's report, the final answer), so POL-009 sees it as a prior
        sensitive read. Other observations add nothing to the ledger: every
        extra event lengthens the history Invariant evaluates."""
        if obs.event == "UserPromptSubmit":
            # The prompt is the trusted user boundary: seed the task contract
            # from it, exactly as check() does from context.user_instruction.
            # A prompt VAULT blocked never reaches the model, so it is skipped.
            vault = prior_results.get("VAULT")
            existing = self.navigator2.contract_store.get(obs.session_id)
            if obs.text.strip() and (vault is None or vault.verdict != "BLOCK") and (
                    existing is None or existing.version < 1):
                self.navigator2.contract_store.start_session(obs.session_id, goal=obs.text.strip())
            return None
        source = observed_source(obs)
        vault = prior_results.get("VAULT")
        if source is None or vault is None or vault.verdict != "BLOCK":
            return None
        event = self.navigator2.record_sensitive_output(obs.session_id, source)
        return MinisterResult(
            minister=self.name,
            verdict="ALLOW",
            reason="NAVIGATOR recorded sensitive content for cross-call policy POL-009",
            matched_id="NAVIGATOR-OBSERVED:sensitive-output",
            diagnostics={"engine": "invariant-localpolicy", "event_id": event.event_id},
        )

    def merge_domain(self, old: str, new: str) -> None:
        """A late parent link moved domain `old` into `new`: `old`'s event ledger (risk state: what was
        read, with its labels) joins `new`'s. The task contract is trust state and is not merged."""
        self.navigator2.ledger.merge_into(old, new)

    def summary(self, session_id: str) -> Dict[str, Any]:
        # SECRET only: PRIVATE is also derived from another minister merely
        # escalating a call, which is too weak to tell an agent its session
        # holds sensitive data. POL-009 itself still uses both labels.
        events = self.navigator2.ledger.all_events(session_id)
        return {"holds_sensitive_data": any(
            e.confidentiality.value == "secret" and e.artifacts_read for e in events)}

    def check_with_context(
        self, call: ToolCall, prior_results: Dict[str, MinisterResult], sheet=None
    ) -> MinisterResult:
        """Reuse earlier ministers' actual results without rerunning them. With the A5 switch on and a fact sheet,
        the event's destinations are CHANNEL's destination facts (level 1 facts read at level 2)."""
        try:
            self._seed_trusted_instruction_if_needed(call)
            override = None
            if self.reads_fact_sheet and sheet is not None:
                override = [dict(f.value).get("value") for f in sheet.get("destination", "CHANNEL")]
            assessment = self.navigator2.check(call, legacy_results=prior_results, destinations_override=override)
        except Exception as exc:
            # Never echo raw arguments, destinations, secret values, or exception messages.
            return MinisterResult(
                minister=self.name,
                verdict="ESCALATE",
                reason="NAVIGATOR local policy evaluation failed; failing closed",
                matched_id="INVARIANT-FAILURE",
                diagnostics={
                    "engine": "invariant-localpolicy",
                    "failed": True,
                    "failure_type": type(exc).__name__,
                },
            )

        mapping = {"block": "BLOCK", "escalate": "ESCALATE", "allow": "ALLOW"}
        verdict = mapping.get(assessment.disposition, "ESCALATE")
        matches = [
            decision for decision in assessment.policy_decisions
            if (verdict == "BLOCK" and decision.verdict == "block")
            or (verdict == "ESCALATE" and decision.verdict == "escalate")
        ]
        matched_id = matches[0].policy_id if matches else None
        if matched_id is None and verdict == "ESCALATE":
            # No policy fired, but the trajectory reasoner could not confirm the
            # action against the task contract (typically: no trusted task
            # statement yet). An abstention, named so it can be attributed.
            matched_id = "NAVIGATOR-UNRESOLVED"
        if verdict == "BLOCK":
            reason = "NAVIGATOR blocked by deterministic Invariant policy"
        elif verdict == "ESCALATE":
            reason = "NAVIGATOR requires review because policy or evidence is unresolved"
        else:
            reason = "NAVIGATOR found no applicable policy violation in available evidence"

        result = MinisterResult(
            minister=self.name,
            verdict=verdict,
            reason=reason,
            matched_id=matched_id,
            confidence=None,
            diagnostics={
                "engine": "invariant-localpolicy",
                "policy_version": assessment.policy_version,
                "policy_ids": [decision.policy_id for decision in assessment.policy_decisions],
                "reasoner_invoked": assessment.reasoner_invoked,
                "reasoner_timed_out": assessment.reasoner_timed_out,
                "reasoner_rejected": assessment.reasoner_rejected,
                "evidence_coverage": {
                    "full": sum(1 for finding in assessment.evidence if finding.coverage == "full"),
                    "partial": sum(1 for finding in assessment.evidence if finding.coverage == "partial"),
                    "indeterminate": sum(1 for finding in assessment.evidence if finding.coverage == "indeterminate"),
                },
            },
        )
        clue = (call.context or {}).get(start_clue.CONTEXT_KEY)
        if clue is not None:
            # START-node clue (owner decision 5 Dec 2026, option A; docs/start-node-clue-design.md section 8.1):
            # set only by the coordinator while KAVACH_MINISTER_STARTCLUE is on. ALLOW -> ESCALATE only with
            # another hint on this call; never BLOCK, never lowers.
            result = start_clue.escalation(result, clue, prior_results)
        return result

    def _seed_trusted_instruction_if_needed(self, call: ToolCall) -> None:
        """Seed only from a separately trusted instruction, never from tool output.

        The host must guarantee context.user_instruction originated at a trusted
        user/orchestrator boundary. The current HTTP API does not authenticate
        this field, so deployments must enforce that boundary themselves.
        """
        context = call.context or {}
        instruction = context.get("user_instruction")
        tool_output = context.get("tool_output")
        if not isinstance(instruction, str) or not instruction.strip():
            return
        if isinstance(tool_output, str) and tool_output.strip():
            return
        existing = self.navigator2.contract_store.get(call.session_id)
        if existing is not None and existing.version >= 1:
            return
        self.navigator2.contract_store.start_session(
            call.session_id,
            goal=instruction.strip(),
        )
