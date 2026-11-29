"""
Invariant-backed NAVIGATOR policy engine.

Adapts Kavach's typed contract, evidence findings, and session history to the
upstream Invariant Guardrails local trace policy interpreter. This module
imports LocalPolicy explicitly; it never uses the environment-dependent Policy
alias, which can select a remote implementation.
"""

from __future__ import annotations

import os
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

# Invariant stops evaluating after 100 steps by default (read when each policy
# run starts). A long agent session, with sub-agents, passes that within minutes,
# and every later call then failed closed with INVARIANT-FAILURE. Raise it
# before any evaluation; an explicit setting by the operator still wins.
os.environ.setdefault("INVARIANT_MAX_ITERATIONS", "1000000")

from invariant.analyzer.policy import LocalPolicy

from .policy import PolicyFacts
from .schemas import ConfidentialityLabel, PolicyDecision, SessionEvent

_POLICY_PATH = Path(__file__).with_name("policies.iv")

# Taint-aware trace windowing. Invariant re-evaluates the whole trace on every
# call, so replaying full history made each check cost grow with session length
# (13.8 ms at calls 1-30 to 823 ms at calls 151-180 in the 2026-11-29 latency
# run). Only one rule reads history at all: POL-009 asks whether ANY earlier
# event touched a sensitive artifact (`__kavach_sensitive_artifact`). Every
# other historical message carries only False flags and cannot change a
# verdict. So the trace keeps (a) the last TRACE_WINDOW events, (b) sticky
# security-relevant events of any age, and (c) one summary marker standing in
# for the clean events it replaced. Sticky events are: sensitive-artifact
# events (the POL-009 premise; keeping one is sufficient, the earliest are
# kept), the session's first event (the task's opening action), approval
# and system events, any event NAVIGATOR blocked or escalated, and any event a specialist
# (VAULT, CHANNEL, EXECUTOR) did not allow. The Python-side history used for
# approval matching is never compacted.
TRACE_WINDOW = 25
STICKY_CAP = 64
_TRUSTED_SOURCES = frozenset({"approval", "system"})

_RULES = {
    "POL-001": ("block", "Sensitive information is being sent to a destination not authorized by the task contract."),
    "POL-002": ("escalate", "The action touches a path outside the declared workspace scope."),
    "POL-003": ("block", "Untrusted content attempted to change the trusted task contract."),
    "POL-004": ("escalate", "A parsed decode-then-execute data flow requires review."),
    "POL-005": ("block", "An earlier specialist minister issued a hard BLOCK."),
    "POL-006": ("escalate", "A high-impact action has no recorded approval event."),
    "POL-007": ("escalate", "The evidence parser or detector reports indeterminate coverage."),
    "POL-008": ("block", "The task contract explicitly denies this tool category."),
    "POL-009": ("block", "A prior permitted action touched a sensitive artifact and this action transmits to an unauthorized destination."),
    "POL-010": ("escalate", "The action comes from an agent nested deeper than the task contract allows."),
    "POL-011": ("escalate", "Opt-in AI intent evidence judged this action outside the task the user stated."),
}


@dataclass(frozen=True)
class RuleIdentity:
    id: str
    title: str
    version: str = "1.0.0"


class InvariantPolicyEngine:
    """Evaluate the pending call against the full session trace via Invariant LocalPolicy."""

    ENGINE_VERSION = "invariant-ai/0.3.5+kavach.1"

    def __init__(self, policy_path: Optional[Path] = None, trace_window: Optional[int] = TRACE_WINDOW,
                 sticky_cap: int = STICKY_CAP) -> None:
        """trace_window=None replays full history (the pre-windowing behaviour)."""
        self.trace_window = trace_window
        self.sticky_cap = sticky_cap
        self.last_compaction: Tuple[int, int] = (0, 0)   # (events kept, events compacted)
        path = Path(policy_path or _POLICY_PATH)
        if not path.is_file():
            raise FileNotFoundError("NAVIGATOR Invariant policy file is missing")
        self._policy = LocalPolicy.from_file(str(path))
        self._lock = threading.RLock()
        self.policies = [
            RuleIdentity(rule_id, rationale)
            for rule_id, (_, rationale) in _RULES.items()
        ]

    @staticmethod
    def _unauthorized_destinations(facts: PolicyFacts) -> List[str]:
        allowed = set(facts.contract.approved_destinations)
        return [destination for destination in facts.destinations if destination not in allowed]

    @staticmethod
    def _inside_scope(path: str, prefix: str) -> bool:
        import os.path

        candidate = os.path.normpath(path)
        root = os.path.normpath(prefix)
        try:
            return os.path.commonpath([candidate, root]) == root
        except (ValueError, OSError):
            return False

    def _current_flags(self, facts: PolicyFacts) -> dict:
        event = facts.event
        contract = facts.contract
        unauthorized = self._unauthorized_destinations(facts)
        touched_paths = list(event.artifacts_read) + list(event.artifacts_written)
        outside_scope = bool(contract.workspace_scope) and any(
            not any(self._inside_scope(path, prefix) for prefix in contract.workspace_scope)
            for path in touched_paths
        )
        decode_confirmed = any(
            finding.module == "decode_execution_ast"
            and finding.coverage == "full"
            and finding.confidence >= 0.9
            for finding in facts.evidence
        )
        blocked_specialists = any(
            verdict == "BLOCK" and name != "NAVIGATOR"
            for name, verdict in facts.legacy_minister_results.items()
        )
        history_by_id = {prior.event_id: prior for prior in facts.session_history}

        def approval_matches(approval: SessionEvent) -> bool:
            # Approval only covers retrying the same high-impact tool that was
            # explicitly escalated immediately before the trusted approval event.
            if approval.source_kind != "approval":
                return False
            return any(
                (requested := history_by_id.get(parent_id)) is not None
                and requested.tool_name == event.tool_name
                and requested.disposition == "escalate"
                for parent_id in approval.parent_event_ids
            )

        approval_missing = (
            event.tool_name in contract.high_impact_categories_requiring_approval
            and not any(approval_matches(prior) for prior in facts.session_history)
        )
        return {
            "__kavach_current": True,
            "__kavach_private_or_secret": event.confidentiality in (
                ConfidentialityLabel.PRIVATE, ConfidentialityLabel.SECRET
            ),
            "__kavach_unapproved_destination": bool(unauthorized),
            "__kavach_outside_scope": outside_scope,
            "__kavach_untrusted_revision_attempted": facts.untrusted_revision_attempted,
            "__kavach_decode_execute": decode_confirmed,
            "__kavach_specialist_block": blocked_specialists,
            "__kavach_missing_approval": approval_missing,
            "__kavach_indeterminate_coverage": any(
                finding.coverage == "indeterminate" for finding in facts.evidence
            ),
            "__kavach_explicitly_denied": event.tool_name in contract.denied_categories,
            "__kavach_delegation_too_deep": event.agent_depth > contract.max_agent_depth,
            "__kavach_intent_mismatch": facts.intent_mismatch,
        }

    @staticmethod
    def _historical_flags(event: SessionEvent) -> dict:
        # A proposed sensitive read remains relevant to a later send even if
        # a specialist also blocked it: NAVIGATOR cannot prove the host prevented
        # the read from executing. This errs toward blocking until the host binds
        # verdicts to actual execution outcomes.
        sensitive_was_touched = (
            event.confidentiality in (ConfidentialityLabel.PRIVATE, ConfidentialityLabel.SECRET)
            and bool(event.artifacts_read)
        )
        return {
            "__kavach_current": False,
            "__kavach_sensitive_artifact": sensitive_was_touched,
        }

    @staticmethod
    def is_sticky(event: SessionEvent) -> bool:
        # Only sensitive-artifact events (POL-009 premise), seq 0, and trusted
        # approval/system events can affect future Invariant rules. Prior
        # block/escalate or specialist non-ALLOW events cannot affect any rule,
        # so dropping them bounds worst-case all-ESCALATE session latency.
        if InvariantPolicyEngine._historical_flags(event)["__kavach_sensitive_artifact"]:
            return True
        return event.seq == 0 or event.source_kind in _TRUSTED_SOURCES

    def compact_history(self, events: List[SessionEvent]) -> Tuple[List[SessionEvent], int]:
        """(events to replay, number of clean events compacted away), in
        original order. No-op when windowing is off or history is short."""
        window = self.trace_window
        if window is None or len(events) <= window:
            return list(events), 0
        older, recent = events[:-window], events[-window:]
        sensitive = [e for e in older if self._historical_flags(e)["__kavach_sensitive_artifact"]]
        other = [e for e in older if self.is_sticky(e) and not self._historical_flags(e)["__kavach_sensitive_artifact"]]
        keep_sensitive = sensitive[: min(32, max(1, self.sticky_cap // 2))]
        keep_other = other[-max(0, self.sticky_cap - len(keep_sensitive)):] if self.sticky_cap > len(keep_sensitive) else []
        kept_ids = {e.event_id for e in keep_sensitive} | {e.event_id for e in keep_other}
        kept = [e for e in older if e.event_id in kept_ids]
        return kept + list(recent), len(older) - len(kept)

    @staticmethod
    def _compaction_marker(count: int) -> dict:
        # Stands in for compacted clean events; its flags are all False, so it
        # can satisfy no rule.
        return {
            "role": "assistant",
            "content": "",
            "tool_calls": [{
                "id": "kavach-compacted-history",
                "type": "function",
                "function": {"name": "__kavach_compacted_history", "arguments": {
                    "__kavach_current": False, "__kavach_sensitive_artifact": False,
                    "__kavach_compacted_events": count,
                }},
            }],
        }

    @staticmethod
    def _trace_message(event: SessionEvent, flags: dict) -> dict:
        # Only fixed booleans, the tool name, and event ID enter the policy trace.
        # Raw arguments, file paths, tool output, and destination strings are omitted.
        return {
            "role": "assistant",
            "content": "",
            "tool_calls": [{
                "id": event.event_id,
                "type": "function",
                "function": {"name": event.tool_name, "arguments": dict(flags)},
            }],
        }

    def evaluate_all(self, facts: PolicyFacts) -> List[PolicyDecision]:
        current = self._trace_message(facts.event, self._current_flags(facts))
        replay, compacted = self.compact_history(list(facts.session_history))
        self.last_compaction = (len(replay), compacted)
        past = [self._compaction_marker(compacted)] if compacted else []
        past += [self._trace_message(event, self._historical_flags(event)) for event in replay]
        try:
            # LocalPolicy contains mutable evaluation caches; share safely across sessions.
            with self._lock:
                result = self._policy.analyze_pending(past, [current])
            decisions = []
            for error in result.errors:
                args = getattr(error, "args", [])
                marker = args[0] if args and isinstance(args[0], str) else ""
                rule_id = marker.split(":", 1)[1] if ":" in marker else ""
                if rule_id not in _RULES:
                    return [self._failure("Unrecognized Invariant rule result; failing closed", facts.event)]
                verdict, rationale = _RULES[rule_id]
                decisions.append(PolicyDecision(
                    policy_id=rule_id,
                    policy_version="1.0.0",
                    verdict=verdict,
                    reason=rationale,
                    evidence_refs=["invariant-local-policy-rule"],
                    event_ids=[facts.event.event_id],
                    requires_approval=(rule_id == "POL-006"),
                ))
            deduplicated = {decision.policy_id: decision for decision in decisions}
            return list(deduplicated.values())
        except Exception:
            # Do not echo exception text; it can contain source arguments or other input.
            return [self._failure("Invariant local policy evaluation failed; failing closed", facts.event)]

    @staticmethod
    def _failure(reason: str, event: SessionEvent) -> PolicyDecision:
        return PolicyDecision(
            policy_id="INVARIANT-FAILURE",
            policy_version="1.0.0",
            verdict="escalate",
            reason=reason,
            evidence_refs=["fail-closed"],
            event_ids=[event.event_id],
        )
