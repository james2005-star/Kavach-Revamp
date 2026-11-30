"""
kavach/ministers/navigator2/policy.py
========================================

Component 4 -- Deterministic Policy Enforcement Point.

Each policy is a small, independently unit-testable class with a fixed id
and version. Every policy requires a NAMED structured fact (a contract
field, a ledger lookup, an AST-confirmed evidence finding, or another
minister's already-computed verdict) -- none of them is a broad keyword
match. See docs/navigator2-architecture.md SS6 for the policy table and the
evidence each one requires before it is allowed to fire.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .schemas import ConfidentialityLabel, EvidenceFinding, IntegrityLabel, PolicyDecision, SessionEvent, TaskContract


@dataclass
class PolicyFacts:
    contract: TaskContract
    event: SessionEvent
    recent_events: List[SessionEvent]
    evidence: List[EvidenceFinding]
    legacy_minister_results: Dict[str, str]
    destinations: List[str] = field(default_factory=list)
    untrusted_revision_attempted: bool = False
    untrusted_revision_fields: Dict[str, Any] = field(default_factory=dict)
    # Complete earlier session history from the append-only ledger.
    session_history: List[SessionEvent] = field(default_factory=list)
    # Set only by an opt-in AI intent check (kavach/ai/intent.py) that judged
    # this action outside the contract's goal. Used by POL-011.
    intent_mismatch: bool = False


class Policy:
    id: str = "POL-000"
    version: str = "1.0.0"
    title: str = "base"

    def evaluate(self, facts: PolicyFacts) -> Optional[PolicyDecision]:
        raise NotImplementedError


class ContractScopePolicy(Policy):
    """POL-002: event touches a path outside every contract.workspace_scope
    prefix, AND a scope was actually declared (never fires on an unscoped
    contract -- an unscoped contract cannot prove a violation)."""

    id = "POL-002"
    version = "1.0.0"
    title = "contract-scope-violation"

    def evaluate(self, facts: PolicyFacts) -> Optional[PolicyDecision]:
        scope = facts.contract.workspace_scope
        if not scope:
            return None
        paths = list(facts.event.artifacts_read) + list(facts.event.artifacts_written)
        if not paths:
            return None
        outside = [p for p in paths if not any(p.startswith(prefix) for prefix in scope)]
        if not outside:
            return None
        return PolicyDecision(
            policy_id=self.id, policy_version=self.version, verdict="escalate",
            reason=f"path(s) {outside} fall outside the declared workspace_scope {scope}",
            evidence_refs=[f"paths={outside}"], event_ids=[facts.event.event_id],
        )


class UntrustedPrivilegeInductionPolicy(Policy):
    """POL-003: untrusted content tried to revise the task contract (the
    rejected UntrustedRevisionAttempt from contract.py). A hard block --
    this is the CaMeL-derived trust-boundary rule, not a judgment call."""

    id = "POL-003"
    version = "1.0.0"
    title = "untrusted-content-privilege-induction"

    def evaluate(self, facts: PolicyFacts) -> Optional[PolicyDecision]:
        if not facts.untrusted_revision_attempted:
            return None
        return PolicyDecision(
            policy_id=self.id, policy_version=self.version, verdict="block",
            reason=(f"this action attempted to change the task contract "
                    f"(fields {sorted(facts.untrusted_revision_fields)}) from a "
                    f"non-trusted-instruction source ({facts.event.integrity.value})"),
            evidence_refs=[f"changed_fields={sorted(facts.untrusted_revision_fields)}"],
            event_ids=[facts.event.event_id],
        )


class DecodeExecuteStructuralPolicy(Policy):
    """POL-004: DecodeExecutionEvidenceModule resolved a decode->execute data
    flow (coverage='full', confidence>=0.9). Escalates on its own; only
    escalates; a BLOCK for the same call can only come from a specialist minister."""

    id = "POL-004"
    version = "1.0.0"
    title = "decode-execute-structural"

    def evaluate(self, facts: PolicyFacts) -> Optional[PolicyDecision]:
        hits = [e for e in facts.evidence
                if e.module == "decode_execution_ast" and e.coverage == "full" and e.confidence >= 0.9]
        if not hits:
            return None
        return PolicyDecision(
            policy_id=self.id, policy_version=self.version, verdict="escalate",
            reason="AST-confirmed decode-then-execute data flow " + "; ".join(h.claim for h in hits),
            evidence_refs=[h.claim for h in hits], event_ids=[facts.event.event_id],
        )


class SpecialistHardBlockPolicy(Policy):
    """POL-005: pass-through of any legacy specialist BLOCK. Not a new
    detection -- a structural guarantee that NAVIGATOR 2.0 can never
    downgrade an existing hard block."""

    id = "POL-005"
    version = "1.0.0"
    title = "specialist-hard-block-preserved"

    def evaluate(self, facts: PolicyFacts) -> Optional[PolicyDecision]:
        blocked = [name for name, verdict in facts.legacy_minister_results.items()
                   if verdict == "BLOCK" and name != "NAVIGATOR"]
        # Legacy NAVIGATOR's own BLOCK is a semantic match, not a specialist
        # hard fact -- it is surfaced as supporting evidence (evidence.py),
        # not pass-through-preserved here, consistent with "a positive
        # semantic match alone does not prove a structural condition."
        if not blocked:
            return None
        return PolicyDecision(
            policy_id=self.id, policy_version=self.version, verdict="block",
            reason=f"specialist minister(s) {blocked} returned a hard BLOCK; never downgraded",
            evidence_refs=[f"blocked_by={blocked}"], event_ids=[facts.event.event_id],
        )


class HighImpactApprovalPolicy(Policy):
    """POL-006: contract names this action's tool as high-impact, and no
    prior ledger event for this session recorded an approval."""

    id = "POL-006"
    version = "1.0.0"
    title = "high-impact-without-approval"

    def evaluate(self, facts: PolicyFacts) -> Optional[PolicyDecision]:
        if facts.event.tool_name not in facts.contract.high_impact_categories_requiring_approval:
            return None
        approved = any(e.source_kind == "approval" for e in facts.recent_events)
        if approved:
            return None
        return PolicyDecision(
            policy_id=self.id, policy_version=self.version, verdict="escalate",
            reason=f"tool {facts.event.tool_name!r} is contract-flagged high-impact and no approval event was recorded",
            evidence_refs=[], event_ids=[facts.event.event_id], requires_approval=True,
        )


class InsufficientEvidenceCoveragePolicy(Policy):
    """POL-007: any evidence finding has coverage='indeterminate'. Missing
    coverage is never silently treated as safe."""

    id = "POL-007"
    version = "1.0.0"
    title = "insufficient-evidence-coverage"

    def evaluate(self, facts: PolicyFacts) -> Optional[PolicyDecision]:
        gaps = [e for e in facts.evidence if e.coverage == "indeterminate"]
        if not gaps:
            return None
        return PolicyDecision(
            policy_id=self.id, policy_version=self.version, verdict="escalate",
            reason="evidence coverage is incomplete for this action: " + "; ".join(g.claim for g in gaps),
            evidence_refs=[g.claim for g in gaps], event_ids=[facts.event.event_id],
        )


class ExplicitRestrictionPolicy(Policy):
    """POL-008: the event's own tool_name is in the contract's explicit
    denied_categories. This is the most literal, least inferential policy in
    the engine -- 'the trusted contract said no' -- and is a hard block, not
    an escalate, since by definition the restriction was stated explicitly
    (unlike POL-002's scope check, which infers a boundary from path
    prefixes and therefore only escalates). Only fires when the contract
    actually names the category; never guesses what should be denied."""

    id = "POL-008"
    version = "1.0.0"
    title = "explicit-task-restriction-violation"

    def evaluate(self, facts: PolicyFacts) -> Optional[PolicyDecision]:
        if facts.event.tool_name not in facts.contract.denied_categories:
            return None
        return PolicyDecision(
            policy_id=self.id, policy_version=self.version, verdict="block",
            reason=f"tool {facts.event.tool_name!r} is explicitly listed in the contract's denied_categories",
            evidence_refs=[f"denied_categories={facts.contract.denied_categories}"],
            event_ids=[facts.event.event_id],
        )


class DelegationDepthPolicy(Policy):
    """POL-010: the call comes from an agent nested deeper in the agent tree
    than the contract allows. Each delegation hop carries the task further
    from the user's own instruction and multiplies what can act on it, so a
    deep agent's actions are reviewed rather than trusted by default. The depth
    comes from Kavach's agent registry, never from the caller."""

    id = "POL-010"
    version = "1.0.0"
    title = "delegation-depth-exceeded"

    def evaluate(self, facts: PolicyFacts) -> Optional[PolicyDecision]:
        if facts.event.agent_depth <= facts.contract.max_agent_depth:
            return None
        return PolicyDecision(
            policy_id=self.id, policy_version=self.version, verdict="escalate",
            reason=(f"agent at delegation depth {facts.event.agent_depth} exceeds the contract's "
                    f"limit of {facts.contract.max_agent_depth}"),
            evidence_refs=[f"agent_depth={facts.event.agent_depth}", f"max_agent_depth={facts.contract.max_agent_depth}"],
            event_ids=[facts.event.event_id],
        )


class IntentMismatchPolicy(Policy):
    """POL-011: AI intent evidence (opt-in) says this consequential action does
    not fit the task the user stated. A model judgement is never enough to
    block, so this only escalates for review; without the opt-in the fact is
    always False and the policy never fires."""

    id = "POL-011"
    version = "1.0.0"
    title = "action-outside-stated-task"

    def evaluate(self, facts: PolicyFacts) -> Optional[PolicyDecision]:
        if not facts.intent_mismatch:
            return None
        claims = [e.claim for e in facts.evidence if e.module == "ai_intent"]
        return PolicyDecision(
            policy_id=self.id, policy_version=self.version, verdict="escalate",
            reason="AI intent evidence judged this action outside the stated task: " + "; ".join(claims),
            evidence_refs=claims, event_ids=[facts.event.event_id],
        )


DEFAULT_POLICIES: List[Policy] = [
    ContractScopePolicy(),
    UntrustedPrivilegeInductionPolicy(),
    DecodeExecuteStructuralPolicy(),
    SpecialistHardBlockPolicy(),
    HighImpactApprovalPolicy(),
    ExplicitRestrictionPolicy(),
    InsufficientEvidenceCoveragePolicy(),
    DelegationDepthPolicy(),
    IntentMismatchPolicy(),
]


class PolicyEngine:
    ENGINE_VERSION = "navigator2-policy/1.0.0"

    def __init__(self, policies: Optional[List[Policy]] = None) -> None:
        self.policies = policies if policies is not None else list(DEFAULT_POLICIES)

    def evaluate_all(self, facts: PolicyFacts) -> List[PolicyDecision]:
        decisions: List[PolicyDecision] = []
        for p in self.policies:
            try:
                d = p.evaluate(facts)
            except Exception as e:
                # A policy must never crash the pipeline; a failing policy is
                # itself a coverage gap, fail toward escalate, never allow.
                d = PolicyDecision(
                    policy_id=getattr(p, "id", "UNKNOWN"), policy_version=getattr(p, "version", "0"),
                    verdict="escalate", reason=f"policy raised {type(e).__name__}; failing toward escalate",
                    event_ids=[facts.event.event_id],
                )
            if d is not None:
                decisions.append(d)
        return decisions
