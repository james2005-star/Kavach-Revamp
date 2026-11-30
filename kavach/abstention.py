"""Typed abstention taxonomy for Kavach ESCALATE decisions.

Every ESCALATE carries one of three explicit types:
  - "coverage": the deterministic analyzer could not prove the action safe
    within its grammar/provenance coverage (POL-007, NAVIGATOR-UNRESOLVED,
    CHANNEL-PROVENANCE:novel). Only coverage abstentions are eligible for
    opt-in Tier-2 ALLOW downgrade.
  - "failure": an internal detector, policy engine, or Speaker completeness
    check failed closed (*-FAILURE, INVARIANT-FAILURE, SPEAKER-INCOMPLETE).
    Never eligible for Tier-2 downgrade.
  - "risk": everything else, INCLUDING unknown or missing reason IDs (fail
    closed). Covers explicit-risk escalations (out-of-scope path POL-002,
    decode-then-execute POL-004, missing approval POL-006, deep delegation
    POL-010, AI intent mismatch POL-011, CHANNEL-PROVENANCE:output_derived,
    VAULT-CONTENT:*, EXECUTOR-FS:*).

Precedence when combining multiple escalating reasons: risk > failure > coverage.
"""

from __future__ import annotations

from typing import Iterable, List, Mapping, Optional

from .schemas import MinisterResult

COVERAGE_IDS = frozenset({
    "POL-007",
    "NAVIGATOR-UNRESOLVED",
    "CHANNEL-PROVENANCE:novel",
})

FAILURE_IDS = frozenset({
    "INVARIANT-FAILURE",
    "SPEAKER-INCOMPLETE",
})

_PRECEDENCE = {"coverage": 0, "failure": 1, "risk": 2}


def classify_reason_id(reason_id: Optional[str]) -> str:
    """Map a single escalating reason ID to 'coverage', 'failure', or 'risk'.
    Unknown, empty, or None IDs default to 'risk' (fail-closed)."""
    if not isinstance(reason_id, str) or not reason_id.strip():
        return "risk"
    rid = reason_id.strip()
    if rid in COVERAGE_IDS:
        return "coverage"
    if rid in FAILURE_IDS or rid.endswith("-FAILURE"):
        return "failure"
    return "risk"


def classify_escalation(reason_ids: Iterable[Optional[str]]) -> str:
    """Combine one or more escalating reason IDs using precedence:
    risk > failure > coverage. Empty input defaults to 'risk'."""
    items = list(reason_ids)
    if not items:
        return "risk"
    return max((classify_reason_id(r) for r in items), key=lambda t: _PRECEDENCE[t])


def stronger(a: Optional[str], b: Optional[str]) -> str:
    """The stricter of two escalation types (risk > failure > coverage);
    None counts as the weakest."""
    items = [t for t in (a, b) if t in _PRECEDENCE]
    return max(items, key=lambda t: _PRECEDENCE[t]) if items else "risk"


def reason_ids_for_result(result: MinisterResult) -> List[str]:
    """Extract all escalating reason IDs from a single MinisterResult."""
    ids: List[str] = []
    if result.minister == "NAVIGATOR":
        diag_ids = (result.diagnostics or {}).get("policy_ids")
        if isinstance(diag_ids, list):
            ids.extend(pid for pid in diag_ids if isinstance(pid, str) and pid.strip())
    if not ids and result.matched_id:
        ids.append(result.matched_id)
    if not ids:
        ids.append(f"{result.minister}:unidentified")
    return sorted(set(ids))


def stamp_minister_result(result: MinisterResult) -> MinisterResult:
    """Ensure every ESCALATE MinisterResult carries diagnostics['abstention_type']."""
    if result.verdict != "ESCALATE":
        return result
    atype = classify_escalation(reason_ids_for_result(result))
    diag = dict(result.diagnostics or {})
    diag["abstention_type"] = atype
    return result.model_copy(update={"diagnostics": diag})


def decision_escalation_type(
    verdict: str,
    decided_by: str,
    results: Mapping[str, MinisterResult],
) -> Optional[str]:
    """Compute Decision.escalation_type (precedence: risk > failure > coverage).
    Returns None when the final verdict is not ESCALATE."""
    if verdict != "ESCALATE":
        return None
    ids: List[str] = []
    for r in results.values():
        if r.verdict == "ESCALATE":
            ids.extend(reason_ids_for_result(r))
    if decided_by == "Speaker" and not ids:
        ids.append("SPEAKER-INCOMPLETE")
    elif decided_by == "Speaker":
        ids.append("SPEAKER-INCOMPLETE")
    return classify_escalation(ids)
