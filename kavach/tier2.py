"""
kavach/tier2.py
===============

Tier-2 escalation resolver: a probabilistic second look that runs ONLY after
the deterministic Tier-1 decision (the four ministers and the Speaker) has
already said ESCALATE.

Tier 1 is the enforcement boundary. Tier 2 never sees a call Tier 1 allowed or
blocked, so it can neither weaken a BLOCK nor add cost to the common case. On
an ESCALATE it may:

  * record "risky" and keep ESCALATE (Tier 2 never produces BLOCK; see the
                            deterministic-only BLOCK contract below);
  * leave it at ESCALATE    (uncertain, no answer, timeout, or not permitted);
  * lower it to ALLOW       only when the operator opted in (allow_downgrade)
                            AND every rule that escalated is a coverage or
                            novelty abstention listed in RESOLVABLE (the rules
                            could not see enough, rather than saw something
                            risky). Escalations from explicit risk signals
                            (out-of-scope path, decode-then-execute, missing
                            approval, deep delegation, AI intent mismatch,
                            minister failures) are never lowered.

The model receives a sanitized summary (tool, normalized target, argument
names, escalating rule IDs, minister verdicts, whether the session holds
sensitive data, and the user's stated task), passed through kavach.ai.tasks
redaction. Raw tool output and file bodies are never sent. That narrows, but
does not remove, the prompt-injection surface: the action text itself is
agent-authored and may still carry injected content.

Configuration: KAVACH_TIER2=on enables it (needs KAVACH_AI=live or replay);
KAVACH_TIER2_ALLOW=on permits the bounded ALLOW downgrade. Both default off.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Mapping, Optional

from . import abstention, toolshape
from .ai import AIEvidence

# Escalations that mean "the rules could not see enough", not "the rules saw
# something risky" or failed. Derived from kavach/abstention.py ("coverage").
RESOLVABLE = abstention.COVERAGE_IDS

_TRUE = ("1", "on", "true", "yes")


@dataclass
class Tier2Outcome:
    verdict: str
    tier1_verdict: str
    assessment: Optional[str]
    rationale: str
    escalating_rules: list
    downgrade_permitted: bool
    latency_ms: float
    provenance: Dict[str, str] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "verdict": self.verdict, "tier1_verdict": self.tier1_verdict, "assessment": self.assessment,
            "rationale": self.rationale, "escalating_rules": self.escalating_rules,
            "downgrade_permitted": self.downgrade_permitted, "latency_ms": round(self.latency_ms, 3),
            **self.provenance,
        }


def escalating_rules(results: Mapping[str, Any]) -> list:
    """Rule IDs behind the ESCALATE. A minister escalating with no ID gives
    '<MINISTER>:unidentified', which is never resolvable."""
    out = []
    for name, r in results.items():
        if r.verdict != "ESCALATE":
            continue
        ids = []
        if name == "NAVIGATOR":
            ids = [p for p in (r.diagnostics or {}).get("policy_ids", []) if p]
        if not ids and r.matched_id:
            ids = [r.matched_id]
        out.extend(ids or [f"{name}:unidentified"])
    return sorted(set(out))


def build_summary(tool_name: str, arguments: Mapping[str, Any], context: Mapping[str, Any],
                  results: Mapping[str, Any], session_sensitive: bool) -> Dict[str, Any]:
    """The only thing Tier 2 sees. No tool output, no file bodies."""
    from .ai import tasks
    args = dict(arguments or {})
    command = toolshape.command_of(tool_name, args)
    written = toolshape.write_of(tool_name, args)
    if command is not None:
        target = {"kind": "command", "text": tasks.clip(command, 800)}
    elif written is not None:
        target = {"kind": "file_write", "path": tasks.clip(written[0], 300), "content_chars": len(written[1])}
    else:
        scalars = {k: tasks.clip(str(v), 200) for k, v in sorted(args.items())
                   if isinstance(v, (str, int, float, bool))}
        target = {"kind": "call", "scalar_arguments": scalars}
    intent = context.get("user_instruction") if isinstance(context, Mapping) else None
    return {
        "tool_name": tool_name[:128],
        "argument_names": sorted(args)[:32],
        "target": target,
        "escalating_rules": escalating_rules(results),
        "minister_verdicts": {n: r.verdict for n, r in results.items()},
        "session_holds_sensitive_data": bool(session_sensitive),
        "user_task": tasks.clip(intent, 1200) if isinstance(intent, str) and intent.strip() else None,
    }


class Tier2Resolver:
    def __init__(self, ai: AIEvidence, allow_downgrade: bool = False) -> None:
        self.ai = ai
        self.allow_downgrade = allow_downgrade

    @property
    def enabled(self) -> bool:
        return self.ai.enabled

    def resolve(self, tier1_verdict: str, summary: Dict[str, Any]) -> Optional[Tier2Outcome]:
        """None when Tier 2 does not apply (Tier 1 did not say ESCALATE, or
        Tier 2 is off). Otherwise the outcome, whose verdict is never ALLOW
        unless every downgrade condition in the module docstring holds."""
        if tier1_verdict != "ESCALATE" or not self.enabled:
            return None
        from .ai import tasks
        rules = list(summary.get("escalating_rules") or [])
        permitted = self.allow_downgrade and bool(rules) and abstention.classify_escalation(rules) == "coverage"
        t0 = time.perf_counter()
        answer = self.ai.ask(tasks.ESCALATION_REVIEW, summary)
        latency = (time.perf_counter() - t0) * 1000
        if answer is None:
            return Tier2Outcome("ESCALATE", "ESCALATE", None, "no Tier-2 answer; Tier-1 ESCALATE stands",
                                rules, permitted, latency)
        assessment = answer.data["assessment"]
        rationale = answer.data.get("rationale", "")[:400]
        # Deterministic-only BLOCK contract: Tier 2 never produces BLOCK.
        # "risky" keeps ESCALATE with assessment="risky" recorded (the editor
        # denies ESCALATE by default); "benign" lowers to ALLOW only on opt-in
        # and only for coverage-type abstentions.
        if assessment == "benign" and permitted:
            verdict = "ALLOW"
        else:
            verdict = "ESCALATE"
        return Tier2Outcome(verdict, "ESCALATE", assessment, rationale, rules, permitted, latency,
                            answer.provenance())


def from_env(ai: AIEvidence) -> Optional[Tier2Resolver]:
    if os.environ.get("KAVACH_TIER2", "off").strip().lower() not in _TRUE or not ai.enabled:
        return None
    allow = os.environ.get("KAVACH_TIER2_ALLOW", "off").strip().lower() in _TRUE
    return Tier2Resolver(ai, allow_downgrade=allow)
