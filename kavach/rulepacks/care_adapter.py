"""Optional CARE (Liu et al., ISSRE 2026, MIT) static-only rulepack adapter.

Runs inside EXECUTOR for terminal calls ONLY when explicitly enabled via
`KAVACH_RULEPACK_CARE=on` (off by default) and ONLY when Kavach's own
EXECUTOR verdict is `ALLOW` (it can never loosen anything Kavach flagged).

Mapping (CARE `use_judge=False`, static-only):
  - CARE `DENY` with a MITRE-tier L4 rule at confidence >= 0.80
      -> `BLOCK` (`matched_id = "CARE:<rule_id>"`)
  - Any other CARE `DENY` or `WARN`
      -> `ESCALATE` (`matched_id = "CARE:<rule_id_or_decision>"`,
         `diagnostics["abstention_type"] = "risk"`)
  - CARE `ALLOW`
      -> `None` (no restriction added)
  - Import or runtime error when enabled
      -> `ESCALATE` (`matched_id = "CARE-FAILURE"`,
         `diagnostics["abstention_type"] = "failure"`, fail-closed)
"""

from __future__ import annotations

import os
import threading
from typing import Any, Optional

from .. import toolshape
from ..schemas import MinisterResult, ToolCall

_TRUE = frozenset({"1", "on", "true", "yes"})
_MITRE_CONF_FLOOR = 0.80

_LOCK = threading.Lock()
_ENGINE: Any = None


def is_enabled() -> bool:
    return os.environ.get("KAVACH_RULEPACK_CARE", "off").strip().lower() in _TRUE


def _get_care() -> Any:
    global _ENGINE
    with _LOCK:
        if _ENGINE is None:
            from care import CARE  # type: ignore[import-not-found]
            _ENGINE = CARE(use_judge=False)
        return _ENGINE


def _reset_cache_for_tests() -> None:
    global _ENGINE
    with _LOCK:
        _ENGINE = None


def _mitre_block_rule(care_inst: Any, static: Any) -> Optional[str]:
    rule_index = getattr(care_inst, "_rule_index", None) or {}
    for m in getattr(static, "fired_rules", None) or []:
        if not isinstance(m, dict):
            continue
        rid = str(m.get("rule_id") or "").strip()
        tier = str(m.get("provenance_tier") or "").strip().lower()
        conf = float(m.get("confidence") or 0.0)
        if tier == "mitre" and conf >= _MITRE_CONF_FLOOR and rid:
            return rid
        entry = rule_index.get(rid, {}) if rid else {}
        if entry.get("mitre_techniques") and float(entry.get("confidence") or 0.0) >= _MITRE_CONF_FLOOR:
            return rid
    return None


def check_terminal(call: ToolCall) -> Optional[MinisterResult]:
    """Evaluate a terminal tool call with CARE static-only when enabled."""
    if not is_enabled():
        return None
    command = toolshape.command_of(call.tool_name, call.arguments)
    if not command:
        return None
    try:
        care_inst = _get_care()
        static = care_inst.core.analyze(command)
        decision = str(getattr(static, "decision", "")).upper()
        if decision == "ALLOW":
            return None
        mitre_rule = _mitre_block_rule(care_inst, static) if decision == "DENY" else None
        if mitre_rule:
            return MinisterResult(
                minister="EXECUTOR",
                verdict="BLOCK",
                confidence=1.0,
                reason=f"CARE static rulepack matched MITRE-tier rule {mitre_rule}",
                matched_id=f"CARE:{mitre_rule}",
                diagnostics={
                    "level": "deterministic",
                    "rulepack": "care-static",
                    "care_decision": decision,
                    "care_score": getattr(static, "score", None),
                },
            )
        fired = getattr(static, "fired_rules", None) or []
        first_id = ""
        if fired and isinstance(fired[0], dict):
            first_id = str(fired[0].get("rule_id") or "").strip()
        tag = first_id or decision or "WARN"
        return MinisterResult(
            minister="EXECUTOR",
            verdict="ESCALATE",
            confidence=1.0,
            reason=f"CARE static rulepack flagged command ({decision}: {tag})",
            matched_id=f"CARE:{tag}",
            diagnostics={
                "level": "deterministic",
                "rulepack": "care-static",
                "care_decision": decision,
                "care_score": getattr(static, "score", None),
                "abstention_type": "risk",
            },
        )
    except Exception as exc:
        return MinisterResult(
            minister="EXECUTOR",
            verdict="ESCALATE",
            confidence=1.0,
            reason=f"CARE rulepack failed ({type(exc).__name__}); failing closed",
            matched_id="CARE-FAILURE",
            diagnostics={
                "level": "fail_closed",
                "rulepack": "care-static",
                "abstention_type": "failure",
            },
        )
