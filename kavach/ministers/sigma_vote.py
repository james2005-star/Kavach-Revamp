"""A minister's vote on the Sigma rules it owns (new-only join W2, 6 Dec 2026).

The Sigma engine (kavach/sigma/engine.py, branch new-executor) runs the pinned SigmaHQ Linux and macOS rules as
written and gives each rule ONE owner by its ATT&CK tactic (kavach/data/sigma_config.json `tactic_minister`:
credential-access = VAULT; exfiltration and command-and-control = CHANNEL; every other tactic = EXECUTOR; tie order
VAULT, CHANNEL, EXECUTOR). EXECUTOR has voted on its own hits since 6 Dec (kavach/ministers/executor_rules.py); this
module gives VAULT and CHANNEL the same vote on theirs, with the same level mapping (owner decision 1, 6 Dec: "Low
noted, medium+ ask"). Because each rule has one owner, a hit is never counted by two ministers.

A Sigma hit only adds: it is used when it is stronger than what the minister already decided (never softens).
"""
from __future__ import annotations

from typing import List, Optional, Tuple

from ..schemas import MinisterResult, ToolCall
from ..sigma import engine

_RANK = {"ALLOW": 0, "ESCALATE": 1, "BLOCK": 2}


def hits(minister: str, call: ToolCall) -> List["engine.Hit"]:
    cwd = (call.context or {}).get("cwd")
    found, _events = engine.hits(call.tool_name, call.arguments or {}, cwd if isinstance(cwd, str) else None,
                                 minister=minister)
    return found


def apply(minister: str, call: ToolCall, result: MinisterResult,
          found: Optional[List["engine.Hit"]] = None) -> MinisterResult:
    """`result`, or the strongest deciding Sigma hit of `minister` when that is stronger. The hits are recorded in
    the diagnostics either way (`sigma_hits`)."""
    found = hits(minister, call) if found is None else found
    if not found:
        return result
    shown = engine.shown_hits(found)
    top = engine.deciding(found)
    if top and _RANK[top[0].verdict] > _RANK.get(result.verdict, 0):
        h = top[0]
        return MinisterResult(
            minister=minister, verdict=h.verdict, matched_id=h.matched_id, confidence=1.0,
            reason=f"{minister}: Sigma {h.rule.id} '{h.rule.title}' (level {h.rule.level})",
            diagnostics={**(result.diagnostics or {}), "level": "deterministic", "mode": "deterministic",
                         "sigma_hits": shown,
                         "source": f"SigmaHQ rule {h.rule.id} (Detection Rule License 1.1), {h.rule.path}"})
    diag = dict(result.diagnostics or {})
    diag["sigma_hits"] = shown
    return result.model_copy(update={"diagnostics": diag})


def summary(found: List["engine.Hit"]) -> Tuple[int, int]:
    """(hits, deciding hits): counts for facts."""
    return len(found), len(engine.deciding(found))
