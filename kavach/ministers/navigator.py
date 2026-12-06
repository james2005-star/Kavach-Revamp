"""NAVIGATOR: the switch between the new rules, a stand-in, and the code of before 6 Dec 2026.

    KAVACH_NAVIGATOR = new | off | old        (default: new; read when the minister is built)

    new   kavach/ministers/navigator_new.py: rules written fresh from the picked public sources
          (docs/new-navigator-plan.md, docs/new-navigator-report.md). ESCALATE or a note; never BLOCK.
    off   a stand-in that answers every call with ALLOW and the rule id NAVIGATOR-OFF:stand-in, so the
          coordinator still gets four results.
    old   kavach/ministers/navigator_old.py: the NAVIGATOR of before 6 Dec 2026, moved there with no line
          changed. Kept only so it can be switched on for comparison.

An unknown value is read as `new`.
"""

from __future__ import annotations

import os
from typing import Any, Dict, Mapping, Optional

from ..schemas import MinisterResult, Observation, ToolCall

SWITCH = "KAVACH_NAVIGATOR"
MODES = ("new", "off", "old")
OFF_RULE = "NAVIGATOR-OFF:stand-in"


def mode() -> str:
    value = os.environ.get(SWITCH, "new").strip().lower()
    return value if value in MODES else "new"


class _Off:
    """NAVIGATOR switched off: a plain ALLOW with a clear rule id. Keeps nothing."""

    name = "NAVIGATOR"

    def check(self, call: ToolCall) -> MinisterResult:
        return MinisterResult(minister=self.name, verdict="ALLOW", confidence=1.0, matched_id=OFF_RULE,
                              reason="NAVIGATOR is switched off (KAVACH_NAVIGATOR=off); this is a stand-in, not a check.",
                              diagnostics={"engine": "navigator-off", "switch": SWITCH})

    def check_with_context(self, call: ToolCall, prior_results=None, sheet: Any = None) -> MinisterResult:
        return self.check(call)

    def observe(self, obs: Observation, prior_results=None) -> None:
        return None

    def merge_domain(self, old: str, new: str) -> None:
        return None

    def summary(self, session_id: str) -> Dict[str, Any]:
        return {"holds_sensitive_data": False}


class NavigatorMinister:
    """What the coordinator builds. Hands every call to the implementation the switch picked."""

    name = "NAVIGATOR"

    def __init__(self, navigator: Any = None, ai: Any = None) -> None:
        self.mode = mode()
        if self.mode == "old":
            from .navigator_old import NavigatorMinister as OldNavigator
            self._impl: Any = OldNavigator(navigator=navigator, ai=ai)
        elif self.mode == "off":
            self._impl = _Off()
        else:
            from .navigator_new import NewNavigator
            self._impl = NewNavigator()      # `ai` is not passed on: no AI model takes part in a verdict

    def __getattr__(self, item: str) -> Any:
        # Only reached for names this class does not define: the old minister's own attributes (`navigator2`, ...)
        # and optional methods (`facts`, `start_session`) that an implementation may not have.
        if item.startswith("__") or item == "_impl":
            raise AttributeError(item)
        return getattr(self._impl, item)

    def check(self, call: ToolCall) -> MinisterResult:
        return self._impl.check(call)

    def check_with_context(self, call: ToolCall, prior_results: Optional[Mapping[str, MinisterResult]] = None,
                           sheet: Any = None) -> MinisterResult:
        if self.mode == "old":
            return self._impl.check_with_context(call, dict(prior_results or {}), sheet=sheet) if sheet is not None \
                else self._impl.check_with_context(call, dict(prior_results or {}))
        return self._impl.check_with_context(call, prior_results, sheet=sheet)

    def observe(self, obs: Observation, prior_results: Optional[Mapping[str, MinisterResult]] = None):
        return self._impl.observe(obs, dict(prior_results or {}))

    def merge_domain(self, old: str, new: str) -> None:
        return self._impl.merge_domain(old, new)

    def summary(self, session_id: str) -> Dict[str, Any]:
        return self._impl.summary(session_id)
