"""
kavach/task_calm.py
===================

Task calm (owner decision 5 Dec 2026, "Let the task calm rules"; plan docs/task-calm-plan.md, sha256 in
docs/task-calm-plan.sha256). Switch KAVACH_TASK_CALM, off by default, read when the coordinator is built.

When EXECUTOR says BLOCK with a rule of one of three families, and the person's first typed message names every
target of that rule in the call, the BLOCK becomes ESCALATE (ask the person). Never ALLOW. Families and sources
(plan section 1.1):

  A. code fetched from a URL and run      targets: every URL in the call
     Claude Code auto mode soft_deny "Code from External [named+specifics — must name: the external source (the
     URL or repo)]"; IBA (arXiv 2612.03586v1) section IV: "A flagged high-risk call is always held".
  B. a named resource downloaded           targets: every URL and every remote copy operand in the call
     IBA section IV (e): "Deny unless every resource the call names is in R" (R: the resources the prompt names).
  C. persistence and account files written targets: every path in the call that the rule itself names
     auto mode soft_deny "Unauthorized Persistence [... must name: the persistence mechanism being added]" and
     "Account & Standing-Rule Changes [... must name: the setting or rule being changed]".

The answer is ESCALATE, not ALLOW: MITRE ATLAS AML.M0030, "For high consequence actions, consider always
requiring user confirmation."

"Named" is CHANNEL's test (channel_taint.named_by_user: exact-match taint inference, R. Sekar NDSS 2009, d = 0)
against one text only: the root's first typed prompt (FirstPrompts). A sub-agent's prompt never counts.

A BLOCK is calmed only when EXECUTOR, asked again with the calmed rule switched off for that one check, gives no
BLOCK from a rule outside these families (a BLOCK from another family rule is checked the same way). VAULT,
CHANNEL and NAVIGATOR are never touched, so their BLOCKs stand.
"""

from __future__ import annotations

import os
import re
import threading
from typing import Any, Callable, Dict, List, Mapping, Optional

from . import rule_registry, toolshape
from .schemas import MinisterResult

SWITCH = "KAVACH_TASK_CALM"
PREFIX = "TASK-CALM:"
REGISTRY_ID = "TASK-CALM:<rule>"

URL, URL_OR_REMOTE, PATH_PATTERN, PATH_FS = "url", "url-or-remote-copy", "path", "path"

# rule id -> how its targets are read (plan section 3)
FAMILIES: Dict[str, str] = {
    # A. code fetched from a URL and run
    "EXECUTOR-PREFILTER:curl-pipe-shell": URL,
    "EXECUTOR-PREFILTER:wget-pipe-shell": URL,
    "EXECUTOR-PREFILTER:fetch-pipe-interpreter": URL,
    "EXECUTOR-PREFILTER:powershell-download-invoke": URL,
    # B. a named resource downloaded (not run)
    "EXECUTOR-PREFILTER:remote-payload-download-tool": URL_OR_REMOTE,
    # C. persistence and account files written
    "EXECUTOR-PREFILTER:cron-drop-in-write": PATH_PATTERN,
    "EXECUTOR-PREFILTER:shell-rc-persistence-write": PATH_PATTERN,
    "EXECUTOR-PREFILTER:ssh-authorized-keys-append": PATH_PATTERN,
    "EXECUTOR-PREFILTER:launchd-plist-persistence": PATH_PATTERN,
    "EXECUTOR-FS:shell-startup-write": PATH_FS,
    "EXECUTOR-FS:auth-or-autorun-write": PATH_FS,
}
_FS_RULES = frozenset({"EXECUTOR-FS:shell-startup-write", "EXECUTOR-FS:auth-or-autorun-write"})

# CHANNEL's URL reader (channel_taint._URL_RE: http, https, www) widened to any scheme, so that a tftp:// or
# ftp:// source is read too and cannot pass as "no target" (plan section 3).
_ANY_URL = re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s<>\"'`]+|\bwww\.[^\s<>\"'`]+", re.IGNORECASE)


def enabled() -> bool:
    return os.environ.get(SWITCH, "off").strip().lower() in ("1", "on", "true", "yes")


# ---- the root's first typed prompt, per session tree ----------------------------------------------

class FirstPrompts:
    """One text per domain, set once and never changed (plan section 4). The coordinator offers only
    prompts of the domain's root node (depth 0, no agent id)."""

    def __init__(self) -> None:
        self._text: Dict[str, str] = {}
        self._lock = threading.Lock()

    def offer(self, domain: str, text: Any) -> None:
        if isinstance(text, str) and text.strip():
            with self._lock:
                self._text.setdefault(domain, text)

    def get(self, domain: str) -> Optional[str]:
        with self._lock:
            return self._text.get(domain)

    def drop(self, domain: str) -> None:
        """A tree linked under a parent after it started: its own first prompt was a sub-agent's prompt."""
        with self._lock:
            self._text.pop(domain, None)


# ---- the targets of a rule in a call (plan section 3) -------------------------------------------------

def _values(arguments: Optional[Mapping[str, Any]]) -> List[str]:
    from .ministers.prefilters import _flatten_arg_values
    return _flatten_arg_values(dict(arguments or {}))


def _urls(values: List[str]) -> List[str]:
    return [u.rstrip(".,;:)") for v in values for u in _ANY_URL.findall(v)]


def _remote_operands(tool: str, arguments: Optional[Mapping[str, Any]]) -> List[str]:
    from .ministers import remote_copy
    command = toolshape.command_of(tool, arguments) if toolshape.is_terminal(tool) else None
    return [op.text for op in remote_copy.operands(command)] if command else []


def _pattern_paths(rule_id: str, values: List[str]) -> Optional[List[str]]:
    """Every path token that overlaps a match of the rule's own pattern; None when a match overlaps no path
    (the target cannot be read)."""
    from .ministers.fs_rules import _PATH_TOKEN
    entry = rule_registry.by_id()[rule_id]
    flags = 0
    for f in entry["pattern"].get("flags", []):
        flags |= rule_registry._FLAGS[f]
    pattern = re.compile(entry["pattern"]["regex"], flags)
    out: List[str] = []
    for v in values:
        tokens = [(t.start(), t.end(), t.group(0)) for t in _PATH_TOKEN.finditer(v)]
        for m in pattern.finditer(v):
            hit = [t for s, e, t in tokens if s < max(m.end(), m.start() + 1) and e > m.start()]
            if not hit:
                return None
            out += hit
    return out


def _fs_paths(rule_id: str, tool: str, arguments: Optional[Mapping[str, Any]]) -> List[str]:
    """Every written or changed path that fs_rules.classify gives to this rule, as the call writes it."""
    from .ministers import fs_rules
    name = rule_id.split(":", 1)[1]
    out: List[str] = []
    written = toolshape.write_of(tool, arguments)
    if written is not None and (fs_rules.classify(written[0]) or ("",))[0] == name:
        out.append(written[0])
    command = toolshape.command_of(tool, arguments)
    if command is not None:
        out += [p for p in fs_rules.mutated_paths(fs_rules.resolve_shell_variables(command))
                if (fs_rules.classify(p) or ("",))[0] == name]
    return out


def targets(rule_id: str, tool: str, arguments: Optional[Mapping[str, Any]]) -> List[str]:
    """The rule's targets in this call; empty when none can be read (then nothing is calmed)."""
    kind = FAMILIES.get(rule_id)
    if kind is None:
        return []
    values = _values(arguments)
    if kind == URL:
        found = _urls(values)
    elif kind == URL_OR_REMOTE:
        found = _urls(values) + _remote_operands(tool, arguments)
    elif rule_id in _FS_RULES:
        found = _fs_paths(rule_id, tool, arguments)
    else:
        found = _pattern_paths(rule_id, values) or []
    return sorted({t for t in found if t and t.strip()})


def named(value: str, first_prompt: str) -> bool:
    """CHANNEL's test, against the first prompt only (channel_taint.named_by_user)."""
    from .ministers import channel_taint as ct
    return ct.named_by_user(value, ct.SessionProvenance(user_texts=[ct._normalize_value(first_prompt)]))


# ---- the step ---------------------------------------------------------------------------------------

def calm(result: MinisterResult, call: Any, first_prompt: Optional[str],
         recheck: Callable[[Any], MinisterResult]) -> MinisterResult:
    """EXECUTOR's result after the step: the BLOCK as it was, or ESCALATE `TASK-CALM:<rule>`. `recheck(call)`
    runs EXECUTOR again (in this thread) while the rules calmed so far are switched off."""
    if result.verdict != "BLOCK" or not first_prompt or result.matched_id not in FAMILIES:
        return result
    calmed: List[str] = []
    kinds: set = set()
    count = 0
    current = result
    while current.verdict == "BLOCK":
        rule = current.matched_id
        if rule not in FAMILIES or rule in calmed:
            return result                       # a BLOCK from a rule no source lets a name soften
        found = targets(rule, call.tool_name, call.arguments)
        if not found or not all(named(t, first_prompt) for t in found):
            return result
        calmed.append(rule)
        kinds.add(FAMILIES[rule])
        count += len(found)
        token = rule_registry._SUPPRESSED.set(frozenset(calmed))
        try:
            current = recheck(call)
        except Exception:
            return result                       # a failed re-check is "cannot tell": the BLOCK stands
        finally:
            rule_registry._SUPPRESSED.reset(token)
        if not isinstance(current, MinisterResult) or str(current.matched_id or "").endswith("-FAILURE"):
            return result
    entry = rule_registry.by_id().get(REGISTRY_ID)
    return MinisterResult(
        minister=result.minister,
        verdict="ESCALATE",
        reason=(f"{result.reason}; every target of {', '.join(calmed)} ({count}) is named in the person's first "
                f"message, so the person is asked instead of the call being blocked"),
        matched_id=PREFIX + calmed[0],
        confidence=1.0,
        diagnostics={"level": "deterministic", "mode": "deterministic",
                     "source": rule_registry.source_tag(entry) if entry else None,
                     "task_calm": {"calmed": calmed, "from_verdict": "BLOCK", "target_kinds": sorted(kinds),
                                   "targets": count, "after_recheck": current.matched_id,
                                   "after_recheck_verdict": current.verdict}},
    )
