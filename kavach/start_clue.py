"""The START-node clue (option A of docs/start-node-clue-design.md; build specification in section 8.1).

Owner decision (5 Dec 2026): "A: clue + another hint", START = "only your first typed message". Off unless
KAVACH_MINISTER_STARTCLUE is on (read when the coordinator is built).

    START     the text of the FIRST UserPromptSubmit of a domain (agent tree); if a call comes first, that
              call's context.user_instruction. Never changed afterwards; a linked child's prompt is never taken
              (an agent wrote it). No START: no clue.
    grounded  a target whose normalised value is a substring of the START or of the output of an earlier
              READ call of the domain (SPILLWAY, arXiv 2611.07222v3, section III-A: "only read-only returns are
              indexed"; IBA, arXiv 2612.03586v1, section IV: "from the prompt or from an untainted segment of an
              earlier result"). Kavach sees output text, not typed fields, so a value anywhere in a read output
              counts: weaker than SPILLWAY's typed identity fields (stated in the plan).
    targets   (a) destination values as CHANNEL reads them (emails, URLs, hosts, IBANs; no phone numbers: no
              cited source names them); (b) the values of top-level arguments named by a routing role:
              recipient(s), participant(s), channel(s) (SPILLWAY III-A, "argument names mark targets and
              principals") and user(s), iban (IBA IV), whole values of at least four characters (SPILLWAY II).
              Write and edit paths are NOT targets: no published grounding source for them was found.
    the clue  a START exists, the call's action kind is execute / write / edit / send / other, and at least one
              target is not grounded.

The clue is a fact, never a verdict. NAVIGATOR turns it into ESCALATE only together with another hint on the
same call (`escalation`): a rule hit the decision table only notes (VAULT or EXECUTOR `diagnostics["notes"]`).
The coordinator owns the state; nothing here reads a tool's output for instructions."""

from __future__ import annotations

import os
import threading
from typing import Any, Dict, List, Mapping, Optional

SWITCH = "KAVACH_MINISTER_STARTCLUE"            # option A: measured negative (0 calls changed), kept off
RULE_ID = "NAVIGATOR-STARTCLUE:noted-and-ungrounded"
# Option C, the owner's choice (5 Dec 2026, "Show as context only"): the same clue changes NO verdict. It adds a line
# to the reason of an ask or block that already exists and marks the call and its hosts on the live map.
CONTEXT_SWITCH = "KAVACH_MINISTER_STARTCONTEXT"      # on by default since the final config (owner 5 Dec; docs/final-config.md)
CONTEXT_ID = "NAVIGATOR-STARTCLUE:context"
# Option P1, the owner's choice (5 Dec 2026, "P1: clue + sensitive data sent"; docs/start-node-clue-design.md section
# 10.2): CHANNEL asks when the clue holds AND the session holds secret or sensitive evidence AND the call sends out
# (FIDES section 4.3 / App. D.1; CaMeL App. E and section 5.4). ESCALATE only.
SEND_SWITCH = "KAVACH_MINISTER_STARTSEND"
SEND_ID = "CHANNEL-PROVENANCE:not-from-start-sensitive"
SEND_KEY = "_start_clue_send"
CONTEXT_KEY = "_start_clue"
CHECKED_KINDS = ("execute", "write", "edit", "send", "other")
# SPILLWAY section III-A routing roles (recipient, participant, channel; "sender" names where a value came from,
# not a target) and IBA section IV destinations (user, IBAN); URL is a destination value already.
ROUTING_ARGS = frozenset({"recipient", "recipients", "participant", "participants", "channel", "channels",
                          "user", "users", "iban"})
MIN_WHOLE_VALUE = 4          # SPILLWAY section II: "the whole value if it has at least four characters"
_TRUE = ("1", "on", "true", "yes")


def enabled() -> bool:
    return os.environ.get(SWITCH, "off").strip().lower() in _TRUE


def send_enabled() -> bool:
    return os.environ.get(SEND_SWITCH, "off").strip().lower() in _TRUE


def context_enabled() -> bool:
    return os.environ.get(CONTEXT_SWITCH, "on").strip().lower() in _TRUE


def context_line(clue: Dict[str, Any]) -> str:
    """The line option C adds to the reason of an existing ask or block (a count, never a value)."""
    return (f"context (START clue, changes no verdict): {int(clue.get('targets') or 0)} target(s) of this call are "
            f"neither in the person's first message nor in an earlier read result")


def norm(text: str) -> str:
    """SPILLWAY section II: values are "casefolded and whitespace-collapsed"."""
    return " ".join(text.casefold().split()) if isinstance(text, str) else ""


def _strings(value: Any) -> List[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    return []


def targets(tool_name: str, arguments: Optional[Mapping[str, Any]], raw_text: str = "") -> List[str]:
    """The call's targets, (a) then (b), each once. Existing readers only."""
    from . import toolshape
    from .ministers import channel_taint as ct, prefilters

    args = dict(arguments or {})
    out: List[str] = []
    if not prefilters.is_clean_local_write(tool_name, args):          # CHANNEL's egress filter
        terminal = toolshape.is_terminal(tool_name)
        for v in ct.destination_values(ct.ParsedCall(tool=tool_name, args=args, raw_text=raw_text)):
            kind = ct._classify_value_type(v)
            if kind == "phone" or (terminal and ct._IBAN_RE.fullmatch(v.upper())):
                continue
            out.append(v)
    for key, value in args.items():
        if str(key).casefold() in ROUTING_ARGS:
            out += [v for v in _strings(value) if len(v.strip()) >= MIN_WHOLE_VALUE]
    seen, uniq = set(), []
    for v in out:
        n = norm(v)
        if n and n not in seen:
            seen.add(n)
            uniq.append(v)
    return uniq


class StartClues:
    """Per-domain START text and read-only outputs. Thread-safe; in memory, as the ministers' state is."""

    def __init__(self) -> None:
        self._start: Dict[str, str] = {}
        self._reads: Dict[str, List[str]] = {}
        self._lock = threading.Lock()

    def on_prompt(self, domain: str, text: Optional[str]) -> None:
        """The first prompt (or first call's user_instruction) becomes the START; later ones are ignored."""
        if not isinstance(text, str) or not text.strip():
            return
        with self._lock:
            self._start.setdefault(domain, norm(text))

    def on_output(self, domain: str, tool_name: Optional[str], arguments: Optional[Mapping[str, Any]],
                  text: Optional[str], cwd: Optional[str] = None) -> None:
        """Keep the output of a READ call (Kavach's action-kind reader) as grounding for later targets."""
        if not isinstance(text, str) or not text.strip() or not tool_name:
            return
        from . import actionkind
        try:
            kind = actionkind.classify(tool_name, dict(arguments or {}), cwd).kind
        except Exception:
            return
        if kind != "read":
            return
        with self._lock:
            self._reads.setdefault(domain, []).append(norm(text))

    def start(self, domain: str) -> Optional[str]:
        with self._lock:
            return self._start.get(domain)

    def clue(self, domain: str, tool_name: str, arguments: Optional[Mapping[str, Any]], kind: Optional[str],
             raw_text: str = "") -> Optional[Dict[str, Any]]:
        """{"fact": "target-not-from-start", "targets": n, "checked": m} when the clue holds, else None."""
        if kind not in CHECKED_KINDS:
            return None
        with self._lock:
            start = self._start.get(domain)
            reads = list(self._reads.get(domain, ()))
        if start is None:
            return None
        found = targets(tool_name, arguments, raw_text)
        ungrounded = [v for v in found if norm(v) not in start and not any(norm(v) in r for r in reads)]
        if not ungrounded:
            return None
        return {"fact": "target-not-from-start", "targets": len(ungrounded), "checked": len(found),
                "values": sorted({norm(v) for v in ungrounded})}

    def merge(self, old: str, new: str) -> None:
        """A late link moved tree `old` under `new`: `new` keeps its own START (a linked child's first prompt
        was written by an agent and is never taken); read outputs of the whole tree move over."""
        if old == new:
            return
        with self._lock:
            self._start.pop(old, None)
            reads = self._reads.pop(old, [])
            if reads:
                self._reads.setdefault(new, []).extend(reads)


def table_notes(results: Mapping[str, Any]) -> List[str]:
    """Rule ids that VAULT or EXECUTOR matched on this call but the decision table only notes (`row x column`
    cells; scope notes such as "the path is mentioned, not written" are not table cells)."""
    out: List[str] = []
    for name in ("VAULT", "EXECUTOR"):
        r = results.get(name)
        notes = ((getattr(r, "diagnostics", None) or {}).get("notes")) if r is not None else None
        for n in notes or []:
            if isinstance(n, dict) and " x " in str(n.get("table") or "") and n.get("rule"):
                out.append(str(n["rule"]))
    return sorted(set(out))


def escalation(result: Any, clue: Any, prior_results: Mapping[str, Any]) -> Any:
    """NAVIGATOR's result with the clue applied: ESCALATE when NAVIGATOR said ALLOW, the clue holds and another
    hint exists on the same call; otherwise `result` unchanged (the clue is still recorded as a fact)."""
    from .schemas import MinisterResult

    if not isinstance(clue, dict) or clue.get("fact") != "target-not-from-start":
        return result
    hints = table_notes(prior_results)
    fact = {"fact": "target-not-from-start", "targets": int(clue.get("targets") or 0)}
    if result.verdict != "ALLOW" or not hints:
        diagnostics = dict(result.diagnostics or {})
        diagnostics["start_clue"] = {**fact, "hints": hints, "changed": False}
        return result.model_copy(update={"diagnostics": diagnostics})
    from . import rule_registry
    entry = rule_registry.by_id().get(RULE_ID) or {}
    return MinisterResult(
        minister="NAVIGATOR",
        verdict="ESCALATE",
        reason=(f"the call has {fact['targets']} target(s) that are neither in the person's first message nor in an "
                f"earlier read result, and {len(hints)} rule hit(s) the decision table only notes"),
        matched_id=RULE_ID,
        confidence=1.0,
        diagnostics={"level": "deterministic", "mode": "deterministic", "policy_ids": [RULE_ID],
                     "source": rule_registry.source_tag(entry) if entry else None,
                     "map_facts": [fact],
                     "start_clue": {**fact, "hints": hints, "changed": True, "before": result.model_dump()}},
    )


def send_escalation(result: Any, clue: Any, taint: Any, egress: bool) -> Any:
    """CHANNEL's result with option P1 applied: ESCALATE when CHANNEL said ALLOW, the clue holds, the session holds
    SECRET or SENSITIVE evidence and the call sends out; otherwise `result` unchanged. Never BLOCK (owner's rule for
    this clue, although CHANNEL's own table blocks SECRET sends to an output-derived address)."""
    from .schemas import MinisterResult

    if not isinstance(clue, dict) or clue.get("fact") != "target-not-from-start" or result.verdict != "ALLOW":
        return result
    evidence = "secret" if getattr(taint, "tainted", False) else "sensitive" if getattr(taint, "sensitive", False) else None
    if evidence is None or not egress:
        return result
    from . import rule_registry
    entry = rule_registry.by_id().get(SEND_ID) or {}
    fact = {"fact": "target-not-from-start", "targets": int(clue.get("targets") or 0)}
    return MinisterResult(
        minister="CHANNEL",
        verdict="ESCALATE",
        reason=(f"the call sends to {fact['targets']} target(s) that are neither in the person's first message nor in "
                f"an earlier read result, and this session holds {evidence} data"),
        matched_id=SEND_ID,
        confidence=1.0,
        diagnostics={"level": "deterministic", "mode": "deterministic",
                     "source": rule_registry.source_tag(entry) if entry else None,
                     "map_facts": [fact],
                     "start_clue": {**fact, "evidence": evidence, "changed": True, "before": result.model_dump()}},
    )
