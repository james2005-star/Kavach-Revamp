"""No secret value leaves Kavach in a response (correctness-fixes 1c, 6 Dec 2026).

Sources (opened 6 Dec 2026):
  CWE-532 "Insertion of Sensitive Information into Log File": "The product writes sensitive information to a log
          file." https://cwe.mitre.org/data/definitions/532.html
  CWE-209 "Generation of Error Message Containing Sensitive Information": "The product generates an error message
          that includes sensitive information about its environment, users, or associated data."
          https://cwe.mitre.org/data/definitions/209.html

What a secret is: a gitleaks finding (the gitleaks default config, through kavach/ministers/secret_seen.py) in
what the call carries, in what Kavach shows the ministers for it (a run script's content), in its context strings,
or in an observed text. Nothing of ours decides it.

What is done: after the vote, every string of the answer that a rule or a minister built (reasons, diagnostics,
the Tier 2 note, the summary) has each such value replaced by WITHHELD. A piece of a value of PIECE characters or
more is withheld too, because reason builders cut their quotes short. The verdict, who decided, the rule ids and
the caller's own ids are never changed: this step cannot change a decision.

Limit: a secret that gitleaks' default config does not find is not known to be one, and is not withheld here.
"""
from __future__ import annotations

import logging
from typing import Any, List, Mapping, Optional, Sequence, Tuple

log = logging.getLogger("kavach.redact")

WITHHELD = "[secret withheld]"
PIECE = 12                      # Kavach's choice: the shortest piece of a value that is still withheld
# Fields of an answer, and of each minister's result in it, that hold ids and fixed words: set by Kavach, or the
# caller's own ids echoed back. (Not applied deeper: a diagnostics entry may use the same key for other things.)
KEEP = frozenset({"verdict", "decided_by", "session_id", "agent_id", "domain_id", "agent_depth", "matched_id",
                  "minister", "event", "escalation_type", "confidence"})


def _strings(x: Any, out: List[str]) -> None:
    if isinstance(x, str):
        if x.strip():
            out.append(x)
    elif isinstance(x, Mapping):
        for v in x.values():
            _strings(v, out)
    elif isinstance(x, (list, tuple)):
        for v in x:
            _strings(v, out)


def secret_values(calls: Sequence[Any] = (), observed: Optional[Any] = None) -> Tuple[str, ...]:
    """The gitleaks values in the given calls (every string of their arguments and context) and in an observation
    (its text and the strings of its arguments), longest first. Each distinct string is scanned once, as one
    fragment with no file path (so no path allowlist hides a value). Never raises; a finder that fails is logged
    by type name and finds nothing."""
    from .ministers import secret_seen
    strings: List[str] = []
    for call in calls:
        if call is not None:
            _strings(call.arguments, strings)
            _strings(call.context, strings)
    if observed is not None:
        _strings(observed.text, strings)
        _strings(observed.arguments, strings)
    found: dict = {}
    try:
        for s in dict.fromkeys(strings):
            for v in secret_seen.values(secret_seen.observed(s)):
                found.setdefault(v, None)
    except Exception as e:
        log.error("secret finder raised %s; nothing more withheld", type(e).__name__)
    return tuple(sorted(found, key=len, reverse=True))


def text(s: str, values: Sequence[str]) -> str:
    """`s` with every value, and every piece of a value of PIECE characters or more, replaced by WITHHELD."""
    for v in values:
        if not v:
            continue
        if v in s:
            s = s.replace(v, WITHHELD)
        if len(v) < PIECE or len(s) < PIECE:
            continue
        grams = {v[i:i + PIECE] for i in range(len(v) - PIECE + 1)}
        marks: List[Tuple[int, int]] = []
        i = 0
        while i <= len(s) - PIECE:
            if s[i:i + PIECE] in grams:
                start, end = i, i + PIECE
                while end < len(s) and s[end - PIECE + 1:end + 1] in grams:
                    end += 1
                marks.append((start, end))
                i = end
            else:
                i += 1
        for start, end in reversed(marks):
            s = s[:start] + WITHHELD + s[end:]
    return s


def scrub(x: Any, values: Sequence[str]) -> Any:
    """A copy of a JSON-like value with `text` applied to every string in it (dictionary keys too)."""
    if isinstance(x, str):
        return text(x, values)
    if isinstance(x, Mapping):
        return {(text(k, values) if isinstance(k, str) else k): scrub(v, values) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return type(x)(scrub(v, values) for v in x)
    return x


def answer(model: Any, values: Sequence[str]) -> Any:
    """A Decision or ObservationDecision with every secret value withheld. With no values, or when nothing in it
    changes, the same object is returned. Fails closed: if the scrubbed answer cannot be built, the reasons and
    diagnostics are dropped rather than sent as they are."""
    if not values:
        return model
    try:
        before = model.model_dump()
        after = scrub(before, values)
        if after == before:
            return model
        # ids and fixed words are put back exactly as they were: at the top, and in each minister's result
        after.update({k: before[k] for k in KEEP if k in before})
        after["ministers"] = {name: dict(scrub(r, values), **{k: r[k] for k in KEEP if k in r})
                              for name, r in before["ministers"].items()}
        return type(model).model_validate(after)
    except Exception as e:
        log.error("redaction raised %s; reasons and diagnostics dropped", type(e).__name__)
        ministers = {n: r.model_copy(update={"reason": WITHHELD, "diagnostics": {}})
                     for n, r in model.ministers.items()}
        return model.model_copy(update={"reason": WITHHELD, "ministers": ministers, "tier2": None}
                                if hasattr(model, "tier2") else {"reason": WITHHELD, "ministers": ministers})
