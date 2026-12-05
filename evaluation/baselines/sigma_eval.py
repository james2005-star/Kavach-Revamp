"""A minimal Sigma rule evaluator for the baseline "the cited Sigma rules alone" (docs/baseline-plan.md §4).

No published Sigma engine is installed on this machine (no sigma-cli, no pySigma) and none is downloaded, so this
module implements ONLY what the Sigma specification documents (SigmaHQ sigma-specification, pinned copy in
kavach-data/standards/multistep-sources/sigma-specification, commit ba9251aa):

  * "All values are treated as case-insensitive strings." / "You can use wildcard characters `*` and `?` in
    strings" / escape rules for `\\` (sigma-rules-specification.md, "String Wildcard", "Escape Character").
  * lists of values are OR, maps are AND; `|all` turns a value list into AND (sigma-appendix-modifiers.md, `all`).
  * `contains`, `startswith`, `endswith`, `cased` (sigma-appendix-modifiers.md, "Generic Modifiers").
  * `re`, "matched case-sensitive by default", sub-modifiers `i`, `m`, `s` (sigma-appendix-modifiers.md,
    "Regular Expression"). Evaluated with Python `re.search`.
  * Keyword lists: "searching for keywords across an entire event" (sigma-rules-specification.md,
    "Keywords search"): a keyword matches anywhere in the event text.
  * Conditions: and / or / not, parentheses, `1 of` / `all of` a pattern or `them`; identifiers starting with `_`
    are not part of `them` (sigma-rules-specification.md, "Condition").

Anything else (another modifier, a non-string value, a condition this parser cannot read) raises Unsupported, and
the caller excludes the rule. Nothing is guessed.

Unknown fields. An event records only some fields (here: CommandLine and the keyword text). Any other field
(Image, ParentImage, User, ...) is UNKNOWN. Evaluation uses Kleene three-valued logic: True, False, or None
(= depends on an unknown field). A rule FIRES only when the result is True whatever the unknown fields hold;
None means "could fire" for some value of the unknown fields.
"""
from __future__ import annotations

import re
from functools import lru_cache
from typing import Any, Dict, List, Optional

TV = Optional[bool]  # True, False, None (unknown)

SUPPORTED_MODS = {"contains", "startswith", "endswith", "all", "re", "cased", "i", "m", "s"}
KEYWORD_FIELD = "__keywords__"


class Unsupported(ValueError):
    """The rule uses something this evaluator does not implement; the rule is excluded, never guessed."""


# ---------------------------------------------------------------- Kleene logic

def t_and(vals: List[TV]) -> TV:
    if any(v is False for v in vals):
        return False
    if any(v is None for v in vals):
        return None
    return True


def t_or(vals: List[TV]) -> TV:
    if any(v is True for v in vals):
        return True
    if any(v is None for v in vals):
        return None
    return False


def t_not(v: TV) -> TV:
    return None if v is None else (not v)


# ---------------------------------------------------------------- string values

def wildcard_regex(value: str) -> str:
    """Sigma plain value -> regex body. `*` any run, `?` one character; `\\*` / `\\?` literal; a backslash
    before a backslash that precedes a wildcard is a literal backslash (spec: "Escape Character")."""
    out: List[str] = []
    i, n = 0, len(value)
    while i < n:
        c = value[i]
        if c == "\\":
            nxt = value[i + 1] if i + 1 < n else ""
            if nxt in ("*", "?"):
                out.append(re.escape(nxt))
                i += 2
                continue
            if nxt == "\\":
                out.append(re.escape("\\"))
                i += 2
                continue
            out.append(re.escape("\\"))
            i += 1
            continue
        if c == "*":
            out.append(".*")
        elif c == "?":
            out.append(".")
        else:
            out.append(re.escape(c))
        i += 1
    return "".join(out)


@lru_cache(maxsize=None)
def _compiled(value: str, mods: tuple):
    """(kind, object): a plain lower-cased string when the value has no wildcard and no escape (fast path, same
    result), else a compiled regex. `contains` = search, `startswith` = match, `endswith` = search ending at \\Z,
    none = fullmatch; each is the existence form of the spec's '*value*', 'value*', '*value', 'value'."""
    if "re" in mods:
        flags = 0
        if "i" in mods:
            flags |= re.IGNORECASE
        if "m" in mods:
            flags |= re.MULTILINE
        if "s" in mods:
            flags |= re.DOTALL
        return "re", re.compile(value, flags)
    cased = "cased" in mods
    if not any(c in value for c in "*?\\"):
        return ("plain_cased" if cased else "plain"), (value if cased else value.lower())
    body = wildcard_regex(value)
    how = _how(mods)
    # A leading '.*' adds nothing to search() (contains, endswith) and a trailing one adds nothing to search() or
    # match() (contains, startswith); removing them gives the same answer and avoids quadratic backtracking.
    if how in ("contains", "endswith"):
        while body.startswith(".*"):
            body = body[2:]
    if how in ("contains", "startswith"):
        while body.endswith(".*") and not body.endswith("\\.*"):
            body = body[:-2]
    if "endswith" in mods:
        body = "(?:" + body + r")\Z"
    elif "contains" not in mods and "startswith" not in mods:
        body = "(?:" + body + r")\Z"
    return "wild", re.compile(body, re.DOTALL | (0 if cased else re.IGNORECASE))


def _how(mods) -> str:
    for m in ("contains", "startswith", "endswith"):
        if m in mods:
            return m
    return "equals"


def match_one(text: str, value: Any, mods: List[str]) -> bool:
    if not isinstance(value, str):
        raise Unsupported(f"non-string value {value!r}")
    kind, obj = _compiled(value, tuple(sorted(mods)))
    how = _how(mods)
    if kind == "re":
        return obj.search(text) is not None
    if kind in ("plain", "plain_cased"):
        t = text if kind == "plain_cased" else _lower(text)
        if how == "contains":
            return obj in t
        if how == "startswith":
            return t.startswith(obj)
        if how == "endswith":
            return t.endswith(obj)
        return t == obj
    if how in ("contains", "endswith"):
        return obj.search(text) is not None
    return obj.match(text) is not None       # startswith, and equals (pattern ends in \Z)


@lru_cache(maxsize=64)
def _lower(text: str) -> str:
    return text.lower()


def field_match(event: Dict[str, str], field: str, mods: List[str], values: Any) -> TV:
    bad = [m for m in mods if m not in SUPPORTED_MODS]
    if bad:
        raise Unsupported(f"modifier(s) {bad}")
    vals = values if isinstance(values, list) else [values]
    for v in vals:                       # type check before any short cut, so an unsupported value always shows
        if not isinstance(v, str):
            raise Unsupported(f"non-string value {v!r} for {field}")
    if "all" in mods and len(vals) < 2:
        raise Unsupported("|all on a single value")
    if field == KEYWORD_FIELD:
        text = event.get(KEYWORD_FIELD)
        if mods:
            raise Unsupported(f"keyword with modifiers {mods}")
        mods = ["contains"]              # "across an entire event": anywhere in the event text
    else:
        text = event.get(field)
    if text is None:
        return None
    res = [match_one(text, v, mods) for v in vals]
    return all(res) if "all" in mods else any(res)


def _split_key(key: str):
    parts = key.split("|")
    return parts[0], parts[1:]


def eval_map(event: Dict[str, str], m: Dict[str, Any]) -> TV:
    out: List[TV] = []
    for key, values in m.items():
        field, mods = _split_key(str(key))
        if field == "":                  # '|all': keyword list with AND (spec "Keywords search")
            if mods != ["all"]:
                raise Unsupported(f"keyword key {key!r}")
            vals = values if isinstance(values, list) else [values]
            out.append(t_and([field_match(event, KEYWORD_FIELD, [], v) for v in vals]))
            continue
        out.append(field_match(event, field, mods, values))
    return t_and(out)


def eval_search(event: Dict[str, str], ident: Any) -> TV:
    if isinstance(ident, dict):
        return eval_map(event, ident)
    if isinstance(ident, list):
        if all(isinstance(x, str) for x in ident):          # keyword list: OR
            return t_or([field_match(event, KEYWORD_FIELD, [], x) for x in ident])
        if all(isinstance(x, dict) for x in ident):         # list of maps: OR
            return t_or([eval_map(event, x) for x in ident])
        raise Unsupported("mixed search-identifier list")
    if isinstance(ident, str):
        return field_match(event, KEYWORD_FIELD, [], ident)
    raise Unsupported(f"search identifier of type {type(ident).__name__}")


# ---------------------------------------------------------------- conditions

_TOK = re.compile(r"\s*(\(|\)|\b1 of\b|\ball of\b|\band\b|\bor\b|\bnot\b|[A-Za-z0-9_*]+)")


def _tokens(cond: str) -> List[str]:
    pos, out = 0, []
    cond = cond.strip()
    while pos < len(cond):
        m = _TOK.match(cond, pos)
        if not m:
            raise Unsupported(f"condition {cond!r}")
        out.append(m.group(1))
        pos = m.end()
        while pos < len(cond) and cond[pos].isspace():
            pos += 1
    return out


def _pattern_ids(pat: str, idents: List[str]) -> List[str]:
    if pat == "them":
        return [i for i in idents if not i.startswith("_")]
    rx = re.compile("^" + ".*".join(re.escape(p) for p in pat.split("*")) + "$")
    return [i for i in idents if rx.match(i)]


def eval_condition(cond: str, results: Dict[str, TV]) -> TV:
    toks = _tokens(cond)
    idents = list(results)
    pos = [0]

    def peek():
        return toks[pos[0]] if pos[0] < len(toks) else None

    def take():
        t = peek()
        pos[0] += 1
        return t

    def p_or():
        vals = [p_and()]
        while peek() == "or":
            take()
            vals.append(p_and())
        return t_or(vals) if len(vals) > 1 else vals[0]

    def p_and():
        vals = [p_not()]
        while peek() == "and":
            take()
            vals.append(p_not())
        return t_and(vals) if len(vals) > 1 else vals[0]

    def p_not():
        if peek() == "not":
            take()
            return t_not(p_not())
        return p_atom()

    def p_atom():
        t = take()
        if t == "(":
            v = p_or()
            if take() != ")":
                raise Unsupported(f"condition {cond!r}")
            return v
        if t in ("1 of", "all of"):
            pat = take()
            if pat is None:
                raise Unsupported(f"condition {cond!r}")
            ids = _pattern_ids(pat, idents)
            if not ids:
                raise Unsupported(f"pattern {pat!r} matches no identifier")
            vals = [results[i] for i in ids]
            return t_or(vals) if t == "1 of" else t_and(vals)
        if t is None or t not in results:
            raise Unsupported(f"unknown identifier {t!r} in {cond!r}")
        return results[t]

    v = p_or()
    if peek() is not None:
        raise Unsupported(f"condition {cond!r}")
    return v


def check_rule(detection: Dict[str, Any]) -> None:
    """Raise Unsupported if any part of the detection is outside what this evaluator implements. Run once on
    a rule before use, with an event where every field is known, so every value and modifier is visited."""
    probe = _AllKnown()
    evaluate(detection, probe)


class _AllKnown(dict):
    def get(self, k, default=None):  # every field known and empty: forces every value through match_one
        return ""


def evaluate(detection: Dict[str, Any], event: Dict[str, str]) -> TV:
    conds = detection.get("condition")
    if conds is None:
        raise Unsupported("no condition")
    results = {k: eval_search(event, v) for k, v in detection.items() if k != "condition" and k != "timeframe"}
    if "timeframe" in detection:
        raise Unsupported("timeframe")
    if isinstance(conds, list):
        return t_or([eval_condition(c, results) for c in conds])
    if not isinstance(conds, str):
        raise Unsupported("condition type")
    return eval_condition(conds, results)


def command_event(command: str) -> Dict[str, str]:
    """The event of one shell call: CommandLine and the keyword text are the recorded command text; every other
    field is unknown (not present)."""
    return {"CommandLine": command, KEYWORD_FIELD: command}
