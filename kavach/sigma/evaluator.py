"""A Sigma rule evaluator: the documented parts of the Sigma specification, nothing else.

Moved from branch `baselines` (evaluation/baselines/sigma_eval.py, 5 Dec 2026) into Kavach, with two additions
marked below (partly known values, `cidr`). Specification: SigmaHQ sigma-specification, pinned copy in
kavach-data/standards/multistep-sources/sigma-specification, commit ba9251aa.

  * sigma-rules-specification.md "String Wildcard" / "Escape Character": "All values are treated as
    case-insensitive strings"; `*` and `?` wildcards; `\\` escapes.
  * Lists of values are OR, maps are AND; `|all` turns a value list into AND (sigma-appendix-modifiers.md, `all`).
  * `contains`, `startswith`, `endswith`, `cased` ("Values are applied case sensitively. Default Sigma behavior
    is case-insensitive matching.") (sigma-appendix-modifiers.md, "Generic Modifiers").
  * `re`: "Regex is matched case-sensitive by default"; sub-modifiers `i`, `m`, `s` (sigma-appendix-modifiers.md,
    "Regular Expression"). Evaluated with Python `re.search`.
  * `cidr` (addition): "The value is handled as an IP CIDR by backends" (sigma-appendix-modifiers.md); checked
    with Python `ipaddress`.
  * Keyword lists: "searching for keywords across an entire event" (sigma-rules-specification.md, "Keywords").
  * Conditions: and / or / not, parentheses, `1 of` / `all of` a pattern or `them`; identifiers starting with
    `_` are not part of `them` (sigma-rules-specification.md, "Condition").

Anything else raises Unsupported and the caller does not use the rule. Nothing is guessed.

Unknown fields. An event holds only the fields a Kavach reader yields; any other field is UNKNOWN. Kleene
three-valued logic: True, False, or None (= depends on something unknown). A rule FIRES only when the result is
True whatever the unknown parts hold.

Partly known values (addition). A value can be a `Partial`: known text pieces with unknown gaps between them
(for example a program found by PATH search, whose directory is unknown: `Partial([None, "/perl"])`; or a command
line with a word holding an unresolved `$x`). A test on it is True or False only where the known pieces decide it
for every possible gap content; otherwise None.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Dict, List, Optional, Tuple, Union

TV = Optional[bool]  # True, False, None (unknown)

SUPPORTED_MODS = {"contains", "startswith", "endswith", "all", "re", "cased", "i", "m", "s", "cidr"}
KEYWORD_FIELD = "__keywords__"


class Unsupported(ValueError):
    """The rule uses something this evaluator does not implement; the rule is excluded, never guessed."""


@dataclass(frozen=True)
class Partial:
    """Known text pieces (str) and unknown gaps (None), in order. Adjacent pieces are already merged."""
    parts: Tuple[Optional[str], ...]

    @staticmethod
    def of(parts: List[Optional[str]]) -> "Union[str, Partial]":
        merged: List[Optional[str]] = []
        for p in parts:
            if p is None:
                if not merged or merged[-1] is not None:
                    merged.append(None)
            elif p == "":
                continue
            elif merged and merged[-1] is not None:
                merged[-1] = merged[-1] + p
            else:
                merged.append(p)
        if None not in merged:
            return "".join(merged)        # fully known
        return Partial(tuple(merged))

    def known(self) -> List[str]:
        return [p for p in self.parts if p is not None]


Value = Union[str, Partial]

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


def _how(mods) -> str:
    for m in ("contains", "startswith", "endswith"):
        if m in mods:
            return m
    return "equals"


@lru_cache(maxsize=None)
def _compiled(value: str, mods: tuple):
    """(kind, object). `re`: the value as a regex. Otherwise a plain string (no wildcard) lower-cased unless
    `cased`, or a regex built from the wildcards: contains = search, startswith = match, endswith = search to the
    end, none = full match (the existence forms of '*value*', 'value*', '*value', 'value')."""
    if "re" in mods:
        flags = (re.IGNORECASE if "i" in mods else 0) | (re.MULTILINE if "m" in mods else 0) | (re.DOTALL if "s" in mods else 0)
        return "re", re.compile(value, flags)
    cased = "cased" in mods
    if not any(c in value for c in "*?\\"):
        return ("plain_cased" if cased else "plain"), (value if cased else value.lower())
    body = wildcard_regex(value)
    how = _how(mods)
    if how in ("contains", "endswith"):
        while body.startswith(".*"):
            body = body[2:]
    if how in ("contains", "startswith"):
        while body.endswith(".*") and not body.endswith("\\.*"):
            body = body[:-2]
    if how in ("endswith", "equals"):
        body = "(?:" + body + r")\Z"
    return "wild", re.compile(body, re.DOTALL | (0 if cased else re.IGNORECASE))


def _match_text(text: str, kind: str, obj, how: str) -> bool:
    if kind == "re":
        return obj.search(text) is not None
    if kind in ("plain", "plain_cased"):
        t = text if kind == "plain_cased" else text.lower()
        if how == "contains":
            return obj in t
        if how == "startswith":
            return t.startswith(obj)
        if how == "endswith":
            return t.endswith(obj)
        return t == obj
    if how in ("contains", "endswith"):
        return obj.search(text) is not None
    return obj.match(text) is not None


def _cidr(text: str, value: str) -> bool:
    try:
        return ipaddress.ip_address(text) in ipaddress.ip_network(value, strict=False)
    except ValueError:
        return False


def match_one(val: Value, value: Any, mods: List[str]) -> TV:
    if not isinstance(value, str):
        raise Unsupported(f"non-string value {value!r}")
    if "cidr" in mods:
        if isinstance(val, Partial):
            return None
        return _cidr(val, value)
    kind, obj = _compiled(value, tuple(sorted(mods)))
    how = "contains" if kind == "re" else _how(mods)
    if isinstance(val, str):
        return _match_text(val, kind, obj, how)
    # Partial value: decided only by its known pieces.
    parts = val.parts
    if kind == "re" or how == "contains":
        if any(_match_text(p, kind, obj, "contains") for p in val.known()):
            return True
        return None
    if how == "startswith":
        first = parts[0]
        if first is None:
            return None
        if _match_text(first, kind, obj, "startswith"):
            return True
        if kind in ("plain", "plain_cased"):
            f = first if kind == "plain_cased" else first.lower()
            return None if obj.startswith(f) else False   # the gap after `first` could complete the value
        return None
    if how == "endswith":
        last = parts[-1]
        if last is None:
            return None
        if _match_text(last, kind, obj, "endswith"):
            return True
        if kind in ("plain", "plain_cased"):
            t = last if kind == "plain_cased" else last.lower()
            return None if obj.endswith(t) else False      # the gap before `last` could complete the value
        return None
    return None                                             # equals: never decided with a gap


def _as_string(v: Any) -> Any:
    """A map value "is a string or integer value" and "All values are treated as case-insensitive strings"
    (sigma-rules-specification.md, Maps; String Wildcard): an integer is matched as its decimal text. `null` is
    not converted: "The application of these values depends on the target SIEM system" (Null values), so a rule
    using it is not evaluated."""
    return str(v) if isinstance(v, int) and not isinstance(v, bool) else v


def field_match(event: Dict[str, Value], field: str, mods: List[str], values: Any) -> TV:
    bad = [m for m in mods if m not in SUPPORTED_MODS]
    if bad:
        raise Unsupported(f"modifier(s) {bad}")
    vals = [_as_string(v) for v in (values if isinstance(values, list) else [values])]
    for v in vals:
        if not isinstance(v, str):
            raise Unsupported(f"non-string value {v!r} for {field}")
    if "all" in mods and len(vals) < 2:
        raise Unsupported("|all on a single value")
    if field == KEYWORD_FIELD:
        if mods:
            raise Unsupported(f"keyword with modifiers {mods}")
        mods = ["contains"]
    text = event.get(field)
    if text is None:
        return None
    res = [match_one(text, v, mods) for v in vals]
    return t_and(res) if "all" in mods else t_or(res)


def _split_key(key: str):
    parts = key.split("|")
    return parts[0], parts[1:]


def eval_map(event: Dict[str, Value], m: Dict[str, Any]) -> TV:
    out: List[TV] = []
    for key, values in m.items():
        field, mods = _split_key(str(key))
        if field == "":
            if mods != ["all"]:
                raise Unsupported(f"keyword key {key!r}")
            vals = values if isinstance(values, list) else [values]
            out.append(t_and([field_match(event, KEYWORD_FIELD, [], v) for v in vals]))
            continue
        out.append(field_match(event, field, mods, values))
    return t_and(out)


def eval_search(event: Dict[str, Value], ident: Any) -> TV:
    if isinstance(ident, dict):
        return eval_map(event, ident)
    if isinstance(ident, list):
        ident = [_as_string(x) for x in ident]
        if all(isinstance(x, str) for x in ident):
            return t_or([field_match(event, KEYWORD_FIELD, [], x) for x in ident])
        if all(isinstance(x, dict) for x in ident):
            return t_or([eval_map(event, x) for x in ident])
        raise Unsupported("mixed search-identifier list")
    ident = _as_string(ident)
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


class _AllKnown(dict):
    def get(self, k, default=None):   # every field known and empty: every value passes through match_one
        return ""


def check_rule(detection: Dict[str, Any]) -> None:
    """Raise Unsupported if any part of the detection is outside what this evaluator implements."""
    evaluate(detection, _AllKnown())


def evaluate(detection: Dict[str, Any], event: Dict[str, Value]) -> TV:
    conds = detection.get("condition")
    if conds is None:
        raise Unsupported("no condition")
    if "timeframe" in detection:
        raise Unsupported("timeframe")
    results = {k: eval_search(event, v) for k, v in detection.items() if k not in ("condition", "timeframe")}
    if isinstance(conds, list):
        return t_or([eval_condition(c, results) for c in conds])
    if not isinstance(conds, str):
        raise Unsupported("condition type")
    return eval_condition(conds, results)


def fields_of(detection: Dict[str, Any]) -> List[str]:
    """Every event field a detection names (keywords as KEYWORD_FIELD)."""
    out: List[str] = []

    def walk(x):
        if isinstance(x, dict):
            for k, v in x.items():
                f = str(k).split("|")[0]
                out.append(f or KEYWORD_FIELD)
        elif isinstance(x, list):
            for y in x:
                if isinstance(y, str):
                    out.append(KEYWORD_FIELD)
                else:
                    walk(y)
        elif isinstance(x, str):
            out.append(KEYWORD_FIELD)

    for k, v in detection.items():
        if k not in ("condition", "timeframe"):
            walk(v)
    return sorted(set(out))
