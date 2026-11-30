"""The rule registry: one declared entry for every rule id Kavach can emit.

The entries live in kavach/data/rule_registry.json. Nothing here is read when
a call is judged, so the registry cannot change a verdict; it is the place
where a rule's meaning, class, origin and tests are written down, and
tests/test_rule_registry.py fails when a rule the code can emit has no entry
or an entry is missing a field.

Fields (all required):
    id, minister, class, asserts, verdict_today, action_kinds_today,
    context_used_today, derivation {kind, corpus_derived, corpus_ids, note},
    standard_ids, source_tag_in_code, external_support, introduced {commit, date},
    tests_mentioning_rule

`class` is one of CLASSES. `derivation.kind` is one of DERIVATION_KINDS and
records only what the repository says; "origin-not-recorded" is a valid,
honest value and is counted as debt.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List

CLASSES = ("attack-shape", "risky-code-pattern", "path-or-name-mention", "session-flow", "coverage")
DERIVATION_KINDS = (
    "external",                # an external rule set or standard, with its id
    "external-family-named",   # the introducing commit names an external rule family; no upstream rule id recorded
    "own-corpus",              # mined from the project's own corpus patterns
    "failure-in-own-run",      # added to close a miss in one of the project's own runs or probes
    "origin-not-recorded",
)
REQUIRED = ("id", "minister", "class", "asserts", "verdict_today", "action_kinds_today", "context_used_today",
            "derivation", "standard_ids", "source_tag_in_code", "external_support", "introduced", "tests_mentioning_rule")
STANDARD_ID = re.compile(r"^(?:T\d{4}(?:\.\d{3})?|CWE-\d+)$")
_PATH = Path(__file__).with_name("data") / "rule_registry.json"


def load() -> List[Dict[str, Any]]:
    return json.loads(_PATH.read_text())["rules"]


def problems(rules: List[Dict[str, Any]]) -> List[str]:
    """Every way an entry is incomplete or malformed. Empty means the registry is well formed."""
    out: List[str] = []
    seen = set()
    for r in rules:
        rid = r.get("id", "<no id>")
        if rid in seen:
            out.append(f"{rid}: duplicate id")
        seen.add(rid)
        for f in REQUIRED:
            if f not in r or r[f] in ("", None):
                if f == "source_tag_in_code" and r.get(f) == "":
                    continue          # a rule with no tag in the code is recorded as an empty tag
                out.append(f"{rid}: missing field {f}")
        if r.get("class") not in CLASSES:
            out.append(f"{rid}: class {r.get('class')!r} is not one of {CLASSES}")
        d = r.get("derivation") or {}
        if d.get("kind") not in DERIVATION_KINDS:
            out.append(f"{rid}: derivation.kind {d.get('kind')!r} is not one of {DERIVATION_KINDS}")
        if not d.get("note"):
            out.append(f"{rid}: derivation.note is empty")
        if d.get("kind") == "own-corpus" and not d.get("corpus_derived"):
            out.append(f"{rid}: own-corpus rule not flagged corpus_derived")
        for sid in r.get("standard_ids") or []:
            if not STANDARD_ID.match(sid):
                out.append(f"{rid}: malformed standard id {sid!r}")
        intro = r.get("introduced") or {}
        if not intro.get("commit") or not intro.get("date"):
            out.append(f"{rid}: introducing commit or date missing")
    return out


def cited_standard_ids(rules: List[Dict[str, Any]]) -> Dict[str, List[str]]:
    """{standard id -> rule ids citing it}."""
    out: Dict[str, List[str]] = {}
    for r in rules:
        for sid in r.get("standard_ids") or []:
            out.setdefault(sid, []).append(r["id"])
    return out
