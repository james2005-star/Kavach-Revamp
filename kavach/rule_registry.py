"""The rule registry: the declared source of Kavach's rules.

kavach/data/rule_registry.json (schema 2) holds one entry for every rule id Kavach can emit.

* Pattern rules (VAULT-PREFILTER:*, EXECUTOR-PREFILTER:*, EXECUTOR-EXT:*, VAULT-CONTENT:*) are
  LOADED from here: kavach/ministers/prefilters.py builds its tables with `pattern_rules()`. A rule
  that is not `active` (or `extended` with the switch on) does not exist at run time.
* Every other id (path rules, session flow, NAVIGATOR policies, abstentions) is implemented in
  code and DECLARED here; tests/test_rule_registry.py fails if the code can emit an id that has no
  active entry.

Entry fields: id, minister, kind, class, asserts, status, outcome, sources, standard_ids,
verdict_policy, history, introduced, and for pattern rules pattern + tests.

  kind     detection  - claims something about the action is risky; needs a verified external source
           contract   - enforces what the trusted task contract states (scope, approvals, denied tools)
           mechanism  - abstentions, fail-closed results, state markers, pass-through of another verdict
           opt-in     - only active behind an explicit switch (AI evidence, external rule pack)
  status   active | retired | extended (off unless KAVACH_RULESET_EXTENDED is on)
           | switched (off unless the environment variable named in the entry's `switch` field is on;
             used by the Phase 3 rule classes, which can give ESCALATE at most)
  sources  [{source, type, id, name, where, support, term}]: an item of an official standards file
           that was opened; `support` is the sentence or field found there and `term` the expression
           that located it, so a test can find it again. Phase 3 adds three types that point at dated
           copies kept beside the standards files: vendor-doc (a product's own documentation page),
           advisory (an OSV record) and malicious-packages (the OpenSSF malicious-packages data).
  verdict_policy  the row of the decision table (kavach/decision.py) that gives the verdict.
"""

from __future__ import annotations

import json
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

CLASSES = ("attack-shape", "risky-code-pattern", "path-or-name-mention", "session-flow", "coverage")
KINDS = ("detection", "contract", "mechanism", "opt-in")
STATUSES = ("active", "retired", "extended", "switched")
LIVE_STATUSES = ("active", "extended", "switched")
OUTCOMES = ("KEEP", "REWRITE", "RETIRE", "NEW")
SOURCE_TYPES = ("attack", "attack-procedure", "atlas", "cwe", "gitleaks", "sigma", "atomic",
                "vendor-doc", "advisory", "malicious-packages")
REQUIRED = ("id", "minister", "kind", "class", "asserts", "status", "outcome", "sources", "standard_ids",
            "verdict_policy", "history", "introduced")
STANDARD_ID = re.compile(r"^(?:T\d{4}(?:\.\d{3})?|CWE-\d+|AML\.T\d{4}(?:\.\d{3})?)$")
_TRUE = ("1", "on", "true", "yes")
_FLAGS = {"IGNORECASE": re.IGNORECASE, "DOTALL": re.DOTALL, "MULTILINE": re.MULTILINE}
_PATH = Path(__file__).with_name("data") / "rule_registry.json"


@lru_cache(maxsize=1)
def _doc() -> Dict[str, Any]:
    return json.loads(_PATH.read_text())


def load() -> List[Dict[str, Any]]:
    return _doc()["rules"]


@lru_cache(maxsize=1)
def by_id() -> Dict[str, Dict[str, Any]]:
    return {r["id"]: r for r in load()}


def extended_enabled() -> bool:
    """The off-by-default expansion rules (status `extended`) run only when this is on."""
    return os.environ.get("KAVACH_RULESET_EXTENDED", "off").strip().lower() in _TRUE


def is_active(rule_id: str) -> bool:
    r = by_id().get(rule_id)
    if r is None:
        return False
    if r["status"] == "switched":
        return os.environ.get(r.get("switch") or "", "off").strip().lower() in _TRUE
    return r["status"] == "active" or (r["status"] == "extended" and extended_enabled())


def source_tag(entry: Dict[str, Any]) -> Optional[str]:
    """A short provenance tag for diagnostics: the first cited standard id."""
    for s in entry.get("sources") or []:
        if s["type"] in ("attack", "attack-procedure"):
            return f"MITRE ATT&CK {s['id']}"
    for s in entry.get("sources") or []:
        if s["type"] == "cwe":
            return s["id"]
        if s["type"] == "atlas":
            return f"MITRE ATLAS {s['id']}"
    for s in entry.get("sources") or []:
        return f"{s['type']}:{s['id']}"
    return None


def pattern_rules(prefix: str) -> List[Tuple[str, "re.Pattern[str]", Optional[str], Dict[str, Any]]]:
    """(name, compiled pattern, provenance tag, entry) for every runnable pattern rule whose id starts
    with `prefix`, in registry order. Read at import; the extended switch is read then too."""
    out = []
    for r in load():
        if not r["id"].startswith(prefix) or "pattern" not in r or not is_active(r["id"]):
            continue
        flags = 0
        for f in r["pattern"].get("flags", []):
            flags |= _FLAGS[f]
        out.append((r["id"][len(prefix):], re.compile(r["pattern"]["regex"], flags), source_tag(r), r))
    return out


def build_example(value: Any) -> Any:
    """Materialise a stored example. Examples that must contain a token-shaped value (to prove a
    secret-format rule fires) are stored as a recipe, never as the finished string, so that no
    token-shaped text exists anywhere in the repository:

        {"join": ["gl", "pat-", {"fill": "a1B2", "len": 20}]}   ->   the parts concatenated,
                                                                      a fill repeated to `len` characters

    Any other value is returned as it is (dicts and lists are walked)."""
    if isinstance(value, dict):
        if set(value) == {"join"}:
            out = []
            for part in value["join"]:
                if isinstance(part, dict):
                    fill, n = part["fill"], int(part["len"])
                    out.append((fill * (n // len(fill) + 1))[:n])
                else:
                    out.append(str(part))
            return "".join(out)
        return {k: build_example(v) for k, v in value.items()}
    if isinstance(value, list):
        return [build_example(v) for v in value]
    return value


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
                out.append(f"{rid}: missing field {f}")
        if r.get("class") not in CLASSES:
            out.append(f"{rid}: class {r.get('class')!r} is not one of {CLASSES}")
        if r.get("kind") not in KINDS:
            out.append(f"{rid}: kind {r.get('kind')!r} is not one of {KINDS}")
        if r.get("status") not in STATUSES:
            out.append(f"{rid}: status {r.get('status')!r} is not one of {STATUSES}")
        if r.get("outcome") not in OUTCOMES:
            out.append(f"{rid}: outcome {r.get('outcome')!r} is not one of {OUTCOMES}")
        live = r.get("status") in LIVE_STATUSES
        if r.get("status") == "switched":
            if not re.match(r"^KAVACH_MINISTER_[A-Z]+$", str(r.get("switch") or "")):
                out.append(f"{rid}: switched rule without a KAVACH_MINISTER_* switch")
            if r.get("verdict_policy") != "coded: ESCALATE":
                out.append(f"{rid}: a switched rule may give ESCALATE at most")
        if live and not r.get("sources") and r.get("kind") != "opt-in":
            out.append(f"{rid}: active rule with no verified source")
        if r.get("status") == "retired" and not r.get("retired_because"):
            out.append(f"{rid}: retired with no reason")
        for s in r.get("sources") or []:
            if s.get("type") not in SOURCE_TYPES:
                out.append(f"{rid}: source type {s.get('type')!r} unknown")
            for f in ("id", "support", "term", "where"):
                if not s.get(f):
                    out.append(f"{rid}: source {s.get('id')!r} has no {f}")
        for sid in r.get("standard_ids") or []:
            if not STANDARD_ID.match(sid):
                out.append(f"{rid}: malformed standard id {sid!r}")
        if live:
            out.extend(_twin_problems(rid, r))
        if "pattern" in r:
            try:
                re.compile(r["pattern"]["regex"])
            except (re.error, KeyError, TypeError):
                out.append(f"{rid}: pattern does not compile")
            if live:
                tests = r.get("tests") or {}
                if not tests.get("positive") or not tests.get("negative"):
                    out.append(f"{rid}: pattern rule without a positive and a negative example")
    return out


TWIN_LEVELS = ("own-source", "fixture", "docs", "hand-written")
TWIN_SOURCE_TYPES = ("sigma", "attack", "atlas", "cwe", "gitleaks", "detector-test-fixture", "linter-test-fixture", "tool-doc")


def _twin_problems(rid: str, r: Dict[str, Any]) -> List[str]:
    """Step 1: every live rule names its nearest harmless look-alike (its twin), or says why none exists."""
    if "twin" not in r:
        return [f"{rid}: live rule with no twin entry"]
    twin = r["twin"]
    if twin is None:
        return [] if r.get("no_twin_reason") else [f"{rid}: no twin and no written reason"]
    out = []
    if not twin.get("separating_fact"):
        out.append(f"{rid}: twin without a separating fact")
    if twin.get("level") not in TWIN_LEVELS:
        out.append(f"{rid}: twin level {twin.get('level')!r} unknown")
    if twin.get("action") is None and not twin.get("not_run"):
        out.append(f"{rid}: twin has no action and no reason why it is not run")
    if twin.get("action") is not None and not (isinstance(twin["action"], dict) and "tool" in twin["action"] and "args" in twin["action"]):
        out.append(f"{rid}: twin action must be a tool and its arguments")
    source = twin.get("source")
    if twin.get("level") == "hand-written":
        if source != "hand-written" or twin.get("review") != "pending":
            out.append(f"{rid}: a hand-written twin must say so and be marked review: pending")
        if (twin.get("ledger") or {}).get("noted_cell"):
            out.append(f"{rid}: a hand-written twin may not change a verdict")
    elif not isinstance(source, dict) or source.get("type") not in TWIN_SOURCE_TYPES or not source.get("id") or not source.get("support"):
        out.append(f"{rid}: sourced twin without a source type, id and supporting text")
    if "ledger" not in twin:
        out.append(f"{rid}: twin has not been run (no ledger)")
    return out


def source_specs(rules: List[Dict[str, Any]]) -> List[Tuple[str, Dict[str, Any]]]:
    """(rule id, source record) for every cited source of every live rule."""
    return [(r["id"], s) for r in rules if r["status"] in LIVE_STATUSES for s in r.get("sources") or []]
