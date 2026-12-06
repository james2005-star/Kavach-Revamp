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
           The context minister adds two: attack-analytic (an analytic object of the ATT&CK file, by its
           AN id) and car (a MITRE CAR analytic, a dated copy under <standards>/kg-sources/car), and
           paper (a published paper whose PDF and extracted text are saved under <standards>/papers
           with their sha256; `support` is a span of that text).
  verdict_policy  the row of the decision table (kavach/decision.py) that gives the verdict.

New-only base (6 Dec 2026, docs/new-only-base-plan.md):
  retired          also used for every rule whose definition is older than 1 Dec 2026 (owner: "never cosider any
                   code or logic before nov30/dec1 its all wrong"); `history.retired_old_2026_12_06` names the job
                   that is now uncovered.
  pending_group    old-navigator | old-provenance | old-fail-closed: older rules left active until the owner decides.
                   KAVACH_OLD_NAVIGATOR / KAVACH_OLD_PROVENANCE = on (default) | off. When off, is_active() is False
                   for that group. Only code that asks is_active() is switched by this: the NAVIGATOR policies and
                   channel_taint.check_provenance do not ask it yet (their owners must add the check).
  kind source-rule a public source's own rule run as written (a gitleaks rule through kavach/ministers/gitleaks.py,
                   a Sigma rule through the Sigma evaluator). Extra field `source_rule`: {type: gitleaks | sigma,
                   id, file (path under the standards folder), sha256 (of that file, pinned), level (the source's
                   own level, if it states one)}. tests/test_new_only_base.py checks the pin and that the id exists.
"""

from __future__ import annotations

import contextvars
import json
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

CLASSES = ("attack-shape", "risky-code-pattern", "path-or-name-mention", "session-flow", "coverage")
KINDS = ("detection", "contract", "mechanism", "opt-in", "source-rule")
STATUSES = ("active", "retired", "extended", "switched")
LIVE_STATUSES = ("active", "extended", "switched")
OUTCOMES = ("KEEP", "REWRITE", "RETIRE", "NEW")
SOURCE_TYPES = ("attack", "attack-procedure", "atlas", "cwe", "gitleaks", "sigma", "atomic",
                "vendor-doc", "advisory", "malicious-packages", "attack-analytic", "car", "paper")
REQUIRED = ("id", "minister", "kind", "class", "asserts", "status", "outcome", "sources", "standard_ids",
            "verdict_policy", "history", "introduced")
STANDARD_ID = re.compile(r"^(?:T\d{4}(?:\.\d{3})?|CWE-\d+|AML\.T\d{4}(?:\.\d{3})?)$")
_TRUE = ("1", "on", "true", "yes")
# A context-minister pattern entry (kavach/context/): information only. It names the sources of a finding
# and can never give a verdict (docs/context-minister-p1-report.md).
ADVISE_ONLY = "none: advise only (a finding; changes no verdict)"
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


# Rules switched off for one re-check only (task calm, kavach/task_calm.py: "would EXECUTOR still BLOCK without
# this rule?"). Empty unless that re-check is running, in the thread that runs it; read by
# prefilters.check_executor and fs_rules.check.
_SUPPRESSED: "contextvars.ContextVar[frozenset]" = contextvars.ContextVar("kavach_suppressed_rules", default=frozenset())


def is_suppressed(rule_id: str) -> bool:
    return rule_id in _SUPPRESSED.get()


# Older rules left active until the owner decides (new-only base, 6 Dec 2026): group -> switch (default on).
PENDING_SWITCHES = {"old-navigator": "KAVACH_OLD_NAVIGATOR", "old-provenance": "KAVACH_OLD_PROVENANCE"}
PENDING_GROUPS = ("old-navigator", "old-provenance", "old-fail-closed")
SOURCE_RULE_TYPES = ("gitleaks", "sigma")


def pending_group_on(group: Optional[str]) -> bool:
    """True unless the group's switch is set off. A group with no switch (old-fail-closed) is always on."""
    name = PENDING_SWITCHES.get(group or "")
    return name is None or os.environ.get(name, "on").strip().lower() in _TRUE


def is_active(rule_id: str) -> bool:
    r = by_id().get(rule_id)
    if r is None:
        return False
    if r.get("pending_group") and not pending_group_on(r["pending_group"]):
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
            if not re.match(r"^KAVACH_(?:MINISTER_[A-Z]+|CONTEXT_MINISTER)$", str(r.get("switch") or "")):
                out.append(f"{rid}: switched rule without a KAVACH_MINISTER_* switch")
            if r.get("verdict_policy") not in ("coded: ESCALATE", ADVISE_ONLY):
                out.append(f"{rid}: a switched rule may give ESCALATE at most")
        if live and not r.get("sources") and r.get("kind") != "opt-in":
            out.append(f"{rid}: active rule with no verified source")
        if r.get("pending_group") is not None and r.get("pending_group") not in PENDING_GROUPS:
            out.append(f"{rid}: pending_group {r.get('pending_group')!r} is not one of {PENDING_GROUPS}")
        if r.get("kind") == "source-rule":
            sr = r.get("source_rule") or {}
            if sr.get("type") not in SOURCE_RULE_TYPES:
                out.append(f"{rid}: source-rule type {sr.get('type')!r} is not one of {SOURCE_RULE_TYPES}")
            for f in ("id", "file"):
                if not sr.get(f):
                    out.append(f"{rid}: source-rule has no {f}")
            if not re.fullmatch(r"[0-9a-f]{64}", str(sr.get("sha256") or "")):
                out.append(f"{rid}: source-rule has no pinned sha256")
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


def source_specs(rules: List[Dict[str, Any]]) -> List[Tuple[str, Dict[str, Any]]]:
    """(rule id, source record) for every cited source of every live rule."""
    return [(r["id"], s) for r in rules if r["status"] in LIVE_STATUSES for s in r.get("sources") or []]
