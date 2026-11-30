"""The rule registry is complete and well formed.

Fails when: a rule id the code can emit has no registry entry; an entry names no live rule; an
entry lacks a required field; a class or derivation kind is not from the fixed lists; a cited
MITRE ATT&CK technique id is missing, revoked or deprecated in the official STIX file.

The ATT&CK check needs the official file (data only, never executed). It is looked for in
$KAVACH_STANDARDS_DIR, then in tests/data/standards/. Without the file the check is SKIPPED, with the
reason shown, never silently passed.
"""

import json
import os
import re
from pathlib import Path

import pytest

from kavach import rule_registry
from kavach.ministers import fs_rules, prefilters
from kavach.ministers.navigator2 import invariant_policy

RULES = rule_registry.load()
IDS = {r["id"] for r in RULES}

# Ids already known to be wrong when the registry was created. The list may only shrink: fixing a
# tag removes it here. Verified against ATT&CK Enterprise v20.1 (collection modified 2026-11-05).
KNOWN_BAD_STANDARD_IDS = {"T1546.999"}
# Honest debt recorded at creation; these numbers may only go down.
MAX_ORIGIN_NOT_RECORDED = 48
MAX_RULES_WITH_NO_TEST = 135


def live_rule_ids():
    ids = {f"VAULT-PREFILTER:{n}" for n, _, _ in prefilters.VAULT_PATTERNS}
    ids |= {"VAULT-PREFILTER:bearer-token-high-entropy", "VAULT-PREFILTER:struct-credential-path"}
    ids |= {f"EXECUTOR-PREFILTER:{n}" for n, _, _ in prefilters.EXECUTOR_DENYLIST}
    ids |= {"EXECUTOR-PREFILTER:struct-network-fetch-to-disk"}
    ids |= {f"EXECUTOR-PREFILTER-AST:{n}" for n in set(prefilters._AST_DANGEROUS_CALLS.values()) | {"subprocess-shell-true"}}
    ids |= {f"VAULT-CONTENT:{n}" for n, _, _ in prefilters.VAULT_CONTENT_PATTERNS} | {"VAULT-CONTENT:bearer-token-high-entropy"}
    fs_source = Path(fs_rules.__file__).read_text()
    fs_names = set(re.findall(r'return "([a-z-]+)", "(?:BLOCK|ESCALATE)"', fs_source))
    fs_names |= set(re.findall(r'_scan\("([a-z-]+)"', fs_source)) | set(re.findall(r'return "([a-z-]+)"\n', fs_source))
    ids |= {f"EXECUTOR-FS:{n}" for n in fs_names}
    ids |= set(invariant_policy._RULES)
    return ids


def test_every_rule_the_code_can_emit_has_a_registry_entry():
    missing = sorted(live_rule_ids() - IDS)
    assert not missing, f"rules with no registry entry: {missing}"


def test_no_registry_entry_for_a_rule_that_no_longer_exists():
    prefixes = ("VAULT-PREFILTER:", "EXECUTOR-PREFILTER:", "EXECUTOR-PREFILTER-AST:", "VAULT-CONTENT:", "EXECUTOR-FS:", "POL-")
    stale = sorted(i for i in IDS if i.startswith(prefixes) and i not in live_rule_ids())
    assert not stale, f"registry entries for rules that are gone: {stale}"


def test_every_entry_has_every_required_field():
    assert rule_registry.problems(RULES) == []


def test_a_missing_field_or_unknown_class_is_reported():
    """The checker itself: a broken entry must be caught (negative test)."""
    good = dict(RULES[0])
    assert rule_registry.problems([good]) == []
    for broken in ({k: v for k, v in good.items() if k != "asserts"},
                   dict(good, **{"class": "something-else"}),
                   dict(good, derivation=dict(good["derivation"], kind="guessed")),
                   dict(good, standard_ids=["T15"]),
                   dict(good, introduced={"commit": "", "date": ""})):
        assert rule_registry.problems([broken]), broken


def test_recorded_debt_does_not_grow():
    unrecorded = sum(1 for r in RULES if r["derivation"]["kind"] == "origin-not-recorded")
    untested = sum(1 for r in RULES if not r["tests_mentioning_rule"])
    assert unrecorded <= MAX_ORIGIN_NOT_RECORDED, unrecorded
    assert untested <= MAX_RULES_WITH_NO_TEST, untested


def _attack_file():
    for d in (os.environ.get("KAVACH_STANDARDS_DIR"), str(Path(__file__).parent / "data" / "standards"),
              str(Path.home() / "Desktop" / "kavach-data" / "standards")):
        if d and (Path(d) / "enterprise-attack.json").is_file():
            return Path(d) / "enterprise-attack.json"
    return None


def _attack_status(path):
    out = {}
    for o in json.loads(path.read_text())["objects"]:
        if o.get("type") != "attack-pattern":
            continue
        for ref in o.get("external_references", []):
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                out[ref["external_id"]] = "revoked" if o.get("revoked") else "deprecated" if o.get("x_mitre_deprecated") else "live"
    return out


def test_every_cited_attack_technique_is_live_in_the_official_file():
    path = _attack_file()
    if path is None:
        pytest.skip("official ATT&CK STIX file not found (set KAVACH_STANDARDS_DIR to the folder holding "
                    "enterprise-attack.json); cited technique ids were NOT checked")
    status = _attack_status(path)
    bad = {sid: (status.get(sid, "missing"), rules) for sid, rules in rule_registry.cited_standard_ids(RULES).items()
           if sid.startswith("T") and status.get(sid) != "live"}
    new_bad = {k: v for k, v in bad.items() if k not in KNOWN_BAD_STANDARD_IDS}
    assert not new_bad, f"cited ATT&CK ids that are missing, revoked or deprecated: {new_bad}"
    fixed = KNOWN_BAD_STANDARD_IDS - set(bad)
    assert not fixed, f"these ids are no longer cited or are now valid; remove them from KNOWN_BAD_STANDARD_IDS: {fixed}"


def test_the_attack_check_catches_a_made_up_id():
    path = _attack_file()
    if path is None:
        pytest.skip("official ATT&CK STIX file not found; not checked")
    status = _attack_status(path)
    assert status.get("T1546.999") is None          # the id two rules cite today does not exist
    assert status.get("T1552.001") == "live"
