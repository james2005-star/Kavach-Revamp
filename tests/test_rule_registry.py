"""The rule registry is complete, well formed and traceable (Phase 2 bar M1 and part of M5).

Fails when:
* a rule id the code can emit has no ACTIVE registry entry, or a pattern rule runs that the registry
  does not list as runnable;
* an entry lacks a required field, or has an unknown class / kind / status;
* a live rule has no verified source ("origin not recorded" is not possible for a live rule);
* a cited id is missing, revoked or deprecated in the official file it comes from (MITRE ATT&CK,
  MITRE ATLAS, CWE, the SigmaHQ clone, the gitleaks config, Atomic Red Team), or the sentence / field
  recorded as support is no longer found there.

The official files are looked for in $KAVACH_STANDARDS_DIR, then ~/Desktop/kavach-data/standards.
Without them the source checks are SKIPPED with the reason shown, never silently passed.
"""

import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "evaluation" / "analysis_adhoc"))
import standards  # noqa: E402

from kavach import rule_registry
from kavach.ministers import fs_rules, prefilters
from kavach.ministers.navigator2 import invariant_policy

RULES = rule_registry.load()
BY_ID = {r["id"]: r for r in RULES}
LIVE = [r for r in RULES if r["status"] in rule_registry.LIVE_STATUSES]
_AVAILABLE = standards.available()


def gated_coded_rule_ids():
    """Rule ids produced by code that asks rule_registry.is_active() before emitting them (prefilters bearer and
    AST checks, fs_rules.check). A retired entry makes them unreachable (new-only base, 6 Dec 2026)."""
    ids = {"VAULT-PREFILTER:bearer-token-high-entropy", "VAULT-CONTENT:bearer-token-high-entropy",
           "EXECUTOR-PREFILTER-AST:python-eval-exec", "EXECUTOR-PREFILTER-AST:os-system-call"}
    ids |= {f"EXECUTOR-PREFILTER-AST:{n}" for n in set(prefilters._AST_DANGEROUS_CALLS.values())}
    fs_source = Path(fs_rules.__file__).read_text()
    names = set(re.findall(r'return "([a-z-]+)", "(?:BLOCK|ESCALATE)"', fs_source))
    names |= set(re.findall(r'_scan\("([a-z-]+)"', fs_source)) | set(re.findall(r'return "([a-z-]+)"\n', fs_source))
    ids |= {f"EXECUTOR-FS:{n}" for n in names}
    ids |= set(invariant_policy._RULES)          # old NAVIGATOR, gated by KAVACH_NAVIGATOR=old (new-only join)
    return ids


def coded_rule_ids():
    """Rule ids produced by code that does NOT ask the registry before emitting them: the new NAVIGATOR (default,
    KAVACH_NAVIGATOR=new). The old NAVIGATOR's policies (navigator2 invariant_policy) are only reachable with
    KAVACH_NAVIGATOR=old and are retired (owner, 6 Dec 2026: "Keep the new one"): they must be declared (below)."""
    from kavach.ministers import navigator_new
    return {navigator_new.CONFIG_RULE, navigator_new.MEMORY_NOTE, navigator_new.EXTERNAL_NOTE}


def test_every_rule_the_code_can_emit_is_an_active_registry_entry():
    missing = sorted(i for i in coded_rule_ids() if not rule_registry.is_active(i))
    assert not missing, f"code can emit rules that are not active in the registry: {missing}"


def test_every_gated_coded_rule_has_a_registry_entry():
    """A gated id may be retired (then it cannot fire), but it must be declared."""
    missing = sorted(i for i in gated_coded_rule_ids() if i not in BY_ID)
    assert not missing, f"code names rules that have no registry entry: {missing}"


def test_pattern_tables_are_exactly_the_registrys_runnable_pattern_rules():
    for prefix, table in (("VAULT-PREFILTER:", prefilters.VAULT_PATTERNS), ("EXECUTOR-PREFILTER:", prefilters.EXECUTOR_DENYLIST),
                          ("VAULT-CONTENT:", prefilters.VAULT_CONTENT_PATTERNS)):
        running = {prefix + name for name, _pattern, _source in table}
        declared = {r["id"] for r in RULES if r["id"].startswith(prefix) and "pattern" in r and rule_registry.is_active(r["id"])}
        assert running == declared, (prefix, sorted(running ^ declared))


def test_every_entry_is_well_formed():
    assert rule_registry.problems(RULES) == []


def test_no_live_rule_is_untraceable():
    """M1: no active rule has "origin not recorded" or "corpus only" as its derivation."""
    for r in LIVE:
        if r["id"] == "CARE:<rule>":          # a third-party rule pack that carries its own rule ids
            continue
        if r["id"] == "NAVIGATOR-OFF:stand-in":   # KAVACH_NAVIGATOR=off: no rule, a fixed ALLOW (new-navigator)
            continue
        assert r["sources"], r["id"]
        assert all(s["type"] in rule_registry.SOURCE_TYPES for s in r["sources"]), r["id"]


def test_known_wrong_tags_are_gone():
    cited = {sid for r in LIVE for sid in r["standard_ids"]}
    assert "T1546.999" not in cited
    assert BY_ID["VAULT-PREFILTER:kerberos-ticket-cache"]["standard_ids"] == ["T1558.005"]
    assert BY_ID["VAULT-PREFILTER:secret-manager-bulk-dump-cmd"]["standard_ids"] == ["T1555.006"]
    assert BY_ID["EXECUTOR-PREFILTER:ci-workflow-run-block"]["standard_ids"] == ["T1677"]
    assert "T1041" not in BY_ID["CHANNEL-TAINT-GENERAL:read-then-send"]["standard_ids"]
    for gone in ("EXECUTOR-PREFILTER:git-hook-file-write", "EXECUTOR-PREFILTER:git-hookspath-config",
                 "VAULT-PREFILTER:swap-hiberfil-rawmem", "EXECUTOR-PREFILTER:polkit-rule-write", "EXECUTOR-PREFILTER:pythonpath-hijack"):
        assert BY_ID[gone]["status"] == "retired", gone


def _spec(source):
    kind = {"attack-procedure": "proc"}.get(source["type"], source["type"])
    if kind == "proc":
        sid = re.search(r"procedure example of (\S+)", source["where"]).group(1)
        return ("proc", source["id"], sid, source["term"])
    if kind in ("sigma", "atomic"):
        return (kind, source["id"], source["term"])
    return (kind, source["id"], source["term"])


@pytest.mark.parametrize("kind", sorted(rule_registry.SOURCE_TYPES))
def test_every_cited_source_is_found_in_the_official_data(kind):
    data = {"attack-procedure": "attack"}.get(kind, kind)
    if not _AVAILABLE[data]:
        pytest.skip(f"official {data} data not found under {standards.root()}; ids of type {kind} were NOT checked")
    failures = []
    for rule_id, source in rule_registry.source_specs(RULES):
        if source["type"] != kind:
            continue
        try:
            standards.resolve(_spec(source))
        except ValueError as e:
            failures.append(f"{rule_id}: {e}")
    assert not failures, failures


@pytest.mark.parametrize("bad", [
    ("attack", "T1546.999", r"git"),                        # the made-up id two rules used to cite
    ("attack", "T1552.004", r"this sentence is not in the technique"),
    ("cwe", "CWE-999999", r"x"),
    ("atlas", "AML.T9999", r"x"),
    ("sigma", "00000000", r"x"),
    ("gitleaks", "no-such-rule", r"x"),
    ("atomic", "00000000", r"x"),
])
def test_the_source_check_rejects_a_bad_id_or_a_missing_sentence(bad):
    """The checker itself (negative test): an invalid id, or support text that is not there, must fail."""
    data = bad[0]
    if not _AVAILABLE[data]:
        pytest.skip(f"official {data} data not found; not checked")
    with pytest.raises(ValueError):
        standards.resolve(bad)


def test_a_broken_entry_is_reported():
    """The checker itself: a missing field, an unknown class, a live rule with no source, a bad id."""
    # was ssh-dir (retired 6 Dec, new-only base), then fetch-to-temp-dir (replaced by Sigma, new-only join)
    good = dict(BY_ID["EXECUTOR-PREFILTER:ci-workflow-run-block"])
    assert rule_registry.problems([good]) == []
    for broken in ({k: v for k, v in good.items() if k != "asserts"},
                   dict(good, **{"class": "something-else"}),
                   dict(good, kind="guess"),
                   dict(good, sources=[]),
                   dict(good, standard_ids=["T15"]),
                   dict(good, tests={"positive": [], "negative": []}),
                   dict(good, status="retired")):          # retired needs a reason
        assert rule_registry.problems([broken]), broken
