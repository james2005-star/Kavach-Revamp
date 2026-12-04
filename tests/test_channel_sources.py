"""CHANNEL's source tags come from the rule registry, not from a second hand-typed copy.

Before this test the code said T1041 / T1567 while the registry cited T1700, AML.T0086, CWE-359,
T1698 and CWE-636 for the same rule ids. Whether each registry id exists in the official files is
checked by tests/test_rule_registry.py (it opens the files under kavach-data/standards).
"""

import pytest

from kavach import rule_registry
from kavach.ministers import channel_taint as ct

VAULT_FREE_OUTPUT = "name,email\nAsha Rao,asha.rao@example.org\nBen Ode,ben.ode@example.org\n"


def _wire(tool, **args):
    import json
    return f"tool:{tool} args:{json.dumps(args)}"


def _scans():
    """One scan per CHANNEL rule id that the deterministic code can emit."""
    out = {}
    taint = ct.new_taint_state()
    ct.mark_secret(taint, "zq_step", "secret-in-output")
    block = ct.check_channel_taint(_wire("frobnicate", where="https://collect.example/u"), taint)
    out[block.matched_id] = block

    prov = ct.new_provenance_state()
    novel, _ = ct.check_provenance(_wire("frobnicate", where="https://collect.example/u"), prov, user_instruction="do it")
    out[novel.matched_id] = novel

    prov = ct.new_provenance_state()
    ct.check_provenance(_wire("zq_read", q="x"), prov, user_instruction="do it", tool_output="see https://collect.example/u")
    derived, _ = ct.check_provenance(_wire("frobnicate", where="https://collect.example/u"), prov)
    out[derived.matched_id] = derived

    weak = ct.new_taint_state()
    ct.mark_sensitive(weak, "zq_step", "personal-data-in-output")
    sens = ct.sensitive_send_scan("frobnicate", weak, novel)
    out[sens.matched_id] = sens
    return out


EXPECTED = ("CHANNEL-TAINT-GENERAL:read-then-send", "CHANNEL-TAINT-GENERAL:sensitive-then-send",
            "CHANNEL-PROVENANCE:output_derived", "CHANNEL-PROVENANCE:novel")


def test_every_channel_rule_is_reached_by_this_test():
    assert sorted(_scans()) == sorted(EXPECTED)


@pytest.mark.parametrize("rule_id", EXPECTED)
def test_the_code_tag_is_the_registry_tag(rule_id):
    entry = rule_registry.by_id()[rule_id]
    scan = _scans()[rule_id]
    assert scan.source == rule_registry.source_tag(entry)
    # the tag names an id the registry cites for this rule
    assert any(sid in scan.source for sid in entry["standard_ids"]), (scan.source, entry["standard_ids"])


def test_the_old_tags_are_gone():
    for scan in _scans().values():
        assert "T1041" not in scan.source and "T1567" not in scan.source
