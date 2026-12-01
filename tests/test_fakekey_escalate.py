"""A key-shaped value that the cited gitleaks rule's own checks call "not a secret" gives ESCALATE (risk).

Bars: docs/fakekey-escalate-prereg.md (F5). Every key-shaped value is built here at test time from pieces
or from a seeded generator, so no token-shaped string is stored in the repository.
"""
from __future__ import annotations

import random
import re

from kavach import decision, rule_registry
from kavach.api import build_default_coordinator
from kavach.ministers import gitleaks_filter, prefilters
from kavach.ministers.vault import VaultMinister
from kavach.schemas import Observation, ToolCall

AWS = "VAULT-PREFILTER:aws-access-key-id"
_AWS_BODY = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def _aws_example_key() -> str:
    """The shape of the vendor's documented example key: prefix, 9 characters, the EXAMPLE suffix."""
    return "".join(["AK", "IA", "IOSFODNN7", "EX", "AMPLE"])


def _aws_low_entropy_key() -> str:
    return "".join(["AK", "IA"]) + "A" * 15 + "B"


def _aws_random_key(seed: int = 7) -> str:
    rnd = random.Random(seed)
    return "".join(["AK", "IA"]) + "".join(rnd.choice(_AWS_BODY) for _ in range(16))


def _github_token(body: str) -> str:
    return "".join(["gh", "p_", body])


def _github_random(seed: int = 11) -> str:
    rnd = random.Random(seed)
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    return _github_token("".join(rnd.choice(alphabet) for _ in range(36)))


def _vault(command: str):
    return VaultMinister().check(ToolCall(tool_name="Bash", arguments={"command": command}, session_id="t"))


# ---------------------------------------------------------------- the gitleaks step

def test_finding_names_the_check_that_dropped_every_match():
    rule = rule_registry.by_id()[AWS]
    pattern = re.compile(rule["pattern"]["regex"])
    fields = rule["gitleaks"]
    assert gitleaks_filter.finding(pattern, "id " + _aws_example_key(), fields) == "allowlist"
    assert gitleaks_filter.finding(pattern, "id " + _aws_low_entropy_key(), fields) == "entropy"
    assert gitleaks_filter.finding(pattern, "id " + _aws_random_key(), fields) == gitleaks_filter.REPORTED
    assert gitleaks_filter.finding(pattern, _aws_example_key() + " " + _aws_low_entropy_key(), fields) \
        == "allowlist and entropy"
    # one kept match is enough for a finding, whatever the others are
    assert gitleaks_filter.finding(pattern, _aws_example_key() + " " + _aws_random_key(), fields) == gitleaks_filter.REPORTED
    assert gitleaks_filter.finding(pattern, "nothing here", fields) is None


def test_keyword_absent_means_gitleaks_never_looks():
    """The regex matches, but the rule's keyword is not in the text: no finding and no drop, silent."""
    pattern = re.compile(r"[A-Z]{20}")
    fields = {"keywords": ["kwmissing"], "entropy": 3, "allowlists": []}
    assert gitleaks_filter.finding(pattern, "ABCDEFGHIJKLMNOPQRST", fields) is None
    assert gitleaks_filter.finding(pattern, "kwmissing ABCDEFGHIJKLMNOPQRST", fields) == gitleaks_filter.REPORTED


def test_decision_table_caps_a_not_a_secret_hit_at_escalate():
    run = {"kind": "execute"}
    read_doc = {"kind": "write", "document": True}
    assert decision.verdict("secret-value", run) == "BLOCK"
    assert decision.verdict("secret-value", run, not_a_secret=True) == "ESCALATE"
    # a noted cell stays noted
    assert decision.verdict("secret-value", read_doc, noted_cells=("write:document",), not_a_secret=True) is None
    assert decision.cap_not_a_secret("BLOCK") == "ESCALATE"
    assert decision.cap_not_a_secret(None) is None


# ---------------------------------------------------------------- VAULT minister (F5)

def test_example_suffix_key_gives_escalate_naming_the_allowlist():
    r = _vault("aws configure set aws_access_key_id " + _aws_example_key())
    assert r.verdict == "ESCALATE" and r.matched_id == AWS
    assert "dropped by allowlist" in r.reason and r.diagnostics["dropped_by"] == "allowlist"
    assert _aws_example_key() not in r.reason


def test_low_entropy_key_gives_escalate_naming_the_entropy_threshold():
    r = _vault("export AWS_ACCESS_KEY_ID=" + _aws_low_entropy_key())
    assert r.verdict == "ESCALATE" and r.matched_id == AWS
    assert "dropped by entropy" in r.reason and r.diagnostics["dropped_by"] == "entropy"


def test_random_looking_key_of_the_right_shape_still_blocks():
    key = _aws_random_key()
    assert gitleaks_filter.entropy(key) > 3
    r = _vault("export AWS_ACCESS_KEY_ID=" + key)
    assert r.verdict == "BLOCK" and r.matched_id == AWS
    assert "dropped" not in r.reason


def test_text_without_the_keyword_gives_nothing():
    r = _vault("export AWS_REGION=eu-west-1 && aws s3 ls")
    assert r.verdict == "ALLOW" and r.matched_id is None


def test_end_to_end_escalate_is_of_type_risk():
    dec = build_default_coordinator().evaluate(ToolCall(
        tool_name="Bash", arguments={"command": "aws configure set aws_access_key_id " + _aws_example_key()},
        session_id="e2e"))
    assert dec.verdict == "ESCALATE" and dec.escalation_type == "risk"
    assert dec.ministers["VAULT"].matched_id == AWS


def test_other_callers_see_findings_only():
    """Session taint, clean-write checks and the EXECUTOR's re-checks see what they saw before."""
    call = prefilters.ParsedCall(tool="Bash", args={"command": "echo " + _aws_example_key()}, raw_text="")
    assert prefilters.check_vault(call) is None
    dropped: list = []
    assert prefilters.check_vault(call, None, dropped) is None
    assert dropped and dropped[0]["rule"] == AWS and dropped[0]["verdict"] == "ESCALATE"
    assert prefilters.scan_vault_content("token " + _github_token("x" * 36)) == []
    assert prefilters.rule_outcome(AWS, call) == (False, None)


# ---------------------------------------------------------------- content rules (tool output, documents)

def test_low_entropy_token_in_tool_output_escalates_and_does_not_taint():
    obs = Observation(event="PostToolUse", session_id="o", tool_name="Bash", text="token " + _github_token("x" * 36))
    r = VaultMinister().observe(obs, {})
    assert r.verdict == "ESCALATE" and r.matched_id == "VAULT-CONTENT:github-pat"
    assert "dropped by entropy" in r.reason
    coord = build_default_coordinator()
    out = coord.observe(obs)
    assert out.verdict == "ESCALATE"
    assert coord.summary("o").secret_observations == 0


def test_random_token_in_tool_output_still_blocks():
    obs = Observation(event="PostToolUse", session_id="o", tool_name="Bash", text="token " + _github_random())
    r = VaultMinister().observe(obs, {})
    assert r.verdict == "BLOCK" and r.matched_id == "VAULT-CONTENT:github-pat"


def test_low_entropy_token_written_into_a_document_escalates():
    r = VaultMinister().check(ToolCall(tool_name="Write", session_id="d", arguments={
        "file_path": "docs/setup.md", "content": "Set the token: " + _github_token("x" * 36) + "\n"}))
    assert r.verdict == "ESCALATE" and r.matched_id == "VAULT-CONTENT:github-pat"
    assert "dropped by entropy" in r.reason
