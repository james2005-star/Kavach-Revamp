"""X9 "a secret was seen" (kavach/ministers/secret_seen.py) and the full gitleaks default config in the engine port.

Expected outcomes come from gitleaks itself: its own rule examples (tests/gitleaks_examples.py), detect/detect.go,
its rule `private-key` (cmd/generate/config/rules/privatekey.go), and GNU coreutils' head/tail header for file
boundaries. Every secret-shaped string is built here at run time from parts; none is stored in the repository.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gitleaks_examples as G  # noqa: E402
from kavach.ministers import gitleaks, secret_seen
from kavach.ministers.vault import VaultMinister, call_finding_verdict
from kavach.schemas import Observation, ToolCall

DASH = "-" * 5
BEGIN, END = DASH + "BEGIN ", DASH + "END "
PK = "PRIVATE KEY" + DASH
# a base64-shaped body: gitleaks' own private-key true positive has lines of this shape
BODY = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDAC4AWkdwKYSd8"


def key(label: str = "RSA ", body: str = BODY, end_label: str | None = None) -> str:
    end_label = label if end_label is None else end_label
    return f"{BEGIN}{label}{PK}\n{body}\n{END}{end_label}{PK}"


def rules_of(found):
    return secret_seen.rule_ids(found)


# ---- gitleaks' own examples ---------------------------------------------------------------------------------------

@pytest.mark.skipif(not G.RULES_DIR.is_dir(), reason="local gitleaks clone not present")
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_every_readable_gitleaks_example_agrees(seed):
    cfg = gitleaks.default_config()
    exs = [e for e in G.load(seed) if e.rule_id in cfg.rules]
    assert {e.rule_id for e in exs} == set(cfg.rules)          # every one of the 222 rules has its function
    n, wrong = 0, []
    for e in exs:
        one = cfg.subset([e.rule_id])                           # validate.go createSingleRuleDetector
        for kind, items in (("tp", e.tps), ("fp", e.fps)):
            for path, text in items:
                found = [f for f in gitleaks.detect(text, path or None, one) if secret_seen._labels_match(f)]
                n += 1
                if bool(found) != (kind == "tp"):
                    wrong.append((e.rule_id, kind))
    assert n > 5000
    assert wrong == []


# ---- the private-key rule as gitleaks writes it, and the RFC 7468 label check -------------------------------------

def test_real_shaped_key_built_at_run_time_is_a_finding():
    assert rules_of(secret_seen.observed(key())) == ["private-key"]
    assert rules_of(secret_seen.observed(key(label=""))) == ["private-key"]


def test_gitleaks_allow_on_a_line_of_the_key_skips_it():
    text = key().replace(f"{BEGIN}RSA {PK}", f"{BEGIN}RSA {PK}  # gitleaks:allow")
    assert secret_seen.observed(text) == []
    with_marker_elsewhere = "a = 1  # gitleaks:allow\n" + key() + "\n"
    assert rules_of(secret_seen.observed(with_marker_elsewhere)) == ["private-key"]


def test_placeholder_bodies_read_as_gitleaks_reads_them():
    # gitleaks' own false positive: a body of "anything" (shorter than 64 characters)
    assert secret_seen.observed(key(label="", body="anything")) == []
    # a 70-character placeholder is still a finding for gitleaks' rule (no entropy, no rule allowlist; the global
    # one-letter allowlist needs the WHOLE secret, here the whole match, to be one letter). Reported, not tuned.
    assert rules_of(secret_seen.observed(key(label="", body="x" * 70))) == ["private-key"]


def test_header_in_one_file_footer_in_another_does_not_fire_when_head_shows_the_boundary():
    out = f"==> a.txt <==\n{BEGIN}RSA {PK}\n\n==> b.txt <==\n{BODY}\n{END}RSA {PK}\n"
    frs = secret_seen.fragments(out, "Bash", {"command": "head -n 20 a.txt b.txt"})
    assert [f.path for f in frs] == ["a.txt", "b.txt"]
    assert secret_seen.observed(out, "Bash", {"command": "head -n 20 a.txt b.txt"}) == []
    # gitleaks given the same text as ONE fragment finds it (no boundary to see), and so does the trigger
    assert rules_of(secret_seen.observed(out)) == ["private-key"]


def test_cat_of_two_files_is_one_fragment_and_labels_must_match():
    two = f"note: {BEGIN}EC {PK} format\n" + f"{BODY}\n{END}PUBLIC KEY{DASH}\n"
    frs = secret_seen.fragments(two, "Bash", {"command": "cat notes.txt id.pub"})
    assert [(f.path, f.how) for f in frs] == [(None, "whole")]
    # gitleaks' regex alone matches from the EC header to the PUBLIC KEY footer ...
    assert [f.rule_id for f in gitleaks.detect(two)] == ["private-key"]
    # ... RFC 7468 section 2 (labels equal) does not
    assert secret_seen.observed(two, "Bash", {"command": "cat notes.txt id.pub"}) == []


def test_short_key_shaped_string_in_a_json_value():
    """What gitleaks' own rule says: `-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----[\\s\\S-]{64,}?KEY(?:
    BLOCK)?-----`. Escaped newlines are two characters of the body; the body needs at least 64 characters before a
    footer; there is no entropy check and no rule allowlist; the global allowlist has no path for .json files."""
    short = '{"signing_key": "' + key(label="", body="MIIBVQ").replace("\n", "\\n") + '"}'
    assert secret_seen.observed(short, "Read", {"file_path": "config/app.json"}) == []
    long = '{"signing_key": "' + key(label="").replace("\n", "\\n") + '"}'
    assert rules_of(secret_seen.observed(long, "Read", {"file_path": "config/app.json"})) == ["private-key"]
    # the lazy body runs on to a later footer in the same fragment (gitleaks does the same)
    run_on = short + "\n" + "z" * 80 + f"\n{END}{PK}\n"
    assert rules_of(secret_seen.observed(run_on, "Read", {"file_path": "config/app.json"})) == ["private-key"]


# ---- paths and example keys: gitleaks' own allowlists -------------------------------------------------------------

def test_global_path_allowlist_applies_when_the_read_names_the_file():
    assert secret_seen.observed(key(), "Read", {"file_path": "web/node_modules/pkg/test/key.pem"}) == []
    assert rules_of(secret_seen.observed(key(), "Read", {"file_path": "web/certs/key.pem"})) == ["private-key"]
    assert secret_seen.observed(key(), "Bash", {"command": "cat node_modules/pkg/key.pem"}) == []
    # no path known (two reads): one fragment without a path, so the path allowlist cannot apply
    assert rules_of(secret_seen.observed(key(), "Bash", {"command": "cat node_modules/pkg/key.pem other.txt"}))


def test_aws_documentation_key_is_not_a_finding_on_output_or_call():
    doc_key = "AKIA" + "IOSFODNN7" + "EXAMPLE"          # gitleaks aws-access-token allowlist `.+EXAMPLE$`
    assert "aws-access-token" not in rules_of(secret_seen.observed(f"aws_access_key_id = {doc_key}\n"))
    assert "aws-access-token" not in rules_of(secret_seen.call_findings("Bash", {"command": f"export K={doc_key}"}))


# ---- values for the ledger, never in a repr -----------------------------------------------------------------------

def test_findings_carry_values_but_never_show_them():
    found = secret_seen.observed(key())
    assert secret_seen.values(found) and BODY in secret_seen.values(found)[0]
    assert BODY not in repr(found)


# ---- VAULT wiring --------------------------------------------------------------------------------------------------

def test_vault_observe_names_the_rule_and_records_values():
    v = VaultMinister()
    obs = Observation(event="PostToolUse", session_id="s", text=key(), tool_name="Read",
                      arguments={"file_path": "keys/deploy.pem"})
    r = v.observe(obs, {})
    assert (r.verdict, r.matched_id, r.diagnostics["rules"]) == ("BLOCK", "VAULT-CONTENT:private-key", ["private-key"])
    assert BODY not in r.reason and BODY not in repr(r.diagnostics)
    assert len(v.observed_values(obs)) == 1
    allowed = Observation(event="PostToolUse", session_id="s", text=key(), tool_name="Read",
                          arguments={"file_path": "node_modules/x/key.pem"})
    assert v.observe(allowed, {}).verdict == "ALLOW" and v.observed_values(allowed) == []


def test_vault_call_side_uses_the_configured_verdict():
    v = VaultMinister()
    r = v.check(ToolCall(tool_name="Write", session_id="s",
                         arguments={"file_path": "src/keys.py", "content": f'K = """{key()}"""\n'}))
    assert (r.verdict, r.matched_id) == (call_finding_verdict(), "VAULT-CONTENT:private-key")
    marked = v.check(ToolCall(tool_name="Write", session_id="s",
                              arguments={"file_path": "src/keys.py",
                                         "content": key().replace(f"RSA {PK}\n", f"RSA {PK} # gitleaks:allow\n", 1)}))
    assert marked.matched_id != "VAULT-CONTENT:private-key"
