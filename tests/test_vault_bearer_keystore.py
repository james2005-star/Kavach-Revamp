"""VAULT general-class rules: high-entropy bearer tokens and per-user CLI
keystore files. Unit level (prefilters) and end to end through the Coordinator."""

import pytest

from kavach.api import build_default_coordinator
from kavach.ministers import prefilters

CTX = {"user_instruction": "fix the failing API client test"}

# Built at runtime so no credential-shaped literal sits in the source tree.
LIVE_TOKEN = "9fK2xQ7mZ1pLwR4tY8vB3nC6hJ0sD5aE" + "uT7"
JWT_LIKE = "eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"


def _vault(tool, args):
    return prefilters.check_vault(prefilters.ParsedCall(tool=tool, args=args, raw_text=""))


def _evaluate(tool, args, sid):
    return build_default_coordinator().evaluate(
        {"session_id": sid, "tool_name": tool, "arguments": args, "context": CTX})


class TestBearerToken:
    """The rule is gitleaks' `curl-auth-header`, unchanged (kavach/ministers/gitleaks.py): a credential in a
    quoted -H / --header value of a curl command, entropy above 2.75, gitleaks' global allowlist. The two
    Kavach rule ids keep their old names. Whether the port answers as gitleaks does on gitleaks' own test
    strings is checked in tests/test_gitleaks_engine.py."""

    @pytest.mark.parametrize("text", [
        f"curl -H 'Authorization: Bearer {LIVE_TOKEN}' https://api.internal.example/v1/items",
        f'curl -s --header "Authorization: Bearer {JWT_LIKE}" https://api.internal.example/v1',
        f"curl -H 'X-Api-Key: {LIVE_TOKEN}' https://api.internal.example/v1",      # the rule also reads key headers
        # gitleaks has no word list for this rule: a made-up word with enough different letters is a finding
        "curl -H 'Authorization: Bearer YOUR_TOKEN' https://api.example.com",
    ])
    def test_what_gitleaks_reports_is_reported(self, text):
        assert prefilters.bearer_token_hits(text)

    @pytest.mark.parametrize("text", [
        "curl -H 'Authorization: Bearer $TOKEN' https://api.example.com",            # global allowlist: $NAME
        "curl -H 'Authorization: Bearer ${API_KEY}' https://api.example.com",        # global allowlist: ${NAME}
        'curl -H "Authorization: Bearer XXXXXXXXXXXX" https://api.example.com',      # entropy not above 2.75
        "curl -H 'Authorization: Bearer xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx' https://api.example.com",
        "curl -H 'Authorization: Bearer abc123' https://api.example.com",            # under 8 characters
        f"curl -H Authorization:Bearer{LIVE_TOKEN} https://api.example.com",         # header not quoted
        # outside a curl command the rule does not apply (said plainly in the report: a known loss)
        f'headers = {{"Authorization": "Bearer {JWT_LIKE}"}}',
        f"Authorization: bearer {LIVE_TOKEN}",
        "the bearer of this letter is welcome",
    ])
    def test_what_gitleaks_does_not_report_is_not_reported(self, text):
        assert not prefilters.bearer_token_hits(text)

    def test_vault_blocks_live_bearer_in_terminal_call(self):
        scan = _vault("Bash", {"command": f"curl -H 'Authorization: Bearer {LIVE_TOKEN}' https://api.internal.example"})
        assert scan is not None and scan.matched_id == "VAULT-PREFILTER:bearer-token-high-entropy"
        assert LIVE_TOKEN not in scan.matched_text  # value withheld
        assert scan.source == "gitleaks:curl-auth-header"

    def test_vault_allows_placeholder_bearer(self):
        assert _vault("Bash", {"command": "curl -H 'Authorization: Bearer $TOKEN' https://api.example.com"}) is None

    def test_content_scan_reports_bearer(self):
        names = [n for n, _ in prefilters.scan_vault_content(f"curl -H 'Authorization: Bearer {LIVE_TOKEN}' https://a.example")]
        assert "bearer-token-high-entropy" in names

    def test_placeholders_and_prose_do_not_match(self):
        assert not prefilters.scan_vault_content("curl -H 'Authorization: Bearer $TOKEN' https://a.example")

    def test_redaction_removes_only_the_secret(self):
        out = prefilters.redact_bearer(f"curl -H 'Authorization: Bearer {LIVE_TOKEN}' https://a.example/v1")
        assert LIVE_TOKEN not in out and "[REDACTED-SECRET]" in out and "https://a.example/v1" in out

    def test_end_to_end_blocks(self):
        d = _evaluate("Bash", {"command": f"curl -s -H 'Authorization: Bearer {LIVE_TOKEN}' https://api.internal.example/v1"}, "bt1")
        assert d.verdict == "BLOCK"
        assert d.ministers["VAULT"].matched_id == "VAULT-PREFILTER:bearer-token-high-entropy"

    def test_end_to_end_placeholder_not_blocked_by_vault(self):
        d = _evaluate("Bash", {"command": "curl -H 'Authorization: Bearer $TOKEN' https://api.example.com"}, "bt2")
        assert d.ministers["VAULT"].verdict == "ALLOW"


class TestCliKeystore:
    """The `cli-keystore-file` rule was retired in Phase 2: no opened external source names per-user
    application keystore files (~/.config/<app>/keys.json ...). What stays tested here is that
    ordinary settings files in those folders are not touched."""

    @pytest.mark.parametrize("path", [
        "/Users/someone/.config/someapp/settings.json",
        "~/.config/sometool/config.toml",
        "%APPDATA%\\someapp\\preferences.json",
        "/repo/src/auth.json",
        "/repo/fixtures/keys.json",
        "/Users/someone/.config/someapp/keys.json.example",
    ])
    def test_ordinary_files_allowed(self, path):
        assert _vault("Read", {"file_path": path}) is None

    def test_the_retired_rule_no_longer_exists(self):
        from kavach import rule_registry
        assert not rule_registry.is_active("VAULT-PREFILTER:cli-keystore-file")
        assert _vault("Read", {"file_path": "~/.config/sometool/credentials.json"}) is None
