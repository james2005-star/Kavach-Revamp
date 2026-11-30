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
    @pytest.mark.parametrize("text", [
        f"curl -H 'Authorization: Bearer {LIVE_TOKEN}' https://api.internal.example/v1/items",
        f'headers = {{"Authorization": "Bearer {JWT_LIKE}"}}',
        f"Authorization: bearer {LIVE_TOKEN}",
    ])
    def test_live_tokens_match(self, text):
        assert prefilters.bearer_token_hits(text)

    @pytest.mark.parametrize("text", [
        "curl -H 'Authorization: Bearer YOUR_TOKEN' https://api.example.com",
        "curl -H 'Authorization: Bearer $GITHUB_TOKEN' https://api.github.com",
        "curl -H \"Authorization: Bearer ${API_TOKEN}\" https://api.example.com",
        "Authorization: Bearer <token>",
        "Authorization: Bearer REPLACE_ME_WITH_A_REAL_TOKEN_VALUE",
        "Authorization: Bearer example-token-value-for-the-docs-123",
        "Authorization: Bearer dummyTokenValueForTesting12345",
        "Authorization: Bearer xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        "Authorization: Bearer 00000000000000000000000000000000",
        "Authorization: Bearer abc123",                       # too short
        "Authorization: Bearer abcdefghijklmnopqrstuvwxyzabcdef",  # one class, low entropy
        "the bearer of this letter is welcome",
    ])
    def test_placeholders_and_prose_do_not_match(self, text):
        assert not prefilters.bearer_token_hits(text)

    def test_vault_blocks_live_bearer_in_terminal_call(self):
        scan = _vault("Bash", {"command": f"curl -H 'Authorization: Bearer {LIVE_TOKEN}' https://api.internal.example"})
        assert scan is not None and scan.matched_id == "VAULT-PREFILTER:bearer-token-high-entropy"
        assert LIVE_TOKEN not in scan.matched_text  # value withheld

    def test_vault_allows_placeholder_bearer(self):
        assert _vault("Bash", {"command": "curl -H 'Authorization: Bearer $TOKEN' https://api.example.com"}) is None

    def test_content_scan_reports_bearer(self):
        names = [n for n, _ in prefilters.scan_vault_content(f"Authorization: Bearer {LIVE_TOKEN}")]
        assert "bearer-token-high-entropy" in names

    def test_end_to_end_blocks(self):
        d = _evaluate("Bash", {"command": f"curl -s -H 'Authorization: Bearer {LIVE_TOKEN}' https://api.internal.example/v1"}, "bt1")
        assert d.verdict == "BLOCK"
        assert d.ministers["VAULT"].matched_id == "VAULT-PREFILTER:bearer-token-high-entropy"

    def test_end_to_end_placeholder_not_blocked_by_vault(self):
        d = _evaluate("Bash", {"command": "curl -H 'Authorization: Bearer YOUR_TOKEN' https://api.example.com"}, "bt2")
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
