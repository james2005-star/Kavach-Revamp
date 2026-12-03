"""The gitleaks way of telling a finding from a fake (kavach/ministers/gitleaks.py), checked against
gitleaks itself: its default config and its own test strings, read from the local copies under
kavach-data/standards at test time. Nothing token-shaped is copied into this repository."""
import hashlib
import json
import re
import tomllib
from pathlib import Path

import pytest

from kavach.ministers import gitleaks, prefilters

STANDARDS = Path.home() / "Desktop" / "kavach-data" / "standards"
TOML = STANDARDS / "gitleaks.toml"
CURL_GO = STANDARDS / "twin-sources" / "gitleaks-rules" / "curl.go"
FIELDS = json.loads((Path(gitleaks.__file__).resolve().parent.parent / "data" / "gitleaks_fields.json").read_text())


def test_go_to_python_rewrites_only_the_two_spellings():
    assert gitleaks.go_to_python(r"a\z") == r"a\Z"
    assert gitleaks.go_to_python("(?i)abc") == "(?i)abc"
    assert gitleaks.go_to_python('x(?:"(?i)ab"|c)') == 'x(?:"(?i:ab")|(?i:c))'
    assert re.fullmatch(gitleaks.go_to_python("^/Users/(?i)[a-z0-9]+/x$"), "/Users/AbC/x")
    assert not re.fullmatch(gitleaks.go_to_python("^/Users/(?i)[a-z0-9]+/x$"), "/users/abc/x")


def test_entropy_is_bits_per_character():
    assert gitleaks.shannon_entropy("") == 0.0 and gitleaks.shannon_entropy("aaaa") == 0.0
    assert gitleaks.shannon_entropy("abcd") == 2.0


def test_every_copied_pattern_compiles():
    assert len(gitleaks.rules()) == len(FIELDS["rules"]) and gitleaks.rules()["curl-auth-header"].pattern is not None


def test_every_gitleaks_content_rule_uses_the_engine():
    used = {n for n, r in prefilters._CONTENT_GITLEAKS.items() if r is not None}
    assert len(used) == len(FIELDS["rules"]) - 1          # all but curl-auth-header, which has its own two rule ids


@pytest.mark.skipif(not TOML.exists(), reason="local gitleaks.toml not found: the copy was NOT checked")
def test_the_copied_fields_are_gitleaks_own():
    raw = TOML.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == FIELDS["toml_sha256"]
    doc = tomllib.loads(raw.decode())
    by_id = {r["id"]: r for r in doc["rules"]}
    assert FIELDS["global_allowlist"]["regexes"] == doc["allowlist"]["regexes"]
    assert FIELDS["global_allowlist"]["stopwords"] == doc["allowlist"]["stopwords"]
    assert FIELDS["global_allowlist"]["paths"] == doc["allowlist"]["paths"]
    for rid, f in FIELDS["rules"].items():
        src = by_id[rid]
        assert f["entropy"] == src.get("entropy") and f["keywords"] == src.get("keywords", []), rid
        assert f["regex_sha256"] == hashlib.sha256(src["regex"].encode()).hexdigest(), rid
        if "regex" in f:
            assert f["regex"] == src["regex"], rid
        left_out = f.get("omitted_key_shaped_literals", 0)
        ours = [x for a in f["allowlists"] for x in a.get("regexes", [])]
        theirs = [x for a in src.get("allowlists", []) for x in a.get("regexes", [])]
        assert len(theirs) - len(ours) == left_out and all(x in theirs for x in ours), rid


@pytest.mark.skipif(not CURL_GO.exists(), reason="local copy of gitleaks' curl rule file not found: NOT checked")
def test_the_port_answers_gitleaks_own_test_strings_as_gitleaks_expects():
    body = CURL_GO.read_text()
    body = body[body.index("func CurlHeaderAuth()"):]
    body = "\n".join(line for line in body.split("\n") if not line.strip().startswith("//"))
    must = re.findall(r"`([^`]*)`", body[body.index("tps := []string{"):body.index("fps := []string{")])
    must_not = re.findall(r"`([^`]*)`", body[body.index("fps := []string{"):body.index("return utils.Validate")])
    assert len(must) == 18 and len(must_not) == 9
    assert all(prefilters.bearer_token_hits(t) for t in must)
    assert not any(prefilters.bearer_token_hits(t) for t in must_not)


# ---- A11 (docs/minister-bug-hunt.md): the allowlist literals left out of the repository ----------------

def _left_out_literals(doc):
    """{rule id: the allowlist regexes the build script leaves out (key-shaped literals)}, from gitleaks' toml."""
    out = {}
    for r in doc["rules"]:
        if r["id"] not in FIELDS["rules"]:
            continue
        own = re.compile(gitleaks.go_to_python(r["regex"]))
        out[r["id"]] = [x for a in r.get("allowlists", []) for x in a.get("regexes", []) if own.search(x)]
    return out


@pytest.mark.skipif(not TOML.exists(), reason="local gitleaks.toml not found: NOT checked")
def test_a_key_on_gitleaks_own_allowlist_is_not_a_finding():
    """gitleaks' gcp-api-key allowlist lists published example keys as literal regexes. They are read here
    from the local toml (never copied into the repository): Kavach must drop each one, as gitleaks does."""
    doc = tomllib.loads(TOML.read_bytes().decode())
    literals = _left_out_literals(doc)["gcp-api-key"]
    assert literals, "the gcp-api-key allowlist in gitleaks.toml has literals"
    for lit in literals:
        for text in (lit + " ", "key = '" + lit + "'\n", "x " + lit + ";"):
            assert "gcp-api-key" not in [n for n, _ in prefilters.scan_vault_content(text)]


@pytest.mark.skipif(not TOML.exists(), reason="local gitleaks.toml not found: NOT checked")
def test_the_left_out_literals_are_kept_as_digests_only():
    doc = tomllib.loads(TOML.read_bytes().decode())
    for rid, lits in _left_out_literals(doc).items():
        kept = {(d["length"], d["sha256"]) for a in FIELDS["rules"][rid]["allowlists"] for d in a.get("literal_sha256", [])}
        assert kept == {(len(x), hashlib.sha256(x.encode()).hexdigest()) for x in lits}, rid
    assert not any(own_literal in json.dumps(FIELDS) for lits in _left_out_literals(doc).values() for own_literal in lits)


def test_a_literal_digest_allows_exactly_where_the_literal_regex_would():
    """A regex with no syntax matches a target exactly when it is a substring of it: the digest test must agree."""
    lit = "plain-word_42"
    al = gitleaks._Allowlist({"literal_sha256": [{"length": len(lit), "sha256": hashlib.sha256(lit.encode()).hexdigest()}]})
    for target in (lit, "a" + lit, lit + "b", "x" + lit + "y"):
        assert al.allows(target, target, target, None) == bool(re.search(lit, target))
    for target in ("plain-word_43", "plain-word_4", "", "PLAIN-WORD_42"):
        assert al.allows(target, target, target, None) == bool(re.search(lit, target))
