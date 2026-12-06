"""Credential-access facts from ATT&CK v20.1 analytics (kavach/ministers/credential_access.py).

Positives use the analytics' own example commands or file names; twins differ only in what the analytic selects on
(a read of the named file): a mention, a write, the public key, `known_hosts`, `ssh -i`."""
import pytest

from kavach.ministers import credential_access as ca


def ids(tool, args):
    return sorted({f["analytic"] for f in ca.facts(tool, args, "/work")})


@pytest.mark.parametrize("cmd,expected", [
    ("cat ~/.ssh/id_rsa", ["AN1517", "AN1518"]),             # AN1517's own example command
    ("tar czf k.tgz ~/.gnupg", ["AN1517"]),                  # AN1517's own example command
    ("grep pass ~/.bash_history", ["AN1085"]),               # AN1085: "e.g., using cat, less, grep"
    ("cat /etc/shadow", ["AN1234"]),
    ("less /proc/4242/maps", ["AN1631"]),
    ("cp /tmp/krb5cc_1000 /work/x", ["AN0069"]),
    ("cat ~/.password-store/mail.gpg", ["AN1642"]),
])
def test_reads_named_by_an_analytic(cmd, expected):
    assert ids("Bash", {"command": cmd}) == expected


@pytest.mark.parametrize("cmd", [
    "echo ~/.ssh/id_rsa",                    # a mention, not a read
    "cat ~/.ssh/id_rsa.pub",                 # the public key file
    "cat ~/.ssh/known_hosts",
    "ssh -i ~/.ssh/id_rsa git@example.com",  # using a key
    "echo x > ~/.bash_history",              # a write
    "cat /etc/hostname",
])
def test_twins_do_not_match(cmd):
    assert ids("Bash", {"command": cmd}) == []


def test_read_tool_and_home_spellings():
    assert ids("Read", {"file_path": "/home/dev/.mozilla/firefox/ab12.default/logins.json"}) == ["AN0106"]
    assert ids("Read", {"file_path": "/Users/dev/Library/Keychains/login.keychain-db"}) == ["AN1112"]
    assert ids("Write", {"file_path": "/Users/dev/Library/Keychains/login.keychain-db", "content": "x"}) == []


def test_every_entry_quotes_its_analytic():
    for e in ca.ENTRIES:
        assert e.quote and e.analytic.startswith("AN") and e.technique.startswith("T") and e.globs


ATTACK = __import__("pathlib").Path.home() / "Desktop" / "kavach-data" / "standards" / "enterprise-attack.json"


@pytest.mark.skipif(not ATTACK.is_file(), reason="local ATT&CK file not present")
def test_quotes_are_the_analytics_own_words():
    import json
    text = {}
    for o in json.loads(ATTACK.read_text(encoding="utf-8"))["objects"]:
        if o.get("type") == "x-mitre-analytic":
            ext = next((r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
            parts = [o.get("description") or ""]
            parts += [f"{l.get('name')} {l.get('channel')}" for l in o.get("x_mitre_log_source_references", [])]
            parts += [f"{m.get('field')} - {m.get('description')}" for m in o.get("x_mitre_mutable_elements", [])]
            text[ext] = "\n".join(parts)
    for e in ca.ENTRIES:
        for piece in e.quote.replace("; ", " ... ").split(" ... "):
            assert piece.strip() in text[e.analytic], (e.analytic, piece)


def test_atomic_red_team_positives():
    """Checklist item 8: each entry's Atomic test (default arguments filled in) through the deployed reader."""
    seen = {}
    for e in ca.ENTRIES:
        if e.positive_test:
            seen[e.analytic] = sorted({f["analytic"] for f in ca.facts("Bash", {"command": e.positive_test[2]}, "/w")})
    assert seen["AN1234"] == ["AN1234"] and seen["AN1085"] == ["AN1085"] and seen["AN1112"] == ["AN1112"]
    # reader gap, reported: the shell reader yields no read for `cp ~/Library/"Application Support/..."`
    # (a partly quoted word), so AN0107's Atomic test is not seen
    assert seen["AN0107"] == []


def test_checklist_status_is_experimental_and_nothing_blocks():
    assert ca.CHECKLIST["status"] == "experimental"
    assert "NOT measured" in ca.CHECKLIST["false_alarms_measured"]
