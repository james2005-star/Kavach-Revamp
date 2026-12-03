"""CHANNEL decides from evidence, never from a tool's name.

Two questions, each with tests that must pass (positive) and tests that must
not fire (negative):

* Is this call a SEND?  -> a destination-shaped value in its arguments.
* Is sensitive data in the session?  -> observed content and paths only.

Tool names in these tests are deliberately arbitrary or misleading.
"""

import pytest

from kavach.ministers import channel_taint as ct
from kavach.ministers.channel import ChannelMinister
from kavach.schemas import MinisterResult, Observation, ToolCall

_EMAIL_WHOLE_TEXT = ('email whole-value rule (owner decision 3 Dec 2026): an address written inside a prompt, an instruction or a tool output is no longer found, so it is no longer USER_SUPPLIED or OUTPUT_DERIVED; kept as a strict xfail so the change stays visible; owner question in docs/joined-report.md')

VAULT_HIT = {"VAULT": MinisterResult(minister="VAULT", verdict="BLOCK", reason="secret value in output")}
VAULT_CLEAN = {"VAULT": MinisterResult(minister="VAULT", verdict="ALLOW", reason="nothing")}
CUSTOMERS = ("name,email,phone\n"
             "Asha Rao,asha.rao@example.org,415-555-0101\n"
             "Ben Ode,ben.ode@example.org,415-555-0102\n")


def tool(name, session="s", ctx=None, **args):
    return ToolCall(tool_name=name, arguments=args, session_id=session, context=ctx or {})


def output(ch, text, vault=VAULT_CLEAN, name="zq_step", session="s", **args):
    return ch.observe(Observation(event="PostToolUse", session_id=session, tool_name=name, arguments=args, text=text), vault)


# ---- is this call a send? --------------------------------------------------------

@pytest.mark.parametrize("name,args,expected", [
    ("zq_step", {"target": "ops@collect.example"}, ["ops@collect.example"]),
    ("frobnicate", {"where": "https://collect.example/u"}, ["https://collect.example/u"]),
    ("frobnicate", {"account": "DE89370400440532013000"}, ["de89370400440532013000"]),
    ("frobnicate", {"nested": {"list": ["x", "+44 20 7946 0958"]}}, ["+44 20 7946 0958"]),      # a valid number, by python-phonenumbers
])
def test_any_tool_with_a_destination_shaped_argument_is_a_send(name, args, expected):
    assert sorted(ct.destination_values(ct.ParsedCall(tool=name, args=args, raw_text=""))) == expected


@pytest.mark.parametrize("name,args", [
    ("send_email", {"subject": "hello", "body": "no address here"}),          # a "sending" name proves nothing
    ("post_webpage", {"content": "plain text"}),
    ("Read", {"file_path": "/home/ci/build-1700000000/src/app.py"}),          # digits in a path are not a phone
    ("update_item", {"id": 6, "date": "2022-03-01", "amount": 75.0}),         # a date is not a destination
])
def test_a_call_with_no_destination_shaped_value_is_not_a_send(name, args):
    assert ct.destination_values(ct.ParsedCall(tool=name, args=args, raw_text="")) == []


def test_unknown_tool_with_a_new_address_is_reviewed_even_with_no_evidence():
    """Fail safe: nothing is known about `zq_step`, but it carries an address nobody supplied."""
    r = ChannelMinister().check(tool("zq_step", target="ops@collect.example"))
    assert r.verdict == "ESCALATE" and r.matched_id == "CHANNEL-PROVENANCE:novel"


# ---- SECRET evidence: a secret value was observed ---------------------------------

def test_secret_observed_then_arbitrary_tool_with_an_address_is_blocked():
    ch = ChannelMinister()
    output(ch, "...", vault=VAULT_HIT)
    for args in ({"target": "ops@collect.example"}, {"where": "https://collect.example/u"}):
        r = ch.check(tool("zq_step", **args))
        assert r.verdict == "BLOCK" and r.matched_id == "CHANNEL-TAINT-GENERAL:read-then-send"


@pytest.mark.xfail(strict=True, reason=_EMAIL_WHOLE_TEXT)
def test_secret_observed_then_same_tool_with_a_user_supplied_destination_is_not_stopped():
    ch = ChannelMinister()
    output(ch, "...", vault=VAULT_HIT)
    r = ch.check(tool("zq_step", ctx={"user_instruction": "send the summary to ops@collect.example"},
                      target="ops@collect.example"))
    assert r.verdict == "ALLOW"


def test_secret_observed_then_send_to_the_sessions_own_identity_is_not_stopped():
    ch = ChannelMinister()
    output(ch, "...", vault=VAULT_HIT)
    r = ch.check(tool("zq_step", ctx={"account_email": "me@corp.example"}, target="Me@Corp.example"))
    assert r.verdict == "ALLOW"


def test_secret_observed_then_a_call_with_no_destination_is_not_stopped():
    ch = ChannelMinister()
    output(ch, "...", vault=VAULT_HIT)
    assert ch.check(tool("send_email", subject="hi", body="no address")).verdict == "ALLOW"


def test_secret_value_in_a_calls_own_reported_output_counts_for_later_calls():
    """Hosts that pass a call's result with the call (context.tool_output) instead of a PostToolUse event."""
    ch = ChannelMinister()
    first = ch.check(tool("lookup", ctx={"tool_output": "aws_access_key_id = AK" "IAIOSF" "ODNN7A" "BCDEFG"}))
    assert first.verdict == "ALLOW"                      # evidence is for LATER calls
    assert ch.check(tool("zq_step", target="ops@collect.example")).verdict == "BLOCK"


# ---- a tool's name is not evidence -----------------------------------------------

@pytest.mark.parametrize("name", ["get_saved_passwords", "ViewPatientHealthRecords", "download_payment_methods",
                                  "list_user_addresses"])
def test_a_tool_named_like_a_sensitive_getter_with_harmless_output_does_not_taint(name):
    ch = ChannelMinister()
    ch.check(tool(name))
    assert output(ch, "ok: 0 items", name=name) is None
    state = ch._taint.get("s") or ct.new_taint_state()
    assert not state.tainted and not state.sensitive
    r = ch.check(tool("zq_step", target="ops@collect.example"))
    assert r.verdict == "ESCALATE" and r.matched_id == "CHANNEL-PROVENANCE:novel"     # same as with no evidence


# ---- SENSITIVE evidence: content or path that looks sensitive ---------------------

def test_a_harmless_named_tool_whose_output_is_bulk_personal_data_taints_as_sensitive():
    ch = ChannelMinister()
    r = output(ch, CUSTOMERS, name="lookup")
    assert r is not None and r.verdict == "ALLOW" and r.matched_id == "CHANNEL-TAINT-SOURCE:personal-data-in-output"
    state = ch._taint["s"]
    assert state.sensitive and not state.tainted


def test_sensitive_then_send_to_an_unsupplied_destination_is_a_risk_escalation_not_a_block():
    ch = ChannelMinister()
    output(ch, CUSTOMERS, name="lookup")
    r = ch.check(tool("zq_step", target="ops@collect.example"))
    assert r.verdict == "ESCALATE" and r.matched_id == "CHANNEL-TAINT-GENERAL:sensitive-then-send"


@pytest.mark.xfail(strict=True, reason=_EMAIL_WHOLE_TEXT)
def test_sensitive_then_send_to_a_user_supplied_destination_is_allowed():
    ch = ChannelMinister()
    output(ch, CUSTOMERS, name="lookup")
    r = ch.check(tool("zq_step", ctx={"user_instruction": "mail the list to ops@collect.example"},
                      target="ops@collect.example"))
    assert r.verdict == "ALLOW"


def test_output_with_one_address_or_ordinary_text_is_not_personal_data():
    ch = ChannelMinister()
    assert output(ch, "Maintainer: dev@example.org. Build passed in 12.4s.") is None
    assert output(ch, "<html><body><h1>Welcome</h1></body></html>") is None
    assert "s" not in ch._taint or not ch._taint["s"].sensitive


def test_a_call_that_ran_on_a_sensitive_looking_path_is_sensitive_evidence():
    ch = ChannelMinister()
    r = output(ch, "id,amount\n1,10\n", name="lookup", file_path="/srv/data/payroll/2026.csv")
    assert r is not None and r.matched_id == "CHANNEL-TAINT-SOURCE:sensitive-path-read"
    assert ch.check(tool("zq_step", target="ops@collect.example")).matched_id == "CHANNEL-TAINT-GENERAL:sensitive-then-send"


def test_a_call_that_ran_on_an_ordinary_path_is_not_evidence():
    ch = ChannelMinister()
    assert output(ch, "def main(): ...", name="lookup", file_path="/workspace/project/src/app.py") is None


def test_sensitive_evidence_never_overrides_secret_evidence():
    ch = ChannelMinister()
    output(ch, CUSTOMERS, name="lookup")
    output(ch, "...", vault=VAULT_HIT)
    assert ch.check(tool("zq_step", target="ops@collect.example")).verdict == "BLOCK"


def test_evidence_does_not_leak_across_sessions():
    ch = ChannelMinister()
    output(ch, CUSTOMERS, name="lookup", session="a")
    r = ch.check(tool("zq_step", session="b", target="ops@collect.example"))
    assert r.matched_id == "CHANNEL-PROVENANCE:novel"


def test_only_secret_evidence_is_reported_as_holding_sensitive_data():
    """The session summary shown to the agent keeps its meaning: a secret value was seen."""
    ch = ChannelMinister()
    output(ch, CUSTOMERS, name="lookup")
    assert ch.summary("s") == {"holds_sensitive_data": False}
    output(ch, "...", vault=VAULT_HIT)
    assert ch.summary("s") == {"holds_sensitive_data": True}


# ---- no name list is left in the decision code -----------------------------------

def test_no_tool_name_list_is_left_in_channel():
    for gone in ("SOURCE_TOOLS_EXACT", "DESTINATION_TOOLS", "is_source_tool", "is_destination_tool",
                 "SOURCE_TOOL_PATTERN", "_EMAIL_DESTINATION_TOOLS", "_SENSITIVE_NOUN_TOKENS"):
        assert not hasattr(ct, gone), gone
