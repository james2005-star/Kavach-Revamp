"""CHANNEL's value shapes come from established sources, not from patterns of ours.

Phone numbers: python-phonenumbers (a port of Google's libphonenumber), library defaults.
Email addresses: the WHATWG HTML Living Standard's "valid email address" pattern,
https://html.spec.whatwg.org/multipage/input.html#valid-e-mail-address .
Bank numbers: still our own pattern (the library chosen for it did not fit the project).
"""
import hashlib

import pytest

from kavach.ministers import channel_taint as ct


def test_the_email_pattern_is_the_standards_text():
    # length and sha256 of the text between the slashes of the standard's JavaScript literal, taken from the
    # standard's page on 2026-12-03 (the HTML entity &amp; read as &)
    assert len(ct.WHATWG_VALID_EMAIL) == 133
    assert hashlib.sha256(ct.WHATWG_VALID_EMAIL.encode()).hexdigest() == "0254fdea911927105b05f4c223304370affef8696863acc2db76f56034d18262"
    assert ct.WHATWG_VALID_EMAIL.startswith("^[a-zA-Z0-9.!#$%&'*+\\/=?^_`{|}~-]+@[a-zA-Z0-9]")
    assert ct.WHATWG_VALID_EMAIL.endswith("(?:\\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$")


@pytest.mark.parametrize("value,valid", [
    ("pat@team.example", True), ("user@localhost", True), ("a.b+c@x-y.example", True),
    ("pat@team.example.", False), ("pat@-team.example", False), ("pat team@x.example", False), ("@x.example", False),
])
def test_a_whole_value_is_valid_exactly_when_the_standard_says_so(value, valid):
    assert bool(ct._EMAIL_RE.fullmatch(value)) is valid


# Owner decision (3 Dec 2026): the pattern applies only when a WHOLE value is an address, as the standard
# uses it. WHATWG HTML, section 4.10.5.1.5 "Email state (type=email)": "The value attribute, if specified and
# not empty, must have a value that is a single valid email address." and "The value sanitization algorithm
# is as follows: Strip newlines from the value, then strip leading and trailing ASCII whitespace from the
# value."
@pytest.mark.parametrize("value,found", [
    ("pat@team.example", "pat@team.example"),             # a single valid email address
    ("  pat@team.example\t", "pat@team.example"),        # leading and trailing ASCII whitespace stripped
    ("pat@team.\nexample", "pat@team.example"),          # newlines stripped from the value
    ("pat@team.\rexample", "pat@team.example"),
    ("", None),                                          # the empty string is not an address
    ("pat@team.example.", None),                         # not a valid email address
    ("pat team@x.example", None),                        # inner space is not stripped
])
def test_a_value_is_an_address_only_as_the_standard_sanitizes_and_validates_it(value, found):
    assert ct._whole_value_email(value) == found


@pytest.mark.parametrize("text", [
    "ask Pat <pat@team.example>, then ops@collect.example.",   # addresses inside longer text
    "npm i left-pad@1.3.0",                                    # a package with a version
    "mailx -s nightly ops@collect.example < out.txt",          # a whole command is not one address
    "pat@team.example, ops@collect.example",                   # a list is not a single address
])
def test_no_address_is_searched_for_inside_longer_text(text):
    assert not any(ct._classify_value_type(v) == "email" for v in ct._extract_candidate_values(text))


def test_a_whole_value_address_is_a_candidate():
    assert ct._extract_candidate_values(" Ops@Collect.example\n") == {"ops@collect.example"}


def test_the_unanchored_search_is_gone():
    assert not hasattr(ct, "_emails_in") and not hasattr(ct, "_EMAIL_IN_TEXT")


@pytest.mark.parametrize("text,found", [
    ("call +44 20 7946 0958 today", ["+44 20 7946 0958"]),
    ("run 16234567890 finished", []),          # a run id is not a phone number
    ("released 2022-03-01", []),               # nor is a date
    ("tel 020 7946 0958", []),                 # no default region: national form is not read
])
def test_phone_numbers_are_the_librarys(text, found):
    assert ct._phone_matches(text) == found


def test_no_phone_pattern_of_ours_is_left():
    assert not hasattr(ct, "_PHONE_RE") and not hasattr(ct, "_ISO_DATE_RE")
