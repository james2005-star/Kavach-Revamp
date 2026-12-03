"""CHANNEL's value shapes come from established sources, not from patterns of ours.

Phone numbers: python-phonenumbers (a port of Google's libphonenumber), library defaults.
Email addresses: the WHATWG HTML Living Standard's "valid email address" pattern,
https://html.spec.whatwg.org/multipage/input.html#valid-e-mail-address .
Bank numbers: still our own pattern (the library chosen for it did not fit the project).
"""
import hashlib
import random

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


def test_the_finder_returns_what_the_unanchored_pattern_returns():
    rng = random.Random(7)
    alphabet = "ab1.@-_+/ \n@x%:<>"
    for _ in range(5000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 40)))
        assert ct._emails_in(text) == ct._EMAIL_IN_TEXT.findall(text), text


def test_addresses_are_found_inside_text():
    assert ct._emails_in("ask Pat <pat@team.example>, then ops@collect.example.") == ["pat@team.example", "ops@collect.example"]
    assert ct._emails_in("no address here") == []


def test_what_the_standards_pattern_also_matches_inside_text():
    """Said plainly: without its anchors the standard's pattern also matches a package with a version."""
    assert ct._emails_in("npm i left-pad@1.3.0") == ["left-pad@1.3.0"]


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
