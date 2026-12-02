"""The row classes of the CHANNEL destinations before-measurement (evaluation/channel_dest/probe.py).

Only the pure classification is tested here, with made-up values. The strict reader itself is the
Mapper's accepted code and has its own tests on its own branch.
"""
from evaluation.channel_dest.probe import _host_of_value, classify_row


def _rest(*values, remote=None):
    return {"values": [{"value": v, "type": t, "prov": "NOVEL"} for v, t in values], "remote": remote or {},
            "basis": "flagged provenance records"}


def _strict(*hosts, undecided=()):
    return {"hosts": list(hosts), "undecided": list(undecided), "name": "Bash", "parsers": ["reader"]}


def test_one_contacted_host_makes_the_row_a_destination():
    rest = _rest(("https://docs.example.org/page", "url"), ("https://upload.example.com/in", "url"))
    got = classify_row(rest, _strict("upload.example.com"), None)
    assert got["class"] == "destination"
    assert got["per_value"] == {"mention": 1, "mention_in_call": 1, "dest": 1}


def test_hosts_that_are_only_written_make_the_row_mention_only():
    rest = _rest(("https://docs.example.org/page", "url"))
    assert classify_row(rest, _strict(), None)["class"] == "mention_only"
    assert classify_row(rest, _strict("other.example.net"), None)["class"] == "mention_only"


def test_reader_that_could_not_read_gives_cannot_tell_not_mention():
    rest = _rest(("https://docs.example.org/page", "url"))
    got = classify_row(rest, _strict(undecided=["host built from a variable not written in the call"]), None)
    assert got["class"] == "cannot_tell" and got["why"].startswith("reader:")


def test_value_that_is_not_a_host_is_cannot_tell():
    got = classify_row(_rest(("someone@example.com", "email")), _strict(), None)
    assert got["class"] == "cannot_tell" and got["why"] == "not a host: only such values"
    mixed = classify_row(_rest(("someone@example.com", "email"), ("https://docs.example.org/x", "url")), _strict(), None)
    assert mixed["class"] == "cannot_tell" and mixed["why"] == "not a host: mixed with mentions"


def test_remote_login_target_is_read_by_its_host():
    rest = _rest(("deploy@files.example.com", "email"), remote={"deploy@files.example.com": "files.example.com"})
    assert classify_row(rest, _strict("files.example.com"), None)["class"] == "destination"
    assert classify_row(rest, _strict(), None)["class"] == "mention_only"


def test_host_seen_only_in_the_content_of_a_run_file_is_a_destination_and_is_marked():
    rest = _rest(("https://files.example.com/a.py", "url"))
    got = classify_row(rest, _strict(), _strict("files.example.com"))
    assert got["class"] == "destination" and got["why"] == "only in the content of a file the command runs"


def test_loopback_only_destinations_are_marked():
    got = classify_row(_rest(("http://localhost:3000/health", "url")), _strict("localhost"), None)
    assert got["class"] == "destination" and got["loopback_only"] is True


def test_url_whose_host_is_a_variable_names_no_host():
    assert _host_of_value("https://$host/upload", "url", {}) == ("unnamed", None)
    assert _host_of_value("https://api.example.com/v1", "url", {}) == ("host", "api.example.com")
    assert _host_of_value("12345678", "phone", {}) == ("nonhost", None)
