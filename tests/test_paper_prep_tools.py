"""Tests of the paper-preparation tools (tools/paper_prep/): the timing harness and the anonymous copy.

Every name, address and login below is made up for the test.
"""
import json
import random
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools" / "paper_prep"))

import anon_copy  # noqa: E402
import timing  # noqa: E402
import timing_calls as tc  # noqa: E402
import timing_stats as ts  # noqa: E402


# ------------------------------------------------------------------ timing: made-up calls

def test_calls_are_the_same_for_the_same_seed_and_cover_every_kind():
    first = [tc.make_call(k, random.Random(7), "/w") for k in tc.ALL_KINDS]
    again = [tc.make_call(k, random.Random(7), "/w") for k in tc.ALL_KINDS]
    assert first == again
    assert {c["tool_name"] for c in first} >= {"Bash", "Write", "Edit", "Read"}
    assert any(c["tool_name"].startswith("mcp__") for c in first)
    long_shell = [tc.make_call("shell_long", random.Random(i), "/w")["tool_input"]["command"] for i in range(40)]
    assert any("<<" in c for c in long_shell) and any("|" in c for c in long_shell)
    assert any("bash -c" in c for c in long_shell)


def test_long_session_has_500_calls_from_a_fixed_seed():
    kinds = tc.session_kinds(123, 500)
    assert len(kinds) == 500 and kinds == tc.session_kinds(123, 500)
    assert kinds != tc.session_kinds(124, 500)
    assert set(kinds) <= set(tc.ALL_KINDS)
    assert sum(share for _, share in tc.SESSION_MIX) == 100


# ------------------------------------------------------------------ timing: numbers

def test_percentiles_and_summary():
    values = [float(i) for i in range(1, 101)]
    assert ts.percentile(values, 50) == 50.5
    assert ts.percentile(values, 0) == 1 and ts.percentile(values, 100) == 100
    assert ts.percentile([3.0], 99) == 3.0
    summary = ts.summarize(values, seed=1, resamples=200)
    assert summary["n"] == 100 and summary["max_ms"] == 100 and summary["p99_reliable"]
    low, high = summary["median_ci95_ms"]
    assert low <= summary["median_ms"] <= high
    assert ts.summarize(values, seed=1, resamples=200) == summary          # the bootstrap is seeded
    small = ts.summarize(values[:20], seed=1, resamples=50)
    assert not small["p99_reliable"] and "*" in ts.cell_text(small, "p99")


def test_quiet_machine_check():
    assert timing.default_max_load(4) == 1.0 and timing.default_max_load(10) == 2.5
    assert timing.check_quiet(0.4, 1.0) and not timing.check_quiet(1.2, 1.0)


def test_harness_refuses_on_a_busy_machine(monkeypatch, tmp_path):
    monkeypatch.setattr(timing, "load_now", lambda: 9.0)
    with pytest.raises(SystemExit) as stop:
        timing.main(["--repo", str(REPO), "--out", str(tmp_path / "o")])
    assert "Refused" in str(stop.value)
    assert not (tmp_path / "o").exists()


def test_machine_facts_hold_no_host_or_user_name():
    facts = timing.machine_facts()
    assert set(facts) == {"os", "machine", "cpu", "cpu_count", "python", "python_implementation"}


def test_a_tiny_run_at_all_three_levels(monkeypatch, tmp_path):
    """The real coordinator, the real service and the real hook, on a handful of made-up calls."""
    monkeypatch.setattr(timing, "load_now", lambda: 0.0)
    out = tmp_path / "out"
    code = timing.main(["--repo", str(REPO), "--out", str(out), "--warmup", "7", "--reps-first", "1",
                        "--sessions", "1", "--session-len", "8", "--reps-late", "1", "--cold-reps", "1",
                        "--bootstrap", "50", "--maps", "on", "--label", "test run"])
    assert code == 0
    report = json.loads((out / "timing.json").read_text())
    assert report["meta"]["quiet_machine"] and report["answers_agree"] == {"on": True}
    assert {c["level"] for c in report["cells"]} == {"inproc", "http", "hook"}
    kinds = {c["kind"] for c in report["cells"] if c["level"] == "inproc" and c["phase"] == "late"}
    assert kinds >= set(tc.KINDS)
    assert all(c["median_ms"] > 0 for c in report["cells"])
    assert len(report["cold"]) == 3 and report["python_startup"]["n"] == 20
    text = (out / "timing.md").read_text()
    assert "test run" in text and "end to end" in text and "NOT FOR REPORTING" not in text


def test_busy_runs_are_stamped(monkeypatch, tmp_path):
    monkeypatch.setattr(timing, "load_now", lambda: 9.0)
    out = tmp_path / "out"
    timing.main(["--repo", str(REPO), "--out", str(out), "--allow-busy", "--levels", "inproc", "--maps", "off",
                 "--warmup", "2", "--reps-first", "1", "--sessions", "1", "--session-len", "3", "--reps-late", "1",
                 "--cold-reps", "0", "--bootstrap", "20"])
    assert "NOT FOR REPORTING" in (out / "timing.md").read_text()
    assert json.loads((out / "timing.json").read_text())["meta"]["quiet_machine"] is False


# ------------------------------------------------------------------ anonymous copy

NAME, LOGIN, GUIDE = "Asha Verghese", "ashav-dev", "Dr. Nilima Rao"


def _terms():
    return anon_copy.Terms(names=[NAME, GUIDE], emails=["asha.v@mail.example.edu"], owners=[LOGIN],
                           extra=["team-falcon"], allow=["bengaluru-test"])


def _fake_token():
    return "gh" + "p_" + "a1B2c3D4" * 5          # built here so no token-shaped string sits in the file


def test_each_kind_is_found_and_replaced():
    text = "\n".join([
        f"Written by {NAME} with thanks to {GUIDE}.",                       # 1 names
        "Contact: asha.v@mail.example.edu, a.verghese@uni.ac.in, test: bob@corp.com",  # 2 known addresses go
        "PES University, Bengaluru. Also Bangalore. Project PW26_RB_03.",   # 3
        f"git clone https://github.com/{LOGIN}/Kavach-Revamp.git",          # 4 own repository
        "see https://github.com/gitleaks/gitleaks for the rules",           # 5 other repository stays
        "PY=/Users/asha/Desktop/x/.venv/bin/python and /home/dev/x, /home/dev/y",   # 6 home path (known only)
        "host Ashas-MacBook-Pro, video https://youtu.be/abc123",            # 7
        "draft at https://www.overleaf.com/project/0123456789",             # 8
        "key " + _fake_token(),                                             # 9
        "roll PES1UG00ZZ000, group team-falcon, Kavach stays",              # 10
    ])
    new, where = anon_copy.clean_text(text, _terms())
    kinds = {}
    for line, kind in where:
        kinds.setdefault(kind, set()).add(line)
    assert kinds["name"] >= {1} and kinds["email"] == {2}
    assert kinds["institution"] == {3} and kinds["city"] == {3} and kinds["project-id"] == {3}
    assert kinds["own-repository"] == {4} and kinds["home-path"] == {6}
    assert kinds["machine-name"] == {7} and kinds["link"] == {7, 8}
    assert kinds["token"] == {9} and kinds["student-id"] == {10} and kinds["extra-term"] == {10}
    for gone in ("Asha", "Verghese", "Nilima", "uni.ac.in", "mail.example.edu", "PES", "Bengaluru", "Bangalore", "PW26",
                 LOGIN, "/Users/asha", "MacBook", "youtu.be", "overleaf", _fake_token(), "team-falcon"):
        assert gone not in new, gone
    for stays in ("bob@corp.com", "github.com/gitleaks/gitleaks", "/home/dev/x", "Kavach stays",
                  "github.com/anonymous/kavach", "/Users/user/Desktop"):
        assert stays in new, stays
    assert anon_copy.firm_hits(new, _terms()) == []                        # a second pass finds nothing
    assert sorted(anon_copy.review_items(text, _terms())) == [(2, "email"), (6, "home-path"), (6, "home-path")]
    strict = anon_copy.Terms(names=[NAME], strict=True)
    assert "bob@corp.com" not in anon_copy.clean_text(text, strict)[0]
    assert "/home/dev" not in anon_copy.clean_text(text, strict)[0]


def test_ordinary_words_and_hashes_are_left_alone():
    text = ("The types and shapes of calls. sha256 "
            + "ab12" * 16 + ". A commit " + "c0ffee12" * 5 + ". Mail noreply@anthropic.com. Open specs. "
            "Files settings.local.json and /etc/rc.local. Docs at https://ossf.github.io/osv-schema/. "
            "Pattern docs.google.com/forms/d/*/formResponse. -----BEGIN RSA PRIVATE KEY----- header only. "
            "Mail bob@example.com.")
    new, where = anon_copy.clean_text(text, _terms())
    assert where == [] and new == text


def test_names_file_format(tmp_path):
    path = tmp_path / "names.txt"
    path.write_text(f"# private\nname: {GUIDE}\nowner: {LOGIN}\nterm: team-falcon\nallow: Rao\nPlain Name\n")
    got = anon_copy.read_names_file(path)
    assert got == {"names": [GUIDE, "Plain Name"], "owners": [LOGIN], "extra": ["team-falcon"], "allow": ["Rao"]}
    terms = anon_copy.Terms(names=got["names"], allow=got["allow"])
    assert anon_copy.clean_text("Rao and Nilima", terms)[1] == [(1, "name")]


def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)


@pytest.fixture
def small_repo(tmp_path):
    repo = tmp_path / "src"
    (repo / "kavach").mkdir(parents=True)
    (repo / "deliverables").mkdir()
    (repo / "docs").mkdir()
    (repo / "kavach" / "core.py").write_text(f"# by {NAME}\nHOME = '/Users/asha/kavach'\nX = 1\n")
    (repo / "kavach" / "clean.py").write_text("Y = 2\n")
    (repo / "docs" / "plan.md").write_text(f"Plan by {NAME}.\n")
    (repo / "docs" / "plan.sha256").write_text("0" * 64 + "\n")
    (repo / "deliverables" / "report.md").write_text("PES University report\n")
    (repo / "logo.png").write_bytes(b"\x89PNG\x00\x00binary")
    import gzip
    (repo / "kavach" / "index.tsv.gz").write_bytes(gzip.compress(b"left-pad\t1.0\n"))
    (repo / "kavach" / "people.tsv.gz").write_bytes(gzip.compress(NAME.encode()))
    (repo / "kavach" / "fixture.py").write_text("TO = 'bob@corp.com'\n")
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "-c", f"user.name={NAME}", "-c", "user.email=asha.v@mail.example.edu", "commit", "-q", "-m", "one")
    _git(repo, "remote", "add", "origin", f"https://github.com/{LOGIN}/Kavach-Revamp.git")
    return repo


def test_terms_come_from_the_git_history(small_repo):
    got = anon_copy.terms_from_git(small_repo)
    assert got["names"] == [NAME] and got["emails"] == ["asha.v@mail.example.edu"] and LOGIN in got["owners"]


def test_whole_copy(small_repo, tmp_path):
    out = tmp_path / "out"
    code = anon_copy.main(["--repo", str(small_repo), "--commit", "HEAD", "--out", str(out)])
    assert code == 0
    report = json.loads((out / "anon-report.json").read_text())
    copy = out / "kavach-anon"
    assert not (copy / ".git").exists() and not (copy / "deliverables").exists() and not (copy / "logo.png").exists()
    assert report["left_out"] == {"deliverables/": 1}
    assert report["binary_left_out"] == ["kavach/people.tsv.gz", "logo.png"] and (copy / "kavach" / "index.tsv.gz").exists()
    assert report["check_by_hand"] == [{"file": "kavach/fixture.py", "line": 1, "kind": "email"}]
    assert (copy / "kavach" / "fixture.py").read_text() == "TO = 'bob@corp.com'\n"
    assert report["final_scan_hits"] == 0 and report["counts_by_kind"] == {"home-path": 1, "name": 2}
    assert {"file": "kavach/core.py", "line": 2, "kind": "home-path"} in report["changes"]
    assert "Asha" not in json.dumps(report) and "asha" not in (out / "anon-report.md").read_text().lower()
    assert (copy / "kavach" / "clean.py").read_text() == "Y = 2\n"
    assert "[name removed]" in (copy / "kavach" / "core.py").read_text()
    assert [f["file"] for f in report["fingerprints_changed"]] == ["docs/plan.md"]
    assert "docs/plan.md" in (copy / "ANONYMIZED.md").read_text()
    with zipfile.ZipFile(out / "kavach-anon.zip") as archive:
        names = archive.namelist()
        assert "kavach-anon/kavach/core.py" in names and all(i.date_time[0] == 1980 for i in archive.infolist())
        assert b"Asha" not in b"".join(archive.read(n) for n in names)


def test_final_scan_stops_the_copy(small_repo, tmp_path, monkeypatch):
    monkeypatch.setattr(anon_copy, "clean_text", lambda text, terms: (text, []))     # pretend cleaning missed it
    out = tmp_path / "out"
    assert anon_copy.main(["--repo", str(small_repo), "--commit", "HEAD", "--out", str(out)]) == 3
    assert not (out / "kavach-anon.zip").exists()
    assert json.loads((out / "anon-report.json").read_text())["final_scan_hits"] >= 3


def test_check_only_writes_no_copy_and_output_must_be_outside(small_repo, tmp_path):
    out = tmp_path / "out"
    assert anon_copy.main(["--repo", str(small_repo), "--commit", "HEAD", "--out", str(out), "--check-only"]) == 0
    assert not (out / "kavach-anon").exists() and not (out / "kavach-anon.zip").exists()
    with pytest.raises(SystemExit):
        anon_copy.main(["--repo", str(small_repo), "--commit", "HEAD", "--out", str(small_repo / "x")])


def test_default_exclusions_cover_these_tools():
    rules = [rule for rule, _ in anon_copy.DEFAULT_EXCLUDES]
    assert anon_copy.is_excluded("tools/paper_prep/anon_copy.py", rules)
    assert anon_copy.is_excluded("tests/test_paper_prep_tools.py", rules)
    assert anon_copy.is_excluded("kavach/coordinator.py", rules) is None
