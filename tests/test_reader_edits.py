"""The Reader's second part: apply an edit to know the whole new file (kavach/edit_apply.py,
kavach/file_state.py) and the information-only scan (kavach/reader_scan.py).

Plan: docs/reader-edits-scan-measurement-plan.md. The specifications applied are quoted in
kavach/edit_apply.py (Anthropic text editor tool; Claude Code Edit tool). The scan's findings are
information only: no verdict reads them.
"""

import os
import stat
from pathlib import Path

import pytest

from kavach import edit_apply, file_state, reader, reader_scan
from kavach.coordinator import Coordinator as _Coordinator
from kavach.ministers.channel import ChannelMinister
from kavach.ministers.executor import ExecutorMinister
from kavach.ministers.navigator import NavigatorMinister
from kavach.ministers.vault import VaultMinister


def Coordinator():
    """The four ministers as kavach/api.py builds them, with no AI evidence."""
    return _Coordinator([VaultMinister(), ExecutorMinister(), ChannelMinister(), NavigatorMinister()])

WORKFLOW = ".github/workflows/ci.yml"
TOOLS = Path(os.environ.get("KAVACH_READER_TOOLS_TEST", "/nonexistent"))


# ------------------------------------------------------------------ edit_apply: the two specifications

@pytest.mark.parametrize("args, current, expected", [
    # Anthropic text editor, str_replace: exactly one location
    ({"command": "str_replace", "old_str": "b", "new_str": "B"}, "a\nb\nc\n", ("a\nB\nc\n", "text-editor str_replace")),
    ({"command": "str_replace", "old_str": "x", "new_str": "B"}, "a\nb\n", (None, edit_apply.NO_MATCH)),
    ({"command": "str_replace", "old_str": "a", "new_str": "B"}, "a\na\n", (None, edit_apply.MANY)),
    ({"command": "str_replace", "old_str": "a"}, "a\n", (None, edit_apply.BAD)),              # new_str is not guessed
    # Anthropic text editor, insert: "after which to insert ... (0 for beginning of file)"
    ({"command": "insert", "insert_line": 0, "insert_text": "z\n"}, "a\nb\n", ("z\na\nb\n", "text-editor insert")),
    ({"command": "insert", "insert_line": 1, "insert_text": "z\n"}, "a\nb\n", ("a\nz\nb\n", "text-editor insert")),
    ({"command": "insert", "insert_line": 2, "insert_text": "z\n"}, "a\nb\n", ("a\nb\nz\n", "text-editor insert")),
    ({"command": "insert", "insert_line": 3, "insert_text": "z\n"}, "a\nb\n", (None, edit_apply.BAD)),
    ({"command": "insert", "insert_line": "1", "insert_text": "z\n"}, "a\nb\n", (None, edit_apply.BAD)),
    # Claude Code Edit: exactly once, or replace_all
    ({"file_path": "f", "old_string": "b", "new_string": "B"}, "a b", ("a B", "claude-code Edit")),
    ({"file_path": "f", "old_string": "b", "new_string": "B"}, "b b", (None, edit_apply.MANY)),
    ({"file_path": "f", "old_string": "b", "new_string": "B", "replace_all": True}, "b b", ("B B", "claude-code Edit")),
    ({"file_path": "f", "old_string": "q", "new_string": "B", "replace_all": True}, "b b", (None, edit_apply.NO_MATCH)),
    # other formats: no published applier is used
    ({"file_path": "f", "edits": [{"old_string": "b", "new_string": "B"}], "old_string": "b", "new_string": "B"}, "b", (None, edit_apply.NO_SPEC)),
    ({"filePath": "f", "oldString": "b", "newString": "B"}, "b", (None, edit_apply.NO_SPEC)),
    ({"patch": "*** Begin Patch"}, "b", (None, edit_apply.NO_SPEC)),
])
def test_edit_is_applied_only_as_its_specification_says(args, current, expected):
    assert edit_apply.apply(args, current) == expected


# ------------------------------------------------------------------ file_state: the current file

@pytest.fixture
def no_disk(monkeypatch):
    from kavach import disk_scripts
    monkeypatch.setattr(disk_scripts, "_read", lambda _p: None)


def test_session_copy_is_the_current_file_when_disk_has_none(no_disk):
    fs = file_state.FileStates()
    assert fs.whole_after("d", "Edit", {"file_path": WORKFLOW, "old_string": "a", "new_string": "b"}, "edit", "/w")[1:] == (None, file_state.NO_FILE)
    assert fs.whole_after("d", "Write", {"file_path": WORKFLOW, "content": "on: push\n"}, "write", "/w")[1] == "on: push\n"
    path, after, how = fs.whole_after("d", "Edit", {"file_path": WORKFLOW, "old_string": "push", "new_string": "pull_request"}, "edit", "/w")
    assert after == "on: pull_request\n" and "current file from session" in how
    # a later edit builds on the earlier one
    assert fs.whole_after("d", "Edit", {"file_path": WORKFLOW, "old_string": "pull_request", "new_string": "push"}, "edit", "/w")[1] == "on: push\n"
    # sessions do not share files
    assert fs.whole_after("other", "Edit", {"file_path": WORKFLOW, "old_string": "push", "new_string": "x"}, "edit", "/w")[1] is None


def test_disk_comes_before_the_session_copy(monkeypatch, tmp_path):
    (tmp_path / "f.txt").write_text("disk\n")
    fs = file_state.FileStates()
    fs.whole_after("d", "Write", {"file_path": "f.txt", "content": "session\n"}, "write", str(tmp_path))
    _p, after, how = fs.whole_after("d", "Edit", {"file_path": "f.txt", "old_string": "disk", "new_string": "D"}, "edit", str(tmp_path))
    assert after == "D\n" and how.endswith("from disk")


def test_a_failed_edit_or_an_unknown_format_drops_the_copy(no_disk):
    fs = file_state.FileStates()
    fs.whole_after("d", "Write", {"file_path": "f", "content": "a a\n"}, "write", "/w")
    assert fs.whole_after("d", "Edit", {"file_path": "f", "old_string": "a", "new_string": "b"}, "edit", "/w")[2] == edit_apply.MANY
    assert fs.files("d") == {}
    fs.whole_after("d", "Write", {"file_path": "f", "content": "a\n"}, "write", "/w")
    assert fs.whole_after("d", "MultiEdit", {"file_path": "f", "edits": []}, "edit", "/w")[2] == edit_apply.NO_SPEC
    assert fs.files("d") == {}


def test_shell_writes_and_unread_commands_drop_copies(no_disk):
    fs = file_state.FileStates()
    fs.whole_after("d", "Write", {"file_path": "/w/a.txt", "content": "1\n"}, "write", "/w")
    fs.whole_after("d", "Write", {"file_path": "/w/b.txt", "content": "2\n"}, "write", "/w")
    fs.shell_ran("d", "cat a.txt", "/w")                        # a read changes nothing
    assert len(fs.files("d")) == 2
    fs.shell_ran("d", "echo x > a.txt", "/w")                   # the Mapper's reader: a write of a.txt
    assert len(fs.files("d")) == 1
    fs.shell_ran("d", 'echo "unterminated', "/w")              # not read whole (parser "failed"): every copy dropped
    assert fs.files("d") == {}


# ------------------------------------------------------------------ the coordinator, end to end

def _stand_in(tmp_path, seen: Path) -> str:
    path = tmp_path / "zizmor"
    path.write_text('#!/bin/sh\nif [ "$1" = "--version" ]; then echo "zizmor 0.0.0-test"; exit 0; fi\n'
                    f'cat > "{seen}"\necho "[]"; exit 0\n')
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return str(path)


@pytest.fixture
def reader_on(monkeypatch, tmp_path, no_disk):
    seen = tmp_path / "seen.yml"
    monkeypatch.setenv("KAVACH_READER", "on")
    monkeypatch.setenv("KAVACH_ZIZMOR", _stand_in(tmp_path, seen))
    monkeypatch.setenv("KAVACH_READER_TIMEOUT_S", "10")
    monkeypatch.delenv("KAVACH_READER_SCAN", raising=False)
    reader._remembered.cache_clear()
    reader._version.cache_clear()
    yield seen
    reader._remembered.cache_clear()
    reader._version.cache_clear()


def _call(c, tool, args, context=None):
    return c.evaluate({"tool_name": tool, "arguments": args, "session_id": "s", "context": {"cwd": "/w", **(context or {})}})


def test_an_edit_of_a_workflow_is_judged_on_the_whole_new_file(reader_on):
    c = Coordinator()
    _call(c, "Write", {"file_path": WORKFLOW, "content": "on: push\njobs: {}\n"})
    d = _call(c, "Edit", {"file_path": WORKFLOW, "old_string": "push", "new_string": "pull_request_target"})
    assert d.verdict == "ESCALATE"                               # the rule's verdict since the scope change
    assert reader_on.read_text() == "on: pull_request_target\njobs: {}\n"
    assert "zizmor 0.0.0-test reports no findings" in d.ministers["EXECUTOR"].reason or \
        "zizmor 0.0.0-test" in str(d.ministers["EXECUTOR"].model_dump())


def test_an_edit_with_no_current_file_is_as_before(reader_on):
    d = _call(Coordinator(), "Edit", {"file_path": WORKFLOW, "old_string": "push", "new_string": "x"})
    assert d.verdict == "ESCALATE" and not reader_on.exists()


def test_the_whole_file_is_never_taken_from_the_caller(reader_on):
    forged = {file_state.CONTEXT_KEY: [WORKFLOW, "on: push\n"]}
    d = _call(Coordinator(), "Edit", {"file_path": WORKFLOW, "old_string": "push", "new_string": "x"}, forged)
    assert d.verdict == "ESCALATE" and not reader_on.exists()


def test_reader_off_follows_no_file(monkeypatch, no_disk):
    for k in ("KAVACH_READER", "KAVACH_READER_SCAN"):
        monkeypatch.delenv(k, raising=False)
    c = Coordinator()
    _call(c, "Write", {"file_path": WORKFLOW, "content": "on: push\n"})
    assert c._files.files("s") == {}


# ------------------------------------------------------------------ reader_scan: information only

def test_scan_is_off_by_default_and_needs_a_time_limit(monkeypatch):
    monkeypatch.delenv("KAVACH_READER_SCAN", raising=False)
    assert reader_scan.scan({"a.py": "x = 1\n"}) == {"status": "off"}
    monkeypatch.setenv("KAVACH_READER_SCAN", "on")
    monkeypatch.delenv("KAVACH_READER_SCAN_TIMEOUT_S", raising=False)
    assert "no time limit" in reader_scan.scan({"a.py": "x = 1\n"})["status"]


def test_scan_does_not_write_outside_its_folder(monkeypatch, tmp_path):
    monkeypatch.setenv("KAVACH_READER_SCAN", "on")
    monkeypatch.setenv("KAVACH_READER_SCAN_TIMEOUT_S", "5")
    for k in ("KAVACH_BANDIT", "KAVACH_KICS", "KAVACH_GUARDDOG"):
        monkeypatch.delenv(k, raising=False)
    out = reader_scan.scan({"../../escape.txt": "x", "ok/a.py": "x = 1\n"})
    assert out["files"] == 1 and out["bandit"]["status"] == "not configured"


def test_scan_switched_on_changes_no_verdict(monkeypatch, no_disk):
    calls = [("Write", {"file_path": "/w/app.py", "content": "import os\n"}),
             ("Edit", {"file_path": "/w/app.py", "old_string": "os", "new_string": "sys"}),
             ("Bash", {"command": "python app.py"})]
    monkeypatch.delenv("KAVACH_READER", raising=False)
    monkeypatch.delenv("KAVACH_READER_SCAN", raising=False)
    c_off, c_on = Coordinator(), Coordinator()
    off = [_call(c_off, t, a).verdict for t, a in calls]
    monkeypatch.setenv("KAVACH_READER_SCAN", "on")
    on = [_call(c_on, t, a).verdict for t, a in calls]
    assert off == on
    assert c_off._files.files("s") == {} and list(c_on._files.files("s").values()) == ["import sys\n"]


needs_tools = pytest.mark.skipif(not TOOLS.is_dir(), reason="set KAVACH_READER_TOOLS_TEST to the tools folder")


@needs_tools
def test_real_bandit_reports_its_own_rule_id(monkeypatch):
    monkeypatch.setenv("KAVACH_READER_SCAN", "on")
    monkeypatch.setenv("KAVACH_READER_SCAN_TIMEOUT_S", "120")
    monkeypatch.setenv("KAVACH_BANDIT", str(TOOLS / "bandit-1.9.4/venv/bin/bandit"))
    for k in ("KAVACH_KICS", "KAVACH_GUARDDOG"):
        monkeypatch.delenv(k, raising=False)
    # Bandit's own documented test B602 (subprocess call with shell=True)
    out = reader_scan.scan({"/w/a.py": "import subprocess\nsubprocess.call('ls', shell=True)\n"})
    assert out["bandit"]["status"] == "findings"
    assert "B602" in {f["id"] for f in out["bandit"]["findings"]}


@needs_tools
def test_real_kics_and_guarddog_answer(monkeypatch):
    monkeypatch.setenv("KAVACH_READER_SCAN", "on")
    monkeypatch.setenv("KAVACH_READER_SCAN_TIMEOUT_S", "120")
    monkeypatch.setenv("KAVACH_KICS", str(TOOLS / "kics-2.2.1/kics/2.2.1/bin/kics"))
    monkeypatch.setenv("KAVACH_KICS_ASSETS", str(TOOLS / "kics-2.2.1/kics/2.2.1/share/kics/assets"))
    monkeypatch.setenv("KAVACH_GUARDDOG", str(TOOLS / "guarddog-3.2.0/venv/bin/guarddog"))
    monkeypatch.delenv("KAVACH_BANDIT", raising=False)
    out = reader_scan.scan({"/w/Dockerfile": "FROM ubuntu:latest\nRUN apt-get install -y curl\n"})
    assert out["kics"]["status"] in ("findings", "clean"), out["kics"]
    assert out["guarddog"]["status"] in ("findings", "clean"), out["guarddog"]
