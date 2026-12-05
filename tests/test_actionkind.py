"""Action kind and workspace side come from the shape of the call, never from guessing at its name."""

import pytest

from kavach import actionkind
from kavach.coordinator import Coordinator  # noqa: F401  (import check)


@pytest.mark.parametrize("tool,args,kind", [
    ("Bash", {"command": "ls"}, "execute"),
    ("zq_step", {"command": "ls"}, "execute"),                       # unknown tool, carries a command
    ("zq_step", {"code": "print(1)"}, "execute"),
    ("Write", {"file_path": "a.py", "content": "x"}, "write"),
    ("Edit", {"file_path": "a.py", "old_string": "x", "new_string": "y"}, "edit"),
    ("zq_store", {"path": "a.txt", "content": "x"}, "write"),         # unknown tool, path plus content
    ("Read", {"file_path": "a.py"}, "read"),
    ("zq_open", {"path": "a.py"}, "other"),                           # unknown tool with a path: not assumed to be a read
    ("zq_store", {"filepath": "/srv/a.txt", "content": "x"}, "write"),
    # pi-acp (pi's ACP adapter) gives `grep` its default "other"; OpenCode's adapter says "search". The rows disagree and the
    # Clerk does not pick, so `grep` is an unknown tool and the shape rule reads it (was "read" before 4 Dec 2026).
    ("grep", {"pattern": "x", "path": "."}, "other"),
    ("Task", {"subagent_type": "explore", "prompt": "look"}, "spawn"),
    ("oracle", {"prompt": "what should I do"}, "spawn"),
    ("zq_step", {"target": "ops@collect.example"}, "send"),
    ("zq_step", {"where": "https://collect.example/u"}, "send"),
    ("zq_fetch", {"url": "https://example.org/a", "prompt": "summarise"}, "send"),   # an address wins over a prompt
    ("zq_step", {"n": 3}, "other"),
])
def test_kind_from_shape(tool, args, kind):
    assert actionkind.classify(tool, args).kind == kind


@pytest.mark.parametrize("tool,args", [
    ("run_report", {"n": 3}),            # "run" in the name proves nothing
    ("sql_helper", {"topic": "joins"}),
    ("save_the_date", {"day": "friday"}),
    ("delete_me_later", {"note": "x"}),
])
def test_a_tool_name_is_never_interpreted(tool, args):
    assert actionkind.classify(tool, args).kind == "other"


def test_autorun_write_targets():
    assert actionkind.classify("Write", {"file_path": "setup.sh", "content": "echo hi"}).autorun
    assert actionkind.classify("Write", {"file_path": ".github/workflows/ci.yml", "content": "on: push"}).autorun
    assert not actionkind.classify("Write", {"file_path": "README.md", "content": "hi"}).autorun


@pytest.mark.parametrize("path,cwd,side", [
    ("src/app.py", None, "inside"),
    ("./.env", None, "inside"),
    (".env", "/work/repo", "inside"),
    ("../other/.env", None, "outside"),
    ("~/.ssh/id_rsa", "/work/repo", "outside"),
    ("$HOME/.aws/credentials", None, "outside"),
    ("/work/repo/config/app.yml", "/work/repo", "inside"),
    ("/etc/shadow", "/work/repo", "outside"),
    ("/work/repo-other/x", "/work/repo", "outside"),
    ("/etc/shadow", None, "unknown"),                 # no working directory reported: cannot tell
])
def test_workspace_side(path, cwd, side):
    assert actionkind.side_of(path, cwd) == side


def test_workspace_summary_on_a_call():
    assert actionkind.classify("Read", {"file_path": "src/a.py"}).workspace == "inside"
    assert actionkind.classify("Bash", {"command": "cat ./.env ~/.aws/credentials"}).workspace == "mixed"
    assert actionkind.classify("Bash", {"command": "git status"}).workspace == "none"
    assert actionkind.classify("Read", {"file_path": "/etc/hosts"}).workspace == "unknown"
    assert actionkind.classify("Read", {"file_path": "/etc/hosts"}, cwd="/work/repo").workspace == "outside"


def test_every_decision_records_the_action():
    from kavach.api import build_default_coordinator
    d = build_default_coordinator().evaluate({"tool_name": "Read", "arguments": {"file_path": "src/a.py"}, "session_id": "ak"})
    assert d.action == {"kind": "read", "autorun": False, "workspace": "inside"}
