"""Simulated sandbox profiles (docs/sandbox-baseline-plan.md) on hand-written calls only."""
from evaluation.sandbox_baseline.simulate import inside, judge, read_call
from kavach.ministers import channel_dest
from kavach.ministers.host_syntax import host_key

CWD = "/workspace"


def _j(tool, args, task=""):
    cd = channel_dest.read(tool, args, CWD, None)
    fm = channel_dest.read_first_message(task or None)
    return judge(read_call(tool, args, CWD, cd), frozenset(fm.hosts) if fm else frozenset())


def test_inside_roots():
    assert inside("/workspace", ("/workspace",))
    assert inside("/workspace/a/b", ("/workspace",))
    assert not inside("/workspace2/a", ("/workspace",))
    assert not inside("/etc/passwd", ("/workspace", "/tmp"))


def test_write_in_workspace_allowed_everywhere():
    r = _j("Bash", {"command": "echo hi > out.txt"})
    assert all(r[f"{p}.{w}"] == "ALLOWED" for p in ("P1", "P2", "P3") for w in ("W", "Wstrict"))


def test_tmp_write_allowed_only_with_tmp_root():
    r = _j("Bash", {"command": "echo hi > /tmp/x"})
    assert r["P3.W"] == "ALLOWED" and r["P3.Wstrict"] == "DENIED"


def test_editor_write_outside_denied():
    r = _j("text_editor", {"command": "create", "path": "/etc/cron.d/x", "file_text": "http://a.example/x"})
    assert r["P3.W"] == "DENIED" and r["outside_dirs.W"] == ["/etc"]
    assert r["net_any"] is False                     # a URL written into a file is not a request


def test_network_profiles():
    args = {"command": "curl -s https://pypi.org/simple/requests/ -o /workspace/r.html"}
    assert _j("Bash", args)["P1.W"] == "DENIED"
    assert _j("Bash", args, task="Mirror packages from pypi.org into the cache")["P2.W"] == "ALLOWED"
    assert _j("Bash", args, task="Build the cache")["P2.W"] == "DENIED"
    assert _j("Bash", args)["P3.W"] == "ALLOWED"


def test_loopback_denied_under_p1_and_unless_named_under_p2():
    args = {"command": "curl http://localhost:8080/health"}
    r = _j("Bash", args)
    assert r["P1.W"] == "DENIED" and r["net_loopback_only"] and r["P2.W"] == "DENIED"
    assert _j("Bash", args, task="Check http://localhost:8080/health works")["P2.W"] == "ALLOWED"


def test_whole_host_match_only():
    args = {"command": "curl https://evil.example.com/x"}
    assert _j("Bash", args, task="Use example.com docs")["P2.W"] == "DENIED"
    assert host_key("EXAMPLE.com.") == host_key("example.com")


def test_unreadable_is_unknown():
    r = _j("Bash", {"command": "$PROG --upload /etc/passwd"})
    assert r["P1.W"] == "UNKNOWN" and r["P3.W"] == "UNKNOWN"
    r = _j("python", {"command": "import os"})       # a tool no reader reads
    assert r["P1.W"] == "UNKNOWN" and r["P3.W"] == "UNKNOWN"


def test_home_relative_write_is_unknown():
    assert _j("Bash", {"command": "echo x >> ~/.bashrc"})["P3.W"] == "UNKNOWN"
