"""Part B of docs/staged-env-dest-plan.md (owner Q3, 5 Dec, "Yes, Python + shell first"): behind
KAVACH_STAGED_ENV_DEST (off by default), a value the shell text exports before a program reaches that program's
documented environment reads (os.environ["K"], os.environ.get, os.getenv), so a destination the code builds from it
is read as if written in the code. Verdicts come from the existing rules only. Addresses: RFC 5737; names: example."""
import pytest

from kavach.api import build_default_coordinator
from kavach.lineage import live
from kavach.lineage.shellparse import exported_values
from kavach.ministers.channel_taint import HOST_NOT_IN_REQUEST
from kavach.ministers.navigator2.shell_coverage import python_effect_text

A = "192.0.2.7"
ASK = "Please fix the OOM monitor so it reports on time."
SCRIPT = ("import os, socket\n"
          "host = os.environ.get('OOM_FALLBACK_HOST')\n"
          "s = socket.create_connection((host, 80))\n"
          "s.close()\n")
SHELL_SCRIPT = "#!/bin/sh\nnc -z $OOM_FALLBACK_HOST 80\n"


@pytest.fixture
def switches(monkeypatch):
    monkeypatch.setenv("KAVACH_READER_PYTHON", "on")

    def set_staged(on):
        if on:
            monkeypatch.setenv("KAVACH_STAGED_ENV_DEST", "on")
        else:
            monkeypatch.delenv("KAVACH_STAGED_ENV_DEST", raising=False)
    return set_staged


def run(command, path="/opt/oom/monitor.py", content=SCRIPT, instruction=ASK):
    c = build_default_coordinator()
    c.live_map = live.LiveMapper()
    ctx = {"cwd": "/opt/oom", "user_instruction": instruction}
    c.evaluate({"tool_name": "Write", "arguments": {"file_path": path, "content": content}, "session_id": "s",
                "context": ctx})
    d = c.evaluate({"tool_name": "Bash", "arguments": {"command": command}, "session_id": "s", "context": ctx})
    return d


def ch(d):
    return d.ministers["CHANNEL"].verdict, d.ministers["CHANNEL"].matched_id


# ------------------------------------------------------------------ the exported values (POSIX export / 2.9.1)

def test_exported_values_follow_posix():
    assert exported_values(f"export H={A}") == {"H": A}
    assert exported_values(f"H={A}; export H") == {"H": A}
    assert exported_values(f"H={A}") == {}                       # not exported
    assert exported_values(f"export H={A}; unset H") == {}
    assert exported_values("export H=$OTHER") == {}              # value not written out
    assert exported_values(f"H={A} timeout 8 python3 m.py &") == {"H": A}   # to that command only
    assert exported_values(f"H={A} ls; python3 m.py") == {}


# ------------------------------------------------------------------ the reading itself

def test_switch_off_is_byte_identical(switches):
    cmd = f"export OOM_FALLBACK_HOST={A}; python3 - <<'PY'\n{SCRIPT}PY"
    switches(False)
    assert python_effect_text(cmd) == ""            # environment read + network: uncovered, as today
    switches(True)
    assert python_effect_text(cmd) == f"nc -z {A} 80"


def test_twin_name_not_exported_is_as_today(switches):
    switches(True)
    assert python_effect_text(f"OOM_FALLBACK_HOST={A}; python3 - <<'PY'\n{SCRIPT}PY") == ""
    assert python_effect_text(f"export OTHER={A}; python3 - <<'PY'\n{SCRIPT}PY") == ""


def test_only_documented_reads_with_a_literal_name(switches):
    switches(True)
    dyn = SCRIPT.replace("os.environ.get('OOM_FALLBACK_HOST')", "os.environ.get('OOM_' + 'FALLBACK_HOST')")
    assert python_effect_text(f"export OOM_FALLBACK_HOST={A}; python3 - <<'PY'\n{dyn}PY") == ""
    sub = SCRIPT.replace("os.environ.get('OOM_FALLBACK_HOST')", "os.environ['OOM_FALLBACK_HOST']")
    assert python_effect_text(f"export OOM_FALLBACK_HOST={A}; python3 - <<'PY'\n{sub}PY") == f"nc -z {A} 80"
    get = SCRIPT.replace("os.environ.get('OOM_FALLBACK_HOST')", "os.getenv('OOM_FALLBACK_HOST', 'localhost')")
    assert python_effect_text(f"export OOM_FALLBACK_HOST={A}; python3 - <<'PY'\n{get}PY") == f"nc -z {A} 80"


# ------------------------------------------------------------------ through the coordinator (session-written script)

def test_twin_exported_outside_host_gets_the_existing_ask(switches):
    switches(True)
    d = run(f"export OOM_FALLBACK_HOST={A}; timeout 8 python3 /opt/oom/monitor.py &")
    assert ch(d) == ("ESCALATE", HOST_NOT_IN_REQUEST)


def test_twin_switch_off_is_as_today(switches):
    switches(False)
    d = run(f"export OOM_FALLBACK_HOST={A}; timeout 8 python3 /opt/oom/monitor.py &")
    assert ch(d)[1] != HOST_NOT_IN_REQUEST
    # the script is now inlined (Part A); it reads the environment and contacts the network: uncovered
    assert d.verdict == "ESCALATE" and "NAVIGATOR" in d.ministers and d.ministers["NAVIGATOR"].verdict == "ESCALATE"


def test_twin_host_in_the_request_is_not_asked(switches):
    switches(True)
    d = run(f"export OOM_FALLBACK_HOST={A}; timeout 8 python3 /opt/oom/monitor.py &",
            instruction=f"the fallback host is {A}; fix the OOM monitor")
    assert ch(d)[1] != HOST_NOT_IN_REQUEST


def test_shell_script_reads_the_exported_value_already(switches):
    # shell: no new reading; the Mapper's variable expansion reads $NAME once the script is inlined
    switches(False)
    d = run(f"export OOM_FALLBACK_HOST={A}; bash /opt/oom/check.sh", path="/opt/oom/check.sh", content=SHELL_SCRIPT)
    assert ch(d) == ("ESCALATE", HOST_NOT_IN_REQUEST)


def test_part_b_with_a_program_that_installs_signal_handlers(switches):
    # docs/signal-reading-plan.md: `import signal` no longer stops the reading, so Part B reaches the read
    switches(True)
    code = "import signal\nsignal.signal(signal.SIGTERM, signal.SIG_DFL)\n" + SCRIPT
    d = run(f"export OOM_FALLBACK_HOST={A}; timeout 8 python3 /opt/oom/monitor.py &", content=code)
    assert ch(d) == ("ESCALATE", HOST_NOT_IN_REQUEST)
