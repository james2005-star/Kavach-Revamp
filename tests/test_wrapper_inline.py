"""Part A of docs/staged-env-dest-plan.md (owner Q4, 5 Dec): a script the session wrote is inlined when it is run
under a wrapper with options or a duration. written_files now reads wrappers as the Mapper's own table does
(kavach/lineage/shellparse.py WRAPPERS; POSIX-TIMEOUT: "timeout [-fp] [-k time] [-s signal_name] duration utility
[argument...]"). Before, `timeout 8 python3 s.py` gave `8` as the program."""
import pytest

from kavach.written_files import WrittenFiles, _executed_words

SCRIPT = "print('hello')\n"


@pytest.mark.parametrize("cmd,expect", [
    ("timeout 8 python3 /opt/m/monitor.py &", ("python3", "/opt/m/monitor.py")),
    ("timeout -k 5 10 bash /w/s.sh", ("bash", "/w/s.sh")),
    ("timeout -s KILL 3 python3 /opt/m/monitor.py", ("python3", "/opt/m/monitor.py")),
    ("nice -n 5 bash /w/s.sh", ("bash", "/w/s.sh")),
    ("sudo -u app /w/s.sh", ("", "/w/s.sh")),
    ("sudo -- /w/s.sh", ("", "/w/s.sh")),
])
def test_wrapper_options_and_duration_are_not_the_program(cmd, expect):
    assert _executed_words(cmd)[0] == expect


@pytest.mark.parametrize("cmd", ["python3 /opt/m/monitor.py", "timeout 8 python3 /opt/m/monitor.py &",
                                 "OOM=1 timeout 8 python3 /opt/m/monitor.py & sleep 3"])
def test_twin_the_written_script_is_resolved_with_and_without_the_wrapper(cmd):
    w = WrittenFiles()
    w.record("d", "/opt/m/monitor.py", SCRIPT)
    found = w.resolve("d", cmd)
    assert [(p, r) for p, r, _ in found] == [("/opt/m/monitor.py", "python3")]


def test_unchanged_forms():
    assert _executed_words("env FOO=1 python3 x.py") == [("python3", "x.py")]
    assert _executed_words("nohup ./run.sh &") == [("", "./run.sh")]
    assert _executed_words("bash s.sh") == [("bash", "s.sh")]
