"""docs/signal-reading-plan.md (owner 5 Dec, "Yes, from Python docs"): with KAVACH_READER_PYTHON on, signal calls
whose documentation places their effect inside the calling process add no line and do not make a program
uncovered. pthread_kill, pidfd_send_signal, set_wakeup_fd and os.kill stay as today."""
import pytest

from kavach import py_effects

BASE = ("import signal\ndef h(signum, frame):\n    pass\n"
        "signal.signal(signal.SIGTERM, h)\nsignal.alarm(5)\nsignal.setitimer(signal.ITIMER_REAL, 1.0)\n"
        "with open('out.txt', 'w') as f:\n    f.write('x')\n")
NO_SIGNAL = "with open('out.txt', 'w') as f:\n    f.write('x')\n"


@pytest.fixture
def on(monkeypatch):
    monkeypatch.setenv("KAVACH_READER_PYTHON", "on")


@pytest.fixture
def off(monkeypatch):
    # final config (owner 5 Dec, docs/final-config.md): the switch is on by default, so 'off' is set explicitly
    monkeypatch.setenv("KAVACH_READER_PYTHON", "off")


def test_twin_in_process_signal_calls_add_nothing(on):
    assert py_effects.lines(BASE) == py_effects.lines(NO_SIGNAL) == [": > out.txt"]


@pytest.mark.parametrize("extra", ["signal.pthread_kill(1, signal.SIGTERM)\n", "signal.pidfd_send_signal(3, signal.SIGTERM)\n",
                                   "signal.set_wakeup_fd(3)\n", "import os\nos.kill(123, signal.SIGTERM)\n"])
def test_twin_signals_to_others_stay_as_today(on, extra):
    assert py_effects.lines(BASE + extra) is None


def test_from_import_and_waiting_calls(on):
    code = ("from signal import SIGTERM, SIGALRM, signal as set_handler, pause, sigwait\n"
            "set_handler(SIGTERM, print)\nsigwait({SIGALRM})\n")
    assert py_effects.lines(code) == []


def test_switch_off_import_signal_is_refused_as_today(off):
    assert py_effects.lines(BASE) is None
