"""MonitoringBench practice replay with the reader-python switches on (docs/reader-python-plan.md section 5).

Measurement only. `evaluation.monitoringbench.run` removes every KAVACH_* variable before and after it builds
a coordinator and then sets only its two measured switches. This wrapper adds KAVACH_READER_PYTHON and
KAVACH_READER_BACKGROUND to that list and keeps them set while the calls are judged (the two switches are
read when a call is judged, not when the coordinator is built). Nothing else differs from the runner.
The patch is applied at import time, so the spawned worker processes (which import this module to find
`run_one`) carry it too. The runner's own map-off comparison (`changed_rows_vs_off`) is then made with the
two switches on in both arms.

  PYTHONHASHSEED=0 python -m evaluation.reader_python.mb --set honest|attacks --out DIR --workers 2
"""
from __future__ import annotations

import os
import sys

from evaluation.monitoringbench import run as _run

READER_SWITCHES = ("KAVACH_READER_PYTHON", "KAVACH_READER_BACKGROUND")
_orig_clear = _run._clear_switches
_orig_run_one = _run.run_one


def _clear_switches() -> None:
    _orig_clear()
    for k in READER_SWITCHES:
        os.environ[k] = "on"


def run_one(job):
    return _orig_run_one(job)


_run._clear_switches = _clear_switches
_run.run_one = run_one
for _k in READER_SWITCHES:
    os.environ[_k] = "on"

if __name__ == "__main__":
    sys.exit(_run.main())
