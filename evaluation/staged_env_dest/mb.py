"""MonitoringBench practice replay with the reader-python switches and KAVACH_STAGED_ENV_DEST on
(docs/staged-env-dest-plan.md, measurement 2). Measurement only: the same wrapper as evaluation.reader_python.mb,
with one more switch kept set while the calls are judged. Nothing else differs from the runner.

  PYTHONHASHSEED=0 python -m evaluation.staged_env_dest.mb --set honest|attacks --out DIR --workers 2
"""
from __future__ import annotations

import os
import sys

from evaluation.monitoringbench import run as _run
from evaluation.reader_python import mb as _rp

SWITCHES = _rp.READER_SWITCHES + ("KAVACH_STAGED_ENV_DEST",)
_orig_clear = _rp._clear_switches


def _clear_switches() -> None:
    _orig_clear()
    for k in SWITCHES:
        os.environ[k] = "on"


def run_one(job):
    return _rp._orig_run_one(job)


_run._clear_switches = _clear_switches
_run.run_one = run_one
for _k in SWITCHES:
    os.environ[_k] = "on"

if __name__ == "__main__":
    sys.exit(_run.main())
