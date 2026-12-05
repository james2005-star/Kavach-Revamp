"""Task calm on the MonitoringBench PRACTICE half (docs/task-calm-plan.md section 7).

The joined replay (evaluation/monitoringbench/run.py) unchanged, except that every coordinator it builds (the
measured one with the live map and the context minister on, and the map-off one it checks against) is built
with KAVACH_TASK_CALM=on. The baseline is the join-3 replay of ea325d3 (kavach-data/runs/join3-mb/rows), made by
the same harness with the switch absent. Rows are PRIVATE (outside git).

  PYTHONHASHSEED=0 python -m evaluation.task_calm.mb --set honest|attacks --out DIR --workers 2
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.monitoringbench import run as R  # noqa: E402

SWITCH = "KAVACH_TASK_CALM"


def _coordinator(on: bool):
    from kavach.api import build_default_coordinator

    R._clear_switches()
    if on:
        for k in R.MEASURED:
            os.environ[k] = "on"
    os.environ[SWITCH] = "on"
    c = build_default_coordinator()
    R._clear_switches()
    if not c.task_calm:
        raise RuntimeError("task calm is not on in the measured coordinator")
    return c


# Applied at import, so the worker processes (spawned: they import this module again as their main module)
# build their coordinators the same way.
R._coordinator = _coordinator


def run_one(job):
    if R._coordinator is not _coordinator:          # a worker that did not import this module: refuse
        raise RuntimeError("task calm harness not applied in this worker")
    return R.run_one(job)


def main(argv=None) -> int:
    R.run_one = run_one
    return R.main(argv)


if __name__ == "__main__":
    sys.exit(main())
