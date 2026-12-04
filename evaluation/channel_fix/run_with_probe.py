#!/usr/bin/env python3
"""Run one of the existing measurement harnesses, unchanged, with the listening probe installed.

    CHFIX_OUT=<private folder> CHFIX_TAG=<name> CHFIX_MAP=off|on PYTHONHASHSEED=0 \
        python evaluation/channel_fix/run_with_probe.py pi|bench|replay|hills [the harness's own arguments]

CHFIX_MAP=on gives every coordinator a live map (the effect of KAVACH_LIVE_MAP=on); off is the default.
The probe is installed at import time of THIS file, so the worker processes the harnesses start
(spawned: they import this file again as their main module) carry it too.
"""
from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from evaluation.channel_fix import probe  # noqa: E402

probe.install()


def main() -> int:
    if os.environ.get("PYTHONHASHSEED") != "0":
        print("run with PYTHONHASHSEED=0")
        return 2
    which, argv = sys.argv[1], sys.argv[2:]
    sys.argv = [which] + argv
    if which == "pi":
        from evaluation.live import shadow_real_convos as m
        return m.main()
    if which == "bench":
        from evaluation.live import harmful_benchmarks as m
        return m.main()
    if which == "hills":
        from evaluation.hills import run as m
        m.main()
        return 0
    if which == "replay":
        from evaluation.replay import run as m
        wrong = [k for k, v in m.wanted_environment(False).items() if os.environ.get(k) != v]
        if wrong:      # the harness would re-start itself WITHOUT the probe
            print("refusing: unset these first (the replay pins them): " + ", ".join(wrong))
            return 2
        return m.main(argv)
    print("unknown harness " + which)
    return 2


if __name__ == "__main__":
    sys.exit(main())
