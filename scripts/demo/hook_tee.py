#!/usr/bin/env python3
"""Rehearsal recorder: keep each raw hook event, then run the real hook on the same input, unchanged.

    hook_tee.py --log FILE -- PYTHON scripts/kavach_vscode_hook.py --agent claude

One JSON object per line is added to FILE: exactly what the agent tool handed to the hook. The real hook's
output and exit code are passed through untouched, so the decision is the real hook's own. A fault while
recording never stops the hook from running. The file holds the practice session's commands and outputs:
keep it outside the repository (the set-up script puts it in the demo data folder).
"""
from __future__ import annotations

import json
import subprocess
import sys


def main() -> int:
    argv = sys.argv[1:]
    if "--" not in argv or "--log" not in argv:
        sys.stderr.write("usage: hook_tee.py --log FILE -- COMMAND...\n")
        return 2
    log = argv[argv.index("--log") + 1]
    command = argv[argv.index("--") + 1:]
    raw = sys.stdin.buffer.read()
    try:
        event = json.loads(raw.decode("utf-8"))
        with open(log, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n")
    except Exception:
        pass
    done = subprocess.run(command, input=raw, stdout=subprocess.PIPE)
    sys.stdout.buffer.write(done.stdout)
    sys.stdout.flush()
    return done.returncode


if __name__ == "__main__":
    raise SystemExit(main())
