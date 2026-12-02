"""Moved to `kavach.lineage.agentmap` (the service uses it too). This name is kept so the offline tools, the
tests and the command line keep working; it is the same module object.

Run:  python -I evaluation/lineage/agentmap.py <session.jsonl> <out_dir> [--format auto] [--subagents list.json]
"""
import os
import sys

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

from kavach.lineage import agentmap as _moved  # noqa: E402

if __name__ == "__main__":
    sys.exit(_moved.main())
sys.modules[__name__] = _moved
