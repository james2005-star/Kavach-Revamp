"""Moved to `kavach.lineage.adapters` (the service uses it too). This name is kept so the offline tools, the
tests and the command line keep working; it is the same module object."""
import sys

from kavach.lineage import adapters as _moved

sys.modules[__name__] = _moved
