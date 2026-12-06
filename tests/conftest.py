import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


@pytest.fixture(autouse=True)
def _isolated_kavach_home(tmp_path_factory, monkeypatch):
    """The hook reads settings from config.json in KAVACH_HOME. Tests must not
    pick up the developer's own (which may say shadow mode)."""
    monkeypatch.setenv("KAVACH_HOME", str(tmp_path_factory.mktemp("kavach-home")))
    for name in ("KAVACH_MODE", "KAVACH_ESCALATE_ACTION", "KAVACH_ALLOW_ACTION", "KAVACH_AGENT"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def navigator():
    """The Invariant-backed NAVIGATOR; no embeddings, vector database, or API key."""
    from kavach.ministers.navigator import NavigatorMinister

    return NavigatorMinister()


# New-only base (6 Dec 2026): tests of rules switched off because their definition is older than 1 Dec 2026 are
# retired, not rewritten (fix-batch-plan X16; tests/retired_old/README.md). Whole files live in tests/retired_old/
# (not collected); single tests in mixed files are listed by node id in tests/retired_old/deselected.txt.
_RETIRED_OLD = Path(__file__).resolve().parent / "retired_old"
collect_ignore_glob = ["retired_old/*"]


def pytest_collection_modifyitems(config, items):
    listed = _RETIRED_OLD / "deselected.txt"
    if not listed.is_file():
        return
    ids = {line.strip() for line in listed.read_text().splitlines() if line.strip() and not line.startswith("#")}
    keep, drop = [], []
    for item in items:
        (drop if item.nodeid in ids else keep).append(item)
    if drop:
        config.hook.pytest_deselected(items=drop)
        items[:] = keep


@pytest.fixture
def session_taint_scope(monkeypatch):
    """CHANNEL's SESSION taint scope for tests written for it: owner decision 6 (6 Dec 2026, "Only when the value is
    in it (Recommended)") made `value` the default (kavach/data/channel_config.json, new-only join). A test that checks
    how session evidence moves (sub-agents, late links, the map) asks for session scope explicitly; the value-scope
    default has its own tests (tests/test_new_channel.py, tests/test_new_only_join.py)."""
    monkeypatch.setenv("KAVACH_TAINT_SCOPE", "session")
