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
