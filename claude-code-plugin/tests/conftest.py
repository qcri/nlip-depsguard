"""Settings for every test of the plugin: no test writes the hook's counts outside a folder of its own, and none runs as the
installed plugin (CLAUDE_PLUGIN_DATA, CLAUDE_PLUGIN_ROOT) or with a guard address (NLIP_GUARD_URL) unless it sets them itself."""
import pytest


@pytest.fixture(autouse=True)
def apart_from_this_machine(monkeypatch, tmp_path_factory):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path_factory.mktemp("state")))
    monkeypatch.setenv("NLIP_GUARD_STATS", "off")
    for name in ("CLAUDE_PLUGIN_DATA", "CLAUDE_PLUGIN_ROOT", "NLIP_GUARD_URL", "NLIP_GUARD_BACKEND", "NLIP_GUARD_SNAPSHOT"):
        monkeypatch.delenv(name, raising=False)
