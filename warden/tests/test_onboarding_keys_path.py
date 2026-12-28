"""
The onboarding engine's key store path when WARDEN_API_KEYS_PATH is empty.

docker-compose.yml passes WARDEN_API_KEYS_PATH="" when the multi-key store is off.
os.getenv(name, default) returns that empty string, Path("") is ".", and the atomic
write (`with_suffix`) raised ValueError, so POST /onboard answered 400 and created
no tenant (#989 review). An empty or blank value must fall back like an unset one.
"""
from __future__ import annotations

import importlib
from pathlib import Path

import pytest

import warden.onboarding as onboarding
from warden.config import data_path


def _default() -> Path:
    # The fallback follows WARDEN_DATA_DIR (/warden/data in the container).
    return Path(data_path("api_keys.json"))


@pytest.fixture
def reload_with(monkeypatch):
    def _reload(value: str | None) -> Path:
        if value is None:
            monkeypatch.delenv("WARDEN_API_KEYS_PATH", raising=False)
        else:
            monkeypatch.setenv("WARDEN_API_KEYS_PATH", value)
        return importlib.reload(onboarding)._KEYS_PATH

    yield _reload
    monkeypatch.undo()
    importlib.reload(onboarding)          # leave the module as the suite loaded it


@pytest.mark.parametrize("value", ["", "   "])
def test_empty_value_falls_back_to_the_default_path(reload_with, value):
    assert reload_with(value) == _default()


def test_unset_value_falls_back_to_the_default_path(reload_with):
    assert reload_with(None) == _default()


def test_the_default_follows_the_data_dir(reload_with, monkeypatch, tmp_path):
    # The container sets WARDEN_DATA_DIR=/warden/data; a temporary directory stands in
    # for it, so the test never creates or re-permissions a real host directory.
    data_dir = tmp_path / "data"
    monkeypatch.setenv("WARDEN_DATA_DIR", str(data_dir))
    assert reload_with("") == data_dir / "api_keys.json"


def test_a_set_value_is_used(reload_with, tmp_path):
    target = tmp_path / "keys.json"
    assert reload_with(str(target)) == target


def test_the_atomic_write_target_is_valid_with_an_empty_env(reload_with):
    # _save_keys() writes to _KEYS_PATH.with_suffix(".tmp"); on Path("") that raises.
    with pytest.raises(ValueError):
        Path("").with_suffix(".tmp")
    assert reload_with("").with_suffix(".tmp").name == "api_keys.tmp"


def test_a_blank_path_is_not_a_configured_key_store(monkeypatch):
    # A whitespace-only path must not pass the fail-closed startup check while the
    # guard reads it as empty (keyless mode). It is stripped where it is read.
    from warden.config import Settings

    monkeypatch.setenv("WARDEN_API_KEYS_PATH", "   ")
    monkeypatch.setenv("WARDEN_API_KEY", "")
    monkeypatch.setenv("ALLOW_UNAUTHENTICATED", "false")
    settings = Settings()
    assert settings.warden_api_keys_path == ""
    assert any("no WARDEN_API_KEY" in problem for problem in settings.validate())
