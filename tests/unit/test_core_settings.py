"""Tests for yubikey_linux.core.settings."""

import json
import stat

import pytest

from yubikey_linux.core.errors import ValidationError
from yubikey_linux.core.settings import Settings, SettingsStore


@pytest.fixture
def store(tmp_path):
    return SettingsStore(tmp_path / "cfg" / "settings.json")


def test_defaults():
    s = Settings()
    assert s.language == "" and s.refresh_interval == 2.0 and s.notifications is True
    assert s.api_port == 8765 and s.pam_authfile == "/etc/Yubico/u2f_keys" and s.extra == {}
    s.validate()


@pytest.mark.parametrize("interval", [0.5, 1, 60, "2.5"])
def test_valid_interval(interval):
    Settings(refresh_interval=interval).validate()


@pytest.mark.parametrize("interval", [0.49, 0, -1, 60.1, 1000, "abc", None])
def test_invalid_interval(interval):
    with pytest.raises(ValidationError):
        Settings(refresh_interval=interval).validate()


@pytest.mark.parametrize("port", [1024, 8765, 65535, "9000"])
def test_valid_port(port):
    Settings(api_port=port).validate()


@pytest.mark.parametrize("port", [0, 80, 1023, 65536, "http", None, [1]])
def test_invalid_port(port):
    with pytest.raises(ValidationError):
        Settings(api_port=port).validate()


def test_default_path_uses_xdg(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    assert SettingsStore().path == tmp_path / "xdg" / "yubikey-linux" / "settings.json"


def test_load_missing_and_empty(store):
    assert store.load() == Settings()
    store.path.parent.mkdir(parents=True)
    store.path.write_text("")
    assert store.load() == Settings()


@pytest.mark.parametrize("content", ["{broken", "[1, 2]", '"text"', "42", "null"])
def test_load_corrupted_returns_defaults(store, content):
    store.path.parent.mkdir(parents=True)
    store.path.write_text(content)
    assert store.load() == Settings()


@pytest.mark.parametrize("raw", [{"refresh_interval": 0.1}, {"api_port": 22}, {"refresh_interval": "fast"},
                                 {"api_port": None}])
def test_load_invalid_values_returns_defaults(store, raw):
    store.path.parent.mkdir(parents=True)
    store.path.write_text(json.dumps(raw))
    assert store.load() == Settings()


def test_load_ignores_unknown_keys(store):
    store.path.parent.mkdir(parents=True)
    store.path.write_text(json.dumps({"language": "fr", "future_option": 1, "api_port": 9000}))
    s = store.load()
    assert s.language == "fr" and s.api_port == 9000 and not hasattr(s, "future_option")


def test_save_roundtrip_mode(store):
    s = Settings(language="de", refresh_interval=5, notifications=False, extra={"k": [1]})
    store.save(s)
    assert stat.S_IMODE(store.path.stat().st_mode) == 0o600
    assert store.load() == s
    assert store.path.read_text().endswith("\n")


def test_save_invalid_refused(store):
    with pytest.raises(ValidationError):
        store.save(Settings(api_port=1))
    assert not store.path.exists()
