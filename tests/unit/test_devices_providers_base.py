"""Tests for the provider base class and registry."""

import types

import pytest

from helpers_core import security_device
from yubikey_linux.core.errors import DeviceError
from yubikey_linux.core.runner import ScriptedRunner
from yubikey_linux.devices.model import ProviderReport
from yubikey_linux.devices.providers import base as B
from yubikey_linux.devices.providers.base import DeviceProvider, ProviderRegistry, default_registry


class Ok(DeviceProvider):
    name, programs = "ok", ("a", "b")

    def applies_to(self, device):
        return True

    def probe(self, device):
        return ProviderReport(self.name, {"x": 1})


class Fails(Ok):
    name = "fails"

    def probe(self, device):
        raise DeviceError("busy")


class Crashes(Ok):
    name = "crashes"

    def probe(self, device):
        raise ZeroDivisionError("oops")


@pytest.mark.parametrize("programs,available", [(["a", "b"], True), (["a"], False), ([], False)])
def test_available_requires_all_programs(programs, available):
    assert Ok(ScriptedRunner(programs=programs)).available() is available


def test_safe_probe_paths():
    d = security_device()
    assert Ok(ScriptedRunner()).safe_probe(d).properties == {"x": 1}
    r = Fails(ScriptedRunner()).safe_probe(d)
    assert r.provider == "fails" and r.errors == ["busy"]
    r = Crashes(ScriptedRunner()).safe_probe(d)
    assert r.errors == ["internal error: oops"]


def test_registry_register_and_create():
    reg = ProviderRegistry()
    assert reg.register(Ok) is Ok
    reg.register(Fails)
    assert reg.names() == ["ok", "fails"]
    runner = ScriptedRunner()
    created = reg.create(runner)
    assert [type(p) for p in created] == [Ok, Fails] and created[0].runner is runner
    assert [type(p) for p in reg.create(runner, only=["fails"])] == [Fails]


def test_registry_rejects_nameless():
    class NoName(Ok):
        name = ""
    with pytest.raises(ValueError):
        ProviderRegistry().register(NoName)


def test_default_registry():
    assert default_registry().names() == ["ykman", "gpg-card", "fido2", "pkcs11", "yubihsm"]


class FakeEP:
    def __init__(self, name, obj=None, exc=None):
        self.name, self.obj, self.exc = name, obj, exc

    def load(self):
        if self.exc:
            raise self.exc
        return self.obj


def _patch_eps(monkeypatch, value):
    import importlib.metadata as md
    monkeypatch.setattr(md, "entry_points", value)


def test_load_entry_points_select(monkeypatch):
    eps = types.SimpleNamespace(select=lambda group: [FakeEP("ok", Ok), FakeEP("bad", exc=ImportError("x"))]
                                if group == "yubikey_linux.providers" else [])
    _patch_eps(monkeypatch, lambda: eps)
    reg = ProviderRegistry()
    assert reg.load_entry_points() == ["ok"] and reg.names() == ["ok"]


def test_load_entry_points_legacy_dict(monkeypatch):
    _patch_eps(monkeypatch, lambda: {"yubikey_linux.providers": [FakeEP("fails", Fails)]})
    assert ProviderRegistry().load_entry_points() == ["fails"]


def test_load_entry_points_failure(monkeypatch):
    def boom():
        raise RuntimeError("broken metadata")
    _patch_eps(monkeypatch, boom)
    assert ProviderRegistry().load_entry_points() == []
