"""Tests for the YubiHSM 2 provider (HTTP fetch and module glob injected)."""

import urllib.error

import pytest

from helpers_core import VENDOR_IF, security_device, tool_output, usb
from yubikey_linux.core.capability import CapabilityState as S
from yubikey_linux.core.runner import ScriptedRunner
from yubikey_linux.devices.providers import yubihsm as Y
from yubikey_linux.devices.providers.yubihsm import CONNECTOR_URL, YubiHsmProvider, parse_status


@pytest.fixture
def no_module(monkeypatch):
    monkeypatch.setattr(Y.glob, "glob", lambda *a, **k: [])


@pytest.fixture
def with_module(monkeypatch):
    monkeypatch.setattr(Y.glob, "glob", lambda *a, **k: ["/usr/lib64/pkcs11/yubihsm_pkcs11.so"])


def hsm():
    return security_device(usb(pid="0030", interfaces=(VENDOR_IF,), hidraw=()), known_id="yubihsm2",
                           category="hsm")


def test_parse_status():
    st = parse_status(tool_output("yubihsm_status_ok.txt"))
    assert st == {"status": "OK", "serial": "*", "version": "3.0.4", "pid": "4242", "address": "localhost",
                  "port": "12345"}
    assert parse_status("junk\n=x\n") == {"": "x"}


def test_applies_to_and_available():
    p = YubiHsmProvider(ScriptedRunner())
    assert p.applies_to(hsm()) and not p.applies_to(security_device())
    assert p.available()  # no program required
    assert p.url == CONNECTOR_URL


def test_probe_ok(with_module):
    urls = []
    p = YubiHsmProvider(ScriptedRunner(), fetch=lambda u: urls.append(u) or tool_output("yubihsm_status_ok.txt"),
                        url="http://127.0.0.1:1/status")
    rep = p.probe(hsm())
    assert urls == ["http://127.0.0.1:1/status"]
    assert rep.capabilities.has("hsm_native") and rep.capabilities.get("hsm_native").detail == "connector 3.0.4"
    assert rep.properties["connector"]["status"] == "OK"
    assert rep.capabilities.has("pkcs11")
    assert rep.capabilities.get("pkcs11").detail == "/usr/lib64/pkcs11/yubihsm_pkcs11.so"


def test_probe_no_device(no_module):
    p = YubiHsmProvider(ScriptedRunner(), fetch=lambda u: tool_output("yubihsm_status_nodevice.txt"))
    rep = p.probe(hsm())
    assert rep.capabilities.state("hsm_native") is S.UNAVAILABLE
    assert rep.capabilities.state("pkcs11") is S.UNAVAILABLE
    assert "yubihsm2-sdk" in rep.capabilities.get("pkcs11").detail


def test_probe_connector_down(no_module):
    rep = YubiHsmProvider(ScriptedRunner(), fetch=lambda u: None).probe(hsm())
    assert rep.capabilities.state("hsm_native") is S.UNAVAILABLE
    assert "not running" in rep.capabilities.get("hsm_native").detail and "connector" not in rep.properties


@pytest.mark.parametrize("exc", [urllib.error.URLError("refused"), OSError("x"), ValueError("bad url")])
def test_fetch_errors_return_none(monkeypatch, exc):
    def boom(url, timeout):
        raise exc
    monkeypatch.setattr(Y.urllib.request, "urlopen", boom)
    assert Y._fetch("http://127.0.0.1:12345/") is None


def test_fetch_success(monkeypatch):
    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return b"status=OK\n"
    monkeypatch.setattr(Y.urllib.request, "urlopen", lambda url, timeout: Resp())
    assert Y._fetch("http://127.0.0.1:12345/") == "status=OK\n"
