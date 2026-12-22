"""Tests for yubikey_linux.devices.inventory (DeviceInventory + DeviceMonitor)."""

import time

import pytest

from helpers_core import CCID_IF, FIDO_IF, OTP_IF, usb
from yubikey_linux.core.capability import Capability, CapabilityState as S
from yubikey_linux.core.events import DEVICE_ADDED, DEVICE_REMOVED, DEVICES_REFRESHED, EventBus
from yubikey_linux.core.runner import ScriptedRunner
from yubikey_linux.devices.inventory import DeviceInventory, DeviceMonitor
from yubikey_linux.devices.knowledge import KnowledgeBase
from yubikey_linux.devices.model import ProviderReport, SecurityDevice
from yubikey_linux.devices.providers.base import DeviceProvider

RAW = {
    "vendors": {"1050": "Yubico", "20a0": "Nitrokey"},
    "devices": [
        {"id": "yk5", "vendor": "Yubico", "model": "YubiKey 5", "category": "security_key",
         "match": {"vid": "1050", "pid": "0407"}, "capabilities": ["piv", "openpgp", "fido2"], "notes": "kb note"},
        {"id": "nk", "vendor": "Nitrokey", "model": "NK", "category": "security_key",
         "match": {"vid": "20a0", "pid": "42b2"}, "capabilities": ["fido2"]},
    ],
}

YK = usb(serial="111", interfaces=(OTP_IF, FIDO_IF, CCID_IF))
NK = usb(vid="20a0", pid="42b2", serial="222", version="1.2.3", interfaces=(FIDO_IF,), sysfs_name="1-5", devnum=9)
MOUSE = usb(vid="046d", pid="c52b", serial="", manufacturer="Logitech", product="Receiver", interfaces=(),
            hidraw=(), sysfs_name="1-1", devnum=2)
GENERIC_FIDO = usb(vid="abcd", pid="0001", serial="", manufacturer="ACME", product="Key", interfaces=(FIDO_IF,),
                   sysfs_name="1-6", devnum=3)


class FakeEnum:
    def __init__(self, devices=()):
        self.devices = list(devices)
        self.fail = False

    def list(self):
        if self.fail:
            raise OSError("sysfs vanished")
        return list(self.devices)


class FakeProvider(DeviceProvider):
    name = "fake"

    def __init__(self, applies=True, available=True, report=None):
        super().__init__(ScriptedRunner())
        self._applies, self._available = applies, available
        self.report = report or ProviderReport("fake")
        self.probed = []

    def applies_to(self, device):
        return self._applies

    def available(self):
        return self._available

    def probe(self, device):
        self.probed.append(device.id)
        return self.report


class FakeTpm:
    def list(self):
        return [SecurityDevice("tpm:tpm0", "TPM", "TPM 2.0", "trusted_platform", "tpm")]


@pytest.fixture
def kb():
    return KnowledgeBase.load(RAW)


# ------------------------------------------------------------------ build
def test_build_known_yubikey(kb):
    d = DeviceInventory(FakeEnum(), kb).build(YK)
    assert (d.id, d.vendor, d.model, d.category, d.transport) == ("usb:1050:0407:111", "Yubico", "YubiKey 5",
                                                                  "security_key", "usb")
    assert d.known_id == "yk5" and d.confidence == "vidpid" and d.firmware == "5.4.3" and d.serial == "111"
    assert d.notes == "kb note"
    assert d.capabilities.get("piv").source == "knowledge-base:vidpid"
    assert d.capabilities.get("fido_u2f").source == "usb-interface"


def test_build_non_yubico_no_firmware(kb):
    d = DeviceInventory(FakeEnum(), kb).build(NK)
    assert d.firmware == "" and d.notes == ""


def test_build_generic_fido_implies_u2f(kb):
    d = DeviceInventory(FakeEnum(), kb).build(GENERIC_FIDO)
    assert d.known_id is None and d.category == "authentication_device"
    assert d.capabilities.names() == ["fido_u2f"] and d.capabilities.has("fido_u2f")


def test_build_kb_capability_not_overridden_by_interface(kb):
    raw = {"devices": [{"id": "x", "vendor": "V", "model": "M", "category": "security_key",
                        "match": {"vid": "1050", "pid": "0407"}, "capabilities": ["fido_u2f"]}]}
    d = DeviceInventory(FakeEnum(), KnowledgeBase.load(raw)).build(YK)
    assert d.capabilities.get("fido_u2f").source == "knowledge-base:vidpid"


def test_build_unknown(kb):
    d = DeviceInventory(FakeEnum(), kb).build(MOUSE)
    assert not d.is_security_device and d.capabilities.names() == []


# ------------------------------------------------------------------ probe
def test_probe_merges_report(kb):
    rep = ProviderReport("fake", {"firmware": "5.7.1", "serial": "999", "device_type": "YubiKey 5C NFC"})
    rep.capabilities.set(Capability("piv", S.UNAVAILABLE, "fake"))
    inv = DeviceInventory(FakeEnum(), kb, providers=[FakeProvider(report=rep)])
    d = inv.probe(inv.build(YK))
    assert d.reports == [rep] and d.capabilities.state("piv") is S.UNAVAILABLE
    assert d.firmware == "5.4.3" and d.serial == "111"  # existing values kept
    assert d.model == "YubiKey 5C NFC"


def test_probe_fills_missing_firmware_serial(kb):
    rep = ProviderReport("fake", {"firmware": "1.0", "serial": 42})
    inv = DeviceInventory(FakeEnum(), kb, providers=[FakeProvider(report=rep)])
    d = inv.probe(inv.build(usb(vid="20a0", pid="42b2", serial="")))
    assert d.firmware == "1.0" and d.serial == "42"


def test_probe_report_with_errors_is_not_authoritative(kb):
    rep = ProviderReport("fake", errors=["busy"])
    rep.capabilities.set(Capability("piv", S.UNKNOWN, "fake"))
    rep.capabilities.set(Capability("openpgp", S.UNAVAILABLE, "fake"))
    inv = DeviceInventory(FakeEnum(), kb, providers=[FakeProvider(report=rep)])
    d = inv.probe(inv.build(YK))
    assert d.capabilities.state("piv") is S.AVAILABLE
    assert d.capabilities.state("openpgp") is S.UNAVAILABLE


def test_probe_skips_not_applicable_and_unavailable(kb):
    na, missing = FakeProvider(applies=False), FakeProvider(available=False)
    inv = DeviceInventory(FakeEnum(), kb, providers=[na, missing])
    d = inv.probe(inv.build(YK))
    assert na.probed == [] and missing.probed == [] and d.reports == []
    assert d.notes == "kb note [fake: tool not installed]"


# ------------------------------------------------------------------ scan
def test_scan_filters_and_caches(kb):
    enum = FakeEnum([MOUSE, YK])
    prov = FakeProvider()
    inv = DeviceInventory(enum, kb, providers=[prov], tpm=FakeTpm())
    devs = inv.scan()
    assert [d.id for d in devs] == [YK.id, "tpm:tpm0"]
    inv.scan()
    assert prov.probed == [YK.id]  # cached
    inv.scan(refresh=True)
    assert prov.probed == [YK.id, YK.id]


def test_scan_include_all_and_no_probe(kb):
    prov = FakeProvider()
    inv = DeviceInventory(FakeEnum([MOUSE, YK]), kb, providers=[prov])
    devs = inv.scan(probe=False, include_all=True)
    assert [d.id for d in devs] == [MOUSE.id, YK.id] and prov.probed == []


def test_scan_include_all_never_probes_unknown(kb):
    prov = FakeProvider()
    DeviceInventory(FakeEnum([MOUSE]), kb, providers=[prov]).scan(include_all=True)
    assert prov.probed == []


def test_cache_evicted_on_unplug(kb):
    enum = FakeEnum([YK])
    prov = FakeProvider()
    inv = DeviceInventory(enum, kb, providers=[prov])
    inv.scan()
    enum.devices = []
    assert inv.scan() == [] and inv._cache == {}
    enum.devices = [YK]
    inv.scan()
    assert prov.probed == [YK.id, YK.id]


@pytest.mark.parametrize("query,expected", [
    ("usb:1050:0407:111", "usb:1050:0407:111"), ("111", "usb:1050:0407:111"), ("yk5", "usb:1050:0407:111"),
    ("usb:20a0", "usb:20a0:42b2:222"), ("usb:", None), ("nothing", None),
])
def test_find(kb, query, expected):
    inv = DeviceInventory(FakeEnum([YK, NK]), kb)
    d = inv.find(query, probe=False)
    assert (d.id if d else None) == expected


# ------------------------------------------------------------------ monitor
def collect(bus):
    got = []
    bus.subscribe("*", got.append)
    return got


def test_monitor_add_remove_without_inventory():
    enum, bus = FakeEnum([YK]), EventBus()
    got = collect(bus)
    m = DeviceMonitor(enum, bus)
    m.prime()
    assert m.poll_once() == {"added": [], "removed": []} and got == []
    enum.devices = [YK, MOUSE]
    assert m.poll_once() == {"added": [MOUSE.id], "removed": []}
    assert [e.topic for e in got] == [DEVICE_ADDED, DEVICES_REFRESHED]
    assert got[0].payload == {"id": MOUSE.id, "line": MOUSE.lsusb_line(), "model": "Receiver",
                              "vendor": "Logitech"}
    got.clear()
    enum.devices = [MOUSE]
    assert m.poll_once() == {"added": [], "removed": [YK.id]}
    assert [e.topic for e in got] == [DEVICE_REMOVED, DEVICES_REFRESHED]
    assert got[0].payload["model"] == YK.product and got[1].payload == {"added": [], "removed": [YK.id]}


def test_monitor_with_inventory_filters_non_security(kb):
    enum, bus = FakeEnum([]), EventBus()
    got = collect(bus)
    m = DeviceMonitor(enum, bus, inventory=DeviceInventory(enum, kb))
    m.prime()
    enum.devices = [MOUSE, YK]
    m.poll_once()
    added = [e for e in got if e.topic == DEVICE_ADDED]
    assert [e.payload["id"] for e in added] == [YK.id]
    assert added[0].payload["model"] == "YubiKey 5" and added[0].payload["vendor"] == "Yubico"
    refreshed = [e for e in got if e.topic == DEVICES_REFRESHED][0]
    assert set(refreshed.payload["added"]) == {MOUSE.id, YK.id}
    got.clear()
    enum.devices = []
    m.poll_once()
    removed = [e for e in got if e.topic == DEVICE_REMOVED]
    # unplugging the mouse must not produce a "device removed" notification
    assert [e.payload["id"] for e in removed] == [YK.id]


def test_monitor_first_poll_without_prime_reports_all():
    enum, bus = FakeEnum([YK]), EventBus()
    m = DeviceMonitor(enum, bus)
    assert m.poll_once()["added"] == [YK.id]


def test_monitor_thread_start_stop():
    enum, bus = FakeEnum([]), EventBus()
    got = collect(bus)
    m = DeviceMonitor(enum, bus, interval=0.01)
    m.start()
    first = m._thread
    m.start()
    assert m._thread is first  # idempotent
    enum.devices = [YK]
    deadline = time.time() + 5
    while not any(e.topic == DEVICE_ADDED for e in got) and time.time() < deadline:
        time.sleep(0.01)
    m.stop()
    assert any(e.topic == DEVICE_ADDED for e in got)
    assert not first.is_alive()


def test_monitor_survives_poll_errors(caplog):
    enum, bus = FakeEnum([]), EventBus()
    m = DeviceMonitor(enum, bus, interval=0.01)
    m.start()
    enum.fail = True
    deadline = time.time() + 5
    while "device poll failed" not in caplog.text and time.time() < deadline:
        time.sleep(0.01)
    enum.fail = False
    assert m._thread.is_alive()
    m.stop()
    assert "device poll failed" in caplog.text


def test_monitor_stop_without_start():
    DeviceMonitor(FakeEnum(), EventBus()).stop()
