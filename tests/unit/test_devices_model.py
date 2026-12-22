"""Tests for yubikey_linux.devices.model."""

import pytest

from helpers_core import CCID_IF, FIDO_IF, OTP_IF, VENDOR_IF, security_device, usb
from yubikey_linux.core.capability import Capability, CapabilitySet, CapabilityState
from yubikey_linux.devices.model import ProviderReport, SecurityDevice, UsbInterface


@pytest.mark.parametrize("cls,sub,proto,fido,kind", [
    (0x0B, 0, 0, False, "ccid"), (0x03, 0, 0, True, "fido"), (0x03, 1, 1, True, "fido"),
    (0x03, 1, 1, False, "otp"), (0x03, 1, 2, False, "hid"), (0x03, 0, 0, False, "hid"),
    (0x08, 6, 0x50, False, "mass_storage"), (0xFF, 0, 0, False, "vendor"), (0x0E, 1, 0, False, "class_0e"),
    (0x00, 0, 0, False, "class_00"),
])
def test_interface_kind(cls, sub, proto, fido, kind):
    assert UsbInterface(0, cls, sub, proto, hid_fido=fido).kind == kind


def test_usb_id_with_and_without_serial():
    assert usb(serial="123").id == "usb:1050:0407:123"
    assert usb(serial="", sysfs_name="3-1.2").id == "usb:1050:0407:3-1.2"


def test_interface_kinds_distinct_ordered():
    u = usb(interfaces=(OTP_IF, FIDO_IF, CCID_IF, UsbInterface(3, 3, 1, 1)))
    assert u.interface_kinds == ["otp", "fido", "ccid"]
    assert usb(interfaces=()).interface_kinds == []


@pytest.mark.parametrize("man,prod,line", [
    ("Yubico", "YubiKey OTP+FIDO+CCID", "Bus 001 Device 007: ID 1050:0407 Yubico YubiKey OTP+FIDO+CCID"),
    ("", "Only product", "Bus 001 Device 007: ID 1050:0407 Only product"),
    ("", "", "Bus 001 Device 007: ID 1050:0407"),
])
def test_lsusb_line(man, prod, line):
    assert usb(manufacturer=man, product=prod).lsusb_line() == line


def test_lsusb_padding():
    assert usb(busnum=12, devnum=123).lsusb_line().startswith("Bus 012 Device 123:")


def test_provider_report_to_dict():
    r = ProviderReport("ykman", {"firmware": "5.4.3"})
    r.capabilities.set(Capability("piv", CapabilityState.AVAILABLE, "ykman"))
    r.objects.append({"type": "piv-slot"})
    r.errors.append("e")
    d = r.to_dict()
    assert d["provider"] == "ykman" and d["properties"] == {"firmware": "5.4.3"}
    assert d["capabilities"][0]["name"] == "piv" and d["objects"] == [{"type": "piv-slot"}] and d["errors"] == ["e"]


@pytest.mark.parametrize("category,is_sec", [("unknown", False), ("security_key", True), ("hsm", True),
                                             ("trusted_platform", True)])
def test_is_security_device(category, is_sec):
    assert security_device(category=category).is_security_device is is_sec


def test_objects_aggregated():
    d = security_device()
    d.reports = [ProviderReport("a", objects=[{"x": 1}]), ProviderReport("b", objects=[{"y": 2}, {"z": 3}])]
    assert d.objects == [{"x": 1}, {"y": 2}, {"z": 3}]


def test_security_device_to_dict_usb_and_full():
    u = usb(serial="99", interfaces=(FIDO_IF, VENDOR_IF), hidraw=("/dev/hidraw1",))
    d = security_device(u, serial="99")
    d.reports.append(ProviderReport("p"))
    out = d.to_dict()
    assert out["usb"] == {"vid": "1050", "pid": "0407", "bus": 1, "device": 7, "manufacturer": "Yubico",
                          "product": "YubiKey OTP+FIDO+CCID", "interfaces": ["fido", "vendor"],
                          "hidraw": ["/dev/hidraw1"], "speed": "", "bcd_device": "5.4.3"}
    assert out["reports"][0]["provider"] == "p"
    assert "reports" not in d.to_dict(full=False)


def test_security_device_without_usb():
    d = SecurityDevice("tpm:tpm0", "TPM", "TPM 2.0", "trusted_platform", "tpm")
    out = d.to_dict()
    assert "usb" not in out and out["capabilities"] == [] and out["confidence"] == "none"
    assert isinstance(d.capabilities, CapabilitySet)
