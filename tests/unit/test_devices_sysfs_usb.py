"""Tests for yubikey_linux.devices.sysfs_usb against a fake sysfs in tmp_path."""

import pytest

from helpers_core import FIDO_DESCRIPTOR, KEYBOARD_DESCRIPTOR, sysfs_device, write_tree
from yubikey_linux.devices.sysfs_usb import SYSFS_USB, UsbEnumerator


@pytest.fixture
def root(tmp_path):
    r = tmp_path / "sys" / "bus" / "usb" / "devices"
    r.mkdir(parents=True)
    return r


def yubikey(root, name="1-4", devnum=7, serial="12345678"):
    return sysfs_device(root, name, "1050", "0407", 1, devnum, "Yubico", "YubiKey OTP+FIDO+CCID", serial, "0543",
                        "12", [
                            {"num": 0, "cls": 3, "sub": 1, "proto": 1, "driver": "usbhid",
                             "descriptor": KEYBOARD_DESCRIPTOR, "hidraw": ["hidraw3"]},
                            {"num": 1, "cls": 3, "driver": "usbhid", "descriptor": FIDO_DESCRIPTOR,
                             "hidraw": ["hidraw4"]},
                            {"num": 2, "cls": 0x0B},
                        ])


def test_default_root():
    assert UsbEnumerator().root.as_posix() == SYSFS_USB == "/sys/bus/usb/devices"


def test_missing_root_returns_empty(tmp_path, caplog):
    assert UsbEnumerator(str(tmp_path / "nope")).list() == []
    assert "not found" in caplog.text


def test_full_yubikey(root):
    yubikey(root)
    (dev,) = UsbEnumerator(str(root)).list()
    assert (dev.vid, dev.pid, dev.busnum, dev.devnum) == ("1050", "0407", 1, 7)
    assert dev.manufacturer == "Yubico" and dev.product == "YubiKey OTP+FIDO+CCID" and dev.serial == "12345678"
    assert dev.version == "5.4.3" and dev.speed == "12" and dev.sysfs_name == "1-4"
    assert dev.interface_kinds == ["otp", "fido", "ccid"]
    assert dev.hidraw == ("/dev/hidraw3", "/dev/hidraw4")
    assert [i.driver for i in dev.interfaces] == ["usbhid", "usbhid", ""]
    assert [i.hid_fido for i in dev.interfaces] == [False, True, False]
    assert dev.id == "usb:1050:0407:12345678"


def test_root_hubs_and_interfaces_skipped(root):
    write_tree(root, {"usb1": {"idVendor": "1d6b", "idProduct": "0002"}, "1-0:1.0": {"bInterfaceClass": "09"}})
    yubikey(root)
    assert [d.sysfs_name for d in UsbEnumerator(str(root)).list()] == ["1-4"]


def test_sorted_by_bus_and_devnum(root):
    sysfs_device(root, "2-1", "046d", "c52b", busnum=2, devnum=3)
    sysfs_device(root, "1-1.2", "20a0", "42b2", busnum=1, devnum=9)
    sysfs_device(root, "1-3", "1050", "0407", busnum=1, devnum=4)
    assert [(d.busnum, d.devnum) for d in UsbEnumerator(str(root)).list()] == [(1, 4), (1, 9), (2, 3)]


def test_device_without_ids_ignored(root):
    write_tree(root, {"1-5": {"idVendor": "1050"}, "1-6": {"product": "x"}})
    assert UsbEnumerator(str(root)).list() == []


def test_uppercase_ids_lowercased(root):
    sysfs_device(root, "1-2", "20A0", "42B2")
    d = UsbEnumerator(str(root)).list()[0]
    assert (d.vid, d.pid) == ("20a0", "42b2")


def test_no_serial_uses_sysfs_name(root):
    sysfs_device(root, "3-1.2", "096e", "0858", serial=None)
    assert UsbEnumerator(str(root)).list()[0].id == "usb:096e:0858:3-1.2"


def test_bad_busnum_devnum(root):
    d = sysfs_device(root, "1-2", "1050", "0407")
    (d / "busnum").write_text("x\n")
    dev = UsbEnumerator(str(root)).list()[0]
    assert dev.busnum == 0 and dev.devnum == 0


def test_bad_hex_interface_values(root):
    d = sysfs_device(root, "1-2", "1050", "0407", interfaces=[{"num": 0, "cls": 0x0B}])
    (d / "1-2:1.0" / "bInterfaceSubClass").write_text("zz\n")
    (d / "bDeviceClass").write_text("")
    dev = UsbEnumerator(str(root)).list()[0]
    assert dev.interfaces[0].subclass == 0 and dev.device_class == 0


def test_interface_without_class_file_skipped(root):
    d = sysfs_device(root, "1-2", "1050", "0407", interfaces=[{"num": 0, "cls": 0x0B}])
    (d / "1-2:1.1").mkdir()
    (d / "power").mkdir()
    assert len(UsbEnumerator(str(root)).list()[0].interfaces) == 1


def test_hid_without_descriptor_and_hidraw(root):
    sysfs_device(root, "1-2", "1050", "0407", interfaces=[{"num": 0, "cls": 3}])
    dev = UsbEnumerator(str(root)).list()[0]
    assert dev.interface_kinds == ["hid"] and dev.hidraw == ()


def test_hidraw_without_fido_descriptor(root):
    sysfs_device(root, "1-2", "046d", "c52b",
                 interfaces=[{"num": 0, "cls": 3, "descriptor": KEYBOARD_DESCRIPTOR, "hidraw": ["hidraw0"]}])
    dev = UsbEnumerator(str(root)).list()[0]
    assert dev.interface_kinds == ["hid"] and dev.hidraw == ("/dev/hidraw0",)


def test_hidraw_on_non_hid_interface_ignored(root):
    sysfs_device(root, "1-2", "1050", "0030", interfaces=[{"num": 0, "cls": 0xFF, "hidraw": ["hidraw9"]}])
    dev = UsbEnumerator(str(root)).list()[0]
    assert dev.hidraw == () and dev.interface_kinds == ["vendor"]


def test_unreadable_descriptor_tolerated(root, monkeypatch):
    sysfs_device(root, "1-2", "1050", "0407",
                 interfaces=[{"num": 0, "cls": 3, "descriptor": FIDO_DESCRIPTOR, "hidraw": ["hidraw1"]}])
    import pathlib

    def boom(self):
        raise PermissionError("denied")
    monkeypatch.setattr(pathlib.Path, "read_bytes", boom)
    dev = UsbEnumerator(str(root)).list()[0]
    assert dev.interface_kinds == ["hid"] and dev.hidraw == ("/dev/hidraw1",)


@pytest.mark.parametrize("raw,expected", [("0543", "5.4.3"), ("0507", "5.0.7"), ("0100", "1.0.0"),
                                          ("4337", "67.3.7"), ("", ""), ("abc", "abc"), ("05430", "05430"),
                                          ("zz11", "zz11")])
def test_bcd(raw, expected):
    assert UsbEnumerator._bcd(raw) == expected


def test_read_device_direct(root):
    d = yubikey(root)
    assert UsbEnumerator(str(root)).read_device(d).product == "YubiKey OTP+FIDO+CCID"
    assert UsbEnumerator(str(root)).read_device(root / "missing") is None
