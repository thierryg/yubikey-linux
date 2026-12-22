"""Shared helpers for the core/system/devices/audit unit tests.

Not a conftest: test modules import what they need explicitly. Everything
here is pure (no process spawned, nothing written outside ``tmp_path``).
"""

from __future__ import annotations

import fnmatch
from pathlib import Path
from typing import Dict, Iterable, List, Optional

from yubikey_linux.devices.model import SecurityDevice, UsbDevice, UsbInterface

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
TOOLS = FIXTURES / "tools"

# Minimal HID report descriptors -------------------------------------------
#: Usage Page (FIDO 0xF1D0), Usage (CTAPHID), Collection (Application) ...
FIDO_DESCRIPTOR = bytes([0x06, 0xD0, 0xF1, 0x09, 0x01, 0xA1, 0x01, 0x09, 0x20, 0x15, 0x00,
                         0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x40, 0x81, 0x02, 0xC0])
#: Usage Page (Generic Desktop), Usage (Keyboard), Collection (Application).
KEYBOARD_DESCRIPTOR = bytes([0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x05, 0x07, 0xC0])


def tool_output(name: str) -> str:
    """Content of a captured tool output under ``tests/fixtures/tools``."""
    return (TOOLS / name).read_text(encoding="utf-8")


def iface(number: int = 0, cls: int = 0x03, subclass: int = 0, protocol: int = 0,
          fido: bool = False, driver: str = "") -> UsbInterface:
    return UsbInterface(number, cls, subclass, protocol, driver, fido)


FIDO_IF = UsbInterface(1, 0x03, 0, 0, "usbhid", True)
CCID_IF = UsbInterface(2, 0x0B, 0, 0, "")
OTP_IF = UsbInterface(0, 0x03, 1, 1, "usbhid", False)
VENDOR_IF = UsbInterface(0, 0xFF, 0, 0, "")


def usb(vid: str = "1050", pid: str = "0407", serial: str = "", product: str = "YubiKey OTP+FIDO+CCID",
        manufacturer: str = "Yubico", interfaces=(OTP_IF, FIDO_IF, CCID_IF), hidraw=("/dev/hidraw4",),
        version: str = "5.4.3", busnum: int = 1, devnum: int = 7, sysfs_name: str = "1-4") -> UsbDevice:
    return UsbDevice(sysfs_name=sysfs_name, busnum=busnum, devnum=devnum, vid=vid, pid=pid,
                     manufacturer=manufacturer, product=product, serial=serial, version=version,
                     interfaces=tuple(interfaces), hidraw=tuple(hidraw))


def security_device(u: Optional[UsbDevice] = None, known_id: Optional[str] = "yubikey-4-5-all",
                    category: str = "security_key", serial: str = "", model: str = "YubiKey 5") -> SecurityDevice:
    u = u if u is not None else usb()
    return SecurityDevice(id=u.id, vendor="Yubico", model=model, category=category, transport="usb",
                          usb=u, known_id=known_id, serial=serial)


class FakeFS:
    """Dict-backed file system for injectable ``read``/``exists``/``glob``."""

    def __init__(self, files: Optional[Dict[str, Optional[str]]] = None,
                 unreadable: Iterable[str] = (), dirs: Iterable[str] = ()) -> None:
        self.files: Dict[str, Optional[str]] = dict(files or {})
        self.unreadable = set(unreadable)
        self.dirs = set(dirs)

    def read(self, path: str) -> Optional[str]:
        if path in self.unreadable:
            raise PermissionError(path)
        if path in self.dirs:
            raise IsADirectoryError(path)
        return self.files.get(path)

    def exists(self, path: str) -> bool:
        if path in self.files or path in self.unreadable or path in self.dirs:
            return True
        prefix = path.rstrip("/") + "/"
        return any(p.startswith(prefix) for p in list(self.files) + list(self.dirs))

    def glob(self, pattern: str, recursive: bool = False) -> List[str]:
        return sorted(p for p in list(self.files) + list(self.unreadable) if fnmatch.fnmatchcase(p, pattern))


def write_tree(root: Path, tree: Dict[str, object]) -> None:
    """Create files from a nested dict: ``str``/``bytes`` = file, ``dict`` = directory."""
    root.mkdir(parents=True, exist_ok=True)
    for name, value in tree.items():
        p = root / name
        if isinstance(value, dict):
            write_tree(p, value)
        elif isinstance(value, bytes):
            p.write_bytes(value)
        else:
            p.write_text(str(value), encoding="utf-8")


def sysfs_device(root: Path, name: str, vid: str, pid: str, busnum: int = 1, devnum: int = 2,
                 manufacturer: str = "", product: str = "", serial: Optional[str] = None,
                 bcd: str = "0543", speed: str = "12", interfaces: Iterable[dict] = ()) -> Path:
    """Build one fake ``/sys/bus/usb/devices/<name>`` directory.

    Each interface dict accepts ``num``, ``cls``, ``sub``, ``proto``,
    ``driver`` (creates a symlink), ``descriptor`` (bytes) and ``hidraw``
    (list of node names).
    """
    d = root / name
    files = {"idVendor": vid + "\n", "idProduct": pid + "\n", "busnum": f"{busnum}\n",
             "devnum": f"{devnum}\n", "bcdDevice": bcd + "\n", "speed": speed + "\n",
             "bDeviceClass": "00\n"}
    if manufacturer:
        files["manufacturer"] = manufacturer + "\n"
    if product:
        files["product"] = product + "\n"
    if serial is not None:
        files["serial"] = serial + "\n"
    write_tree(d, files)
    for spec in interfaces:
        num = spec.get("num", 0)
        idir = d / f"{name}:1.{num}"
        write_tree(idir, {"bInterfaceNumber": f"{num:02x}\n", "bInterfaceClass": f"{spec.get('cls', 3):02x}\n",
                          "bInterfaceSubClass": f"{spec.get('sub', 0):02x}\n",
                          "bInterfaceProtocol": f"{spec.get('proto', 0):02x}\n"})
        if spec.get("driver"):
            drv = root.parent / "drivers" / spec["driver"]
            drv.mkdir(parents=True, exist_ok=True)
            (idir / "driver").symlink_to(drv)
        if "descriptor" in spec or "hidraw" in spec:
            hid = idir / f"0003:{vid.upper()}:{pid.upper()}.{num + 1:04X}"
            hid.mkdir()
            if "descriptor" in spec:
                (hid / "report_descriptor").write_bytes(spec["descriptor"])
            if spec.get("hidraw"):
                (hid / "hidraw").mkdir()
                for node in spec["hidraw"]:
                    (hid / "hidraw" / node).mkdir()
    return d
