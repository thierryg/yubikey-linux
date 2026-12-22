"""USB enumeration from sysfs (``/sys/bus/usb/devices``), lsusb-style.

Reading sysfs needs no privilege and no external tool, works in containers
and is trivially testable against a fake directory tree.
"""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from typing import List, Optional

from .hid import is_fido
from .model import UsbDevice, UsbInterface

log = logging.getLogger(__name__)

SYSFS_USB = "/sys/bus/usb/devices"
_DEVICE_RX = re.compile(r"^\d+-[\d.]+$")          # "1-4", "3-1.2" (interfaces have ':')


def _read(path: Path, default: str = "") -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return default


def _hex(path: Path, default: int = 0) -> int:
    try:
        return int(_read(path) or "0", 16)
    except ValueError:
        return default


class UsbEnumerator:
    """Lists USB devices; ``root`` can point to a fake sysfs for tests."""

    def __init__(self, root: str = SYSFS_USB) -> None:
        self.root = Path(root)

    def list(self) -> List[UsbDevice]:
        """All USB devices except root hubs, sorted by bus and device number."""
        if not self.root.is_dir():
            log.warning("sysfs USB directory not found: %s", self.root)
            return []
        out: List[UsbDevice] = []
        for entry in sorted(os.listdir(self.root)):
            if not _DEVICE_RX.match(entry):
                continue
            dev = self.read_device(self.root / entry)
            if dev is not None:
                out.append(dev)
        out.sort(key=lambda d: (d.busnum, d.devnum))
        return out

    def read_device(self, path: Path) -> Optional[UsbDevice]:
        """Build a :class:`UsbDevice` from one sysfs device directory."""
        vid = _read(path / "idVendor").lower()
        pid = _read(path / "idProduct").lower()
        if not vid or not pid:
            return None
        interfaces, hidraw = [], []
        for sub in sorted(path.iterdir()) if path.is_dir() else []:
            if ":" not in sub.name or not (sub / "bInterfaceClass").exists():
                continue
            cls = _hex(sub / "bInterfaceClass")
            fido = False
            driver = ""
            drv = sub / "driver"
            if drv.exists():
                driver = os.path.basename(os.path.realpath(drv))
            if cls == 0x03:
                fido, nodes = self._hid_info(sub)
                hidraw += nodes
            interfaces.append(UsbInterface(
                number=_hex(sub / "bInterfaceNumber"), cls=cls,
                subclass=_hex(sub / "bInterfaceSubClass"), protocol=_hex(sub / "bInterfaceProtocol"),
                driver=driver, hid_fido=fido))
        try:
            busnum = int(_read(path / "busnum") or 0)
            devnum = int(_read(path / "devnum") or 0)
        except ValueError:
            busnum = devnum = 0
        return UsbDevice(
            sysfs_name=path.name, busnum=busnum, devnum=devnum, vid=vid, pid=pid,
            manufacturer=_read(path / "manufacturer"), product=_read(path / "product"),
            serial=_read(path / "serial"), version=self._bcd(_read(path / "bcdDevice")),
            speed=_read(path / "speed"), device_class=_hex(path / "bDeviceClass"),
            interfaces=tuple(interfaces), hidraw=tuple(sorted(hidraw)))

    @staticmethod
    def _bcd(raw: str) -> str:
        """``0543`` -> ``5.4.3`` (bcdDevice as many vendors encode firmware)."""
        if not re.fullmatch(r"[0-9a-fA-F]{4}", raw or ""):
            return raw
        return f"{int(raw[0:2], 16)}.{int(raw[2], 16)}.{int(raw[3], 16)}"

    @staticmethod
    def _hid_info(iface: Path):
        """Return ``(is_fido, [/dev/hidrawN...])`` for a HID interface directory."""
        fido, nodes = False, []
        for hid_dev in iface.glob("*:*.*"):          # e.g. 0003:1050:0407.0012
            desc_path = hid_dev / "report_descriptor"
            try:
                if desc_path.exists() and is_fido(desc_path.read_bytes()):
                    fido = True
            except OSError:
                pass
            hr = hid_dev / "hidraw"
            if hr.is_dir():
                nodes += [f"/dev/{n}" for n in os.listdir(hr)]
        return fido, nodes
