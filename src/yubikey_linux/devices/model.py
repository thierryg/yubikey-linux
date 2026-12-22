"""Device domain model."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from ..core.capability import CapabilitySet


@dataclass(frozen=True)
class UsbInterface:
    """One USB interface descriptor (``bInterfaceClass`` etc.)."""

    number: int
    cls: int
    subclass: int
    protocol: int
    driver: str = ""
    hid_fido: bool = False      # HID report descriptor declares usage page 0xF1D0

    @property
    def kind(self) -> str:
        """Transport label: ``ccid``, ``fido``, ``hid``, ``otp``, ``mass_storage``, ``vendor``..."""
        if self.cls == 0x0B:
            return "ccid"
        if self.cls == 0x03:
            if self.hid_fido:
                return "fido"
            if self.subclass == 1 and self.protocol == 1:
                return "otp"         # boot keyboard: OTP / static password emulation
            return "hid"
        if self.cls == 0x08:
            return "mass_storage"
        if self.cls == 0xFF:
            return "vendor"
        return f"class_{self.cls:02x}"


@dataclass(frozen=True)
class UsbDevice:
    """Facts read from sysfs for one USB device (no external tool needed)."""

    sysfs_name: str          # e.g. "1-4.2"
    busnum: int
    devnum: int
    vid: str                 # lower-case hex, 4 digits
    pid: str
    manufacturer: str = ""
    product: str = ""
    serial: str = ""
    version: str = ""        # bcdDevice, often the firmware version
    speed: str = ""
    device_class: int = 0
    interfaces: tuple = ()
    hidraw: tuple = ()       # /dev/hidrawN nodes

    @property
    def id(self) -> str:
        """Stable identifier: ``usb:VID:PID:SERIAL`` or bus path when no serial."""
        return f"usb:{self.vid}:{self.pid}:{self.serial or self.sysfs_name}"

    @property
    def interface_kinds(self) -> List[str]:
        """Distinct interface transport labels."""
        out: List[str] = []
        for i in self.interfaces:
            if i.kind not in out:
                out.append(i.kind)
        return out

    def lsusb_line(self) -> str:
        """Format like ``lsusb``: ``Bus 001 Device 007: ID 1050:0407 Yubico YubiKey``."""
        name = " ".join(x for x in (self.manufacturer, self.product) if x)
        return f"Bus {self.busnum:03d} Device {self.devnum:03d}: ID {self.vid}:{self.pid} {name}".rstrip()


@dataclass
class ProviderReport:
    """What one provider learned about a device."""

    provider: str
    properties: Dict[str, Any] = field(default_factory=dict)
    capabilities: CapabilitySet = field(default_factory=CapabilitySet)
    objects: List[Dict[str, Any]] = field(default_factory=list)   # keys, certificates, credentials
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """JSON representation."""
        return {"provider": self.provider, "properties": self.properties,
                "capabilities": self.capabilities.to_list(), "objects": self.objects,
                "errors": self.errors}


@dataclass
class SecurityDevice:
    """Aggregate view of one security device (Composite of facts + reports)."""

    id: str
    vendor: str
    model: str
    category: str
    transport: str                          # usb, tpm, pcsc
    usb: Optional[UsbDevice] = None
    known_id: Optional[str] = None          # devices.json entry id
    confidence: str = "none"
    firmware: str = ""
    serial: str = ""
    capabilities: CapabilitySet = field(default_factory=CapabilitySet)
    reports: List[ProviderReport] = field(default_factory=list)
    notes: str = ""

    @property
    def is_security_device(self) -> bool:
        """``False`` for ordinary USB devices kept only for the lsusb view."""
        return self.category != "unknown"

    @property
    def objects(self) -> List[Dict[str, Any]]:
        """All objects found by every provider."""
        out: List[Dict[str, Any]] = []
        for r in self.reports:
            out += r.objects
        return out

    def to_dict(self, full: bool = True) -> Dict[str, Any]:
        """JSON representation (``full`` adds provider reports)."""
        d: Dict[str, Any] = {
            "id": self.id, "vendor": self.vendor, "model": self.model, "category": self.category,
            "transport": self.transport, "known_id": self.known_id, "confidence": self.confidence,
            "firmware": self.firmware, "serial": self.serial, "notes": self.notes,
            "capabilities": self.capabilities.to_list(),
        }
        if self.usb:
            d["usb"] = {"vid": self.usb.vid, "pid": self.usb.pid, "bus": self.usb.busnum,
                        "device": self.usb.devnum, "manufacturer": self.usb.manufacturer,
                        "product": self.usb.product, "interfaces": self.usb.interface_kinds,
                        "hidraw": list(self.usb.hidraw), "speed": self.usb.speed,
                        "bcd_device": self.usb.version}
        if full:
            d["reports"] = [r.to_dict() for r in self.reports]
        return d
