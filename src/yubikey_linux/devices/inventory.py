"""Device inventory (Facade) and hot-plug monitor (Observer).

:class:`DeviceInventory` combines the USB enumerator, the identification
chain, the TPM detector and the providers into one call returning
:class:`SecurityDevice` objects. Provider probes are slow (they spawn tools
that talk to the device), so their results are cached per device id until the
device is unplugged.

:class:`DeviceMonitor` polls sysfs (cheap) at a fixed interval in a daemon
thread and publishes ``device.added`` / ``device.removed`` events on the
:class:`~yubikey_linux.core.events.EventBus`.
"""

from __future__ import annotations

import logging
import threading
from typing import Dict, List, Optional

from ..core.capability import Capability, CapabilitySet, CapabilityState
from ..core.events import DEVICE_ADDED, DEVICE_REMOVED, DEVICES_REFRESHED, EventBus
from .identify import IdentificationChain
from .knowledge import KnowledgeBase
from .model import SecurityDevice, UsbDevice
from .providers.base import DeviceProvider
from .sysfs_usb import UsbEnumerator
from .tpm import TpmDetector

log = logging.getLogger(__name__)

#: Interface kind -> capabilities it implies when nothing more precise is known.
_INTERFACE_IMPLIES = {"fido": ("fido_u2f",), "ccid": (), "otp": ()}


class DeviceInventory:
    """Discovers and describes security devices."""

    def __init__(self, enumerator: UsbEnumerator, kb: KnowledgeBase,
                 providers: Optional[List[DeviceProvider]] = None,
                 tpm: Optional[TpmDetector] = None,
                 chain: Optional[IdentificationChain] = None) -> None:
        self.enumerator = enumerator
        self.kb = kb
        self.chain = chain or IdentificationChain(kb)
        self.providers = providers or []
        self.tpm = tpm
        self._cache: Dict[str, SecurityDevice] = {}
        self._lock = threading.RLock()

    def build(self, usb: UsbDevice) -> SecurityDevice:
        """Identify one USB device and seed its capabilities from the knowledge base."""
        ident = self.chain.identify(usb)
        caps = CapabilitySet()
        if ident.known:
            caps = CapabilitySet.from_names(ident.known.capabilities, CapabilityState.AVAILABLE,
                                            f"knowledge-base:{ident.confidence}")
        for kind in usb.interface_kinds:
            for c in _INTERFACE_IMPLIES.get(kind, ()):
                if c not in caps.items:
                    caps.set(Capability(c, CapabilityState.AVAILABLE, "usb-interface"))
        return SecurityDevice(
            id=usb.id, vendor=ident.vendor, model=ident.model, category=ident.category,
            transport="usb", usb=usb, known_id=ident.known.id if ident.known else None,
            confidence=ident.confidence, firmware=usb.version if usb.vid == "1050" else "",
            serial=usb.serial, capabilities=caps, notes=ident.known.notes if ident.known else "")

    def probe(self, device: SecurityDevice) -> SecurityDevice:
        """Run every applicable, available provider and merge the results."""
        for p in self.providers:
            if not p.applies_to(device):
                continue
            if not p.available():
                device.notes = (device.notes + f" [{p.name}: tool not installed]").strip()
                continue
            rep = p.safe_probe(device)
            device.reports.append(rep)
            device.capabilities.merge(rep.capabilities, authoritative=not rep.errors)
            props = rep.properties
            if props.get("firmware") and not device.firmware:
                device.firmware = str(props["firmware"])
            if props.get("serial") and not device.serial:
                device.serial = str(props["serial"])
            if props.get("device_type"):
                device.model = str(props["device_type"])
        return device

    def scan(self, probe: bool = True, include_all: bool = False,
             refresh: bool = False) -> List[SecurityDevice]:
        """Return current devices.

        :param probe: run providers (cached per device) for richer data.
        :param include_all: also return ordinary USB devices (lsusb view).
        :param refresh: ignore the provider cache.
        """
        devices: List[SecurityDevice] = []
        seen = set()
        for usb in self.enumerator.list():
            dev = self.build(usb)
            if not dev.is_security_device and not include_all:
                continue
            seen.add(dev.id)
            if probe and dev.is_security_device:
                with self._lock:
                    cached = None if refresh else self._cache.get(dev.id)
                if cached is not None:
                    dev = cached
                else:
                    dev = self.probe(dev)
                    with self._lock:
                        self._cache[dev.id] = dev
            devices.append(dev)
        if self.tpm:
            devices += self.tpm.list()
        with self._lock:
            for gone in [k for k in self._cache if k not in seen]:
                del self._cache[gone]
        return devices

    def find(self, device_id: str, probe: bool = True) -> Optional[SecurityDevice]:
        """Device by id, prefix, serial or known id."""
        devs = self.scan(probe=probe, include_all=True)
        for d in devs:
            if d.id == device_id or d.serial == device_id or d.known_id == device_id:
                return d
        matches = [d for d in devs if d.id.startswith(device_id)]
        return matches[0] if len(matches) == 1 else None


class DeviceMonitor:
    """Polls USB devices and publishes plug/unplug events."""

    def __init__(self, enumerator: UsbEnumerator, bus: EventBus, interval: float = 2.0,
                 inventory: Optional[DeviceInventory] = None) -> None:
        self.enumerator = enumerator
        self.bus = bus
        self.interval = interval
        self.inventory = inventory
        self._known: Dict[str, UsbDevice] = {}
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def poll_once(self) -> Dict[str, List[str]]:
        """Compare with the previous snapshot; publish and return the diff."""
        current = {d.id: d for d in self.enumerator.list()}
        added = [k for k in current if k not in self._known]
        removed = [k for k in self._known if k not in current]
        for k in added:
            dev = current[k]
            info = self.inventory.build(dev) if self.inventory else None
            if info is not None and not info.is_security_device:
                continue
            self.bus.publish(DEVICE_ADDED, id=k, line=dev.lsusb_line(),
                             model=info.model if info else dev.product,
                             vendor=info.vendor if info else dev.manufacturer)
        for k in removed:
            dev = self._known[k]
            info = self.inventory.build(dev) if self.inventory else None
            if info is not None and not info.is_security_device:
                continue
            self.bus.publish(DEVICE_REMOVED, id=k, line=dev.lsusb_line(), model=dev.product,
                             vendor=dev.manufacturer)
        if added or removed:
            self.bus.publish(DEVICES_REFRESHED, added=added, removed=removed)
        self._known = current
        return {"added": added, "removed": removed}

    def prime(self) -> None:
        """Take the initial snapshot without publishing events."""
        self._known = {d.id: d for d in self.enumerator.list()}

    def start(self) -> None:
        """Start the polling thread (idempotent)."""
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self.prime()
        self._thread = threading.Thread(target=self._run, name="ykl-device-monitor", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        """Stop the polling thread."""
        self._stop.set()
        if self._thread:
            self._thread.join(timeout)

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                self.poll_once()
            except Exception:  # noqa: BLE001 - the monitor must survive transient sysfs errors
                log.exception("device poll failed")
