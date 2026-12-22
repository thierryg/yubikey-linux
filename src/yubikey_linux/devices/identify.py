"""Device identification (Chain of Responsibility).

Each :class:`Identifier` either recognises a :class:`UsbDevice` and returns
an :class:`Identification`, or passes. The chain is ordered from the most to
the least precise rule: exact VID:PID, product string, vendor ID, then the
generic USB interface class (CCID or FIDO HID). New identifiers can be
inserted without touching the others.
"""

from __future__ import annotations

import abc
from dataclasses import dataclass
from typing import Iterable, List, Optional

from .knowledge import KnowledgeBase, KnownDevice
from .model import UsbDevice


@dataclass(frozen=True)
class Identification:
    """Result of identification."""

    vendor: str
    model: str
    category: str
    confidence: str             # vidpid | product | vendor | class | none
    known: Optional[KnownDevice] = None


class Identifier(abc.ABC):
    """One link of the chain."""

    @abc.abstractmethod
    def identify(self, dev: UsbDevice, kb: KnowledgeBase) -> Optional[Identification]:
        """Return an identification or ``None`` to pass to the next link."""


def _from_known(k: KnownDevice, confidence: str) -> Identification:
    return Identification(k.vendor, k.model, k.category, confidence, k)


class VidPidIdentifier(Identifier):
    """Exact ``idVendor``/``idProduct`` match."""

    def identify(self, dev, kb):
        k = kb.by_vid_pid(dev.vid, dev.pid, dev.product or "")
        return _from_known(k, "vidpid") if k else None


class ProductStringIdentifier(Identifier):
    """Regular expression on the USB product string."""

    def identify(self, dev, kb):
        k = kb.by_product(dev.product, dev.vid)
        return _from_known(k, "product") if k else None


class VendorIdentifier(Identifier):
    """Vendor-only entry (unknown PID of a known security vendor)."""

    def identify(self, dev, kb):
        k = kb.by_vendor(dev.vid)
        if k:
            model = dev.product or k.model
            return Identification(k.vendor, model, k.category, "vendor", k)
        return None


class InterfaceClassIdentifier(Identifier):
    """Generic rule: any CCID (0x0B) or FIDO HID (usage page 0xF1D0) interface."""

    def identify(self, dev, kb):
        kinds = dev.interface_kinds
        vendor = kb.vendor_name(dev.vid) or dev.manufacturer or f"vendor {dev.vid}"
        model = dev.product or f"{dev.vid}:{dev.pid}"
        if "fido" in kinds and "ccid" in kinds:
            return Identification(vendor, model, "security_key", "class")
        if "fido" in kinds:
            return Identification(vendor, model, "authentication_device", "class")
        if "ccid" in kinds:
            return Identification(vendor, model, "smartcard_reader", "class")
        return None


class IdentificationChain:
    """Runs the identifiers in order; falls back to an ``unknown`` identification."""

    def __init__(self, kb: KnowledgeBase, identifiers: Optional[Iterable[Identifier]] = None) -> None:
        self.kb = kb
        self.identifiers: List[Identifier] = list(identifiers) if identifiers is not None else [
            VidPidIdentifier(), ProductStringIdentifier(), VendorIdentifier(), InterfaceClassIdentifier()]

    def add(self, identifier: Identifier, index: Optional[int] = None) -> None:
        """Insert a custom identifier (default: before the generic class rule)."""
        self.identifiers.insert(len(self.identifiers) - 1 if index is None else index, identifier)

    def identify(self, dev: UsbDevice) -> Identification:
        """Identify ``dev``."""
        for ident in self.identifiers:
            result = ident.identify(dev, self.kb)
            if result is not None:
                return result
        vendor = self.kb.vendor_name(dev.vid) or dev.manufacturer or dev.vid
        return Identification(vendor, dev.product or f"{dev.vid}:{dev.pid}", "unknown", "none")
