"""PKCS#11 provider: lists tokens through ``pkcs11-tool`` (OpenSC) or ``p11-kit``."""

from __future__ import annotations

import re
from typing import Dict, List, Optional

from ...core.capability import Capability, CapabilityState
from ...core.runner import CommandSpec
from ..model import ProviderReport, SecurityDevice
from .base import DeviceProvider
from ...system.libpaths import MULTIARCH_LIB

#: Common PKCS#11 module locations, most specific first.
MODULES = [
    f"{MULTIARCH_LIB}/libykcs11.so.2", "/usr/lib64/libykcs11.so.2", "/usr/lib/libykcs11.so",
    f"{MULTIARCH_LIB}/opensc-pkcs11.so", "/usr/lib64/opensc-pkcs11.so", "/usr/lib/opensc-pkcs11.so",
    f"{MULTIARCH_LIB}/pkcs11/p11-kit-client.so",
]


def parse_slots(text: str) -> List[Dict[str, str]]:
    """Parse ``pkcs11-tool -L``: one dictionary per slot with token fields."""
    slots: List[Dict[str, str]] = []
    cur: Optional[Dict[str, str]] = None
    for line in text.splitlines():
        m = re.match(r"^Slot\s+(\d+)\s+\((0x[0-9a-fA-F]+)\):\s*(.*)$", line.strip())
        if m:
            cur = {"slot": m.group(1), "slot_id": m.group(2), "reader": m.group(3).strip()}
            slots.append(cur)
            continue
        if cur is not None and ":" in line and line.startswith((" ", "\t")):
            k, _, v = line.partition(":")
            cur[k.strip().replace(" ", "_")] = v.strip()
    return slots


class Pkcs11Provider(DeviceProvider):
    """Reports PKCS#11 tokens visible for CCID devices."""

    name = "pkcs11"
    programs = ("pkcs11-tool",)

    def __init__(self, runner, modules: Optional[List[str]] = None) -> None:
        super().__init__(runner)
        self.modules = modules if modules is not None else MODULES

    def applies_to(self, device: SecurityDevice) -> bool:
        return bool(device.usb and "ccid" in device.usb.interface_kinds)

    def _module(self) -> Optional[str]:
        import os
        return next((m for m in self.modules if os.path.exists(m)), None)

    def probe(self, device: SecurityDevice) -> ProviderReport:
        rep = ProviderReport(self.name)
        module = self._module()
        argv = ["pkcs11-tool"] + (["--module", module] if module else []) + ["-L"]
        r = self.runner.run(CommandSpec(argv, timeout=20, input_text=""))
        if not r.ok:
            rep.errors.append("pkcs11-tool failed (is pcscd running?)")
            return rep
        slots = parse_slots(r.stdout)
        product = (device.usb.product if device.usb else "") or device.model
        mine = [s for s in slots if any(w.lower() in s.get("reader", "").lower()
                                        for w in product.split()[:1])] or slots
        rep.properties["pkcs11_module"] = module or "(pkcs11-tool default)"
        for s in mine:
            if s.get("token_label"):
                rep.objects.append({"type": "pkcs11-token", **s})
        state = CapabilityState.AVAILABLE if any(s.get("token_label") for s in mine) else CapabilityState.UNKNOWN
        rep.capabilities.set(Capability("pkcs11", state, self.name, module or ""))
        return rep
