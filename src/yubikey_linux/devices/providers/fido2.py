"""FIDO2 provider: wraps ``fido2-token`` (libfido2 tools)."""

from __future__ import annotations

import re
from typing import Dict, List

from ...core.capability import Capability, CapabilityState
from ...core.runner import CommandSpec
from ..model import ProviderReport, SecurityDevice
from .base import DeviceProvider


def parse_list(text: str) -> List[Dict[str, str]]:
    """Parse ``fido2-token -L``: ``/dev/hidraw4: vendor=0x1050, product=0x0407 (Name)``."""
    out = []
    rx = re.compile(r"^(\S+):\s*vendor=0x([0-9a-fA-F]{4}),\s*product=0x([0-9a-fA-F]{4})\s*(?:\((.*)\))?")
    for line in text.splitlines():
        m = rx.match(line.strip())
        if m:
            out.append({"path": m.group(1), "vid": m.group(2).lower(), "pid": m.group(3).lower(),
                        "name": (m.group(4) or "").strip()})
    return out


def parse_info(text: str) -> Dict[str, object]:
    """Parse ``fido2-token -I DEVICE`` (versions, extensions, options, algorithms...)."""
    out: Dict[str, object] = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key, value = key.strip().lower(), value.strip()
        if key in ("version strings", "extension strings", "transport strings", "options",
                   "pin protocols"):
            out[key.replace(" strings", "s").replace(" ", "_")] = [v.strip() for v in value.split(",") if v.strip()]
        elif key == "algorithms":
            out["algorithms"] = [v.strip().split(" ")[0] for v in value.split(",") if v.strip()]
        elif key in ("aaguid", "fwversion", "pin retries", "uv retries", "maxmsgsiz", "maxcredcntlst"):
            out[key.replace(" ", "_")] = value
    return out


def pin_state(options: List[str]) -> str:
    """``set``, ``not-set`` or ``unsupported`` from the CTAP2 ``clientPin`` option."""
    if "clientPin" in options:
        return "set"
    if "noclientPin" in options:
        return "not-set"
    return "unsupported"


class Fido2Provider(DeviceProvider):
    """Reads authenticatorGetInfo through ``fido2-token -I``."""

    name = "fido2"
    programs = ("fido2-token",)

    def applies_to(self, device: SecurityDevice) -> bool:
        return bool(device.usb and device.usb.hidraw and "fido" in device.usb.interface_kinds)

    def probe(self, device: SecurityDevice) -> ProviderReport:
        rep = ProviderReport(self.name)
        node = None
        for hr in device.usb.hidraw:  # type: ignore[union-attr]
            r = self.runner.run(CommandSpec(["fido2-token", "-I", hr], timeout=10, input_text=""))
            if r.ok and "version strings" in r.stdout.lower():
                node, info = hr, parse_info(r.stdout)
                break
        if node is None:
            rep.errors.append("no FIDO interface answered (check udev rules / hidraw permissions)")
            return rep
        rep.properties["fido"] = {**info, "device": node}
        versions = info.get("versions", [])
        rep.capabilities.set(Capability("fido_u2f", CapabilityState.AVAILABLE if "U2F_V2" in versions
                                        else CapabilityState.UNSUPPORTED, self.name))
        fido2 = any(v.startswith("FIDO_2") for v in versions)  # type: ignore[union-attr]
        rep.capabilities.set(Capability("fido2", CapabilityState.AVAILABLE if fido2 else CapabilityState.UNSUPPORTED,
                                        self.name, ", ".join(versions)))  # type: ignore[arg-type]
        algs = info.get("algorithms", [])
        if algs:
            rep.capabilities.set(Capability("eddsa", CapabilityState.AVAILABLE if "eddsa" in algs
                                            else CapabilityState.UNSUPPORTED, self.name, "FIDO2 algorithms"))
        rep.properties["fido"]["pin"] = pin_state(info.get("options", []))  # type: ignore[index, arg-type]
        rep.properties["fido"]["resident_keys"] = "rk" in info.get("options", [])  # type: ignore[index, operator]
        return rep
