"""YubiKey provider: wraps ``ykman`` (YubiKey Manager CLI).

Parses ``ykman info`` (model, serial, firmware, form factor, per-application
USB state), ``ykman piv info`` (PIV slots and certificates) and maps firmware
versions to Yubico security advisories.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from ...core.capability import Capability, CapabilityState
from ...core.runner import CommandSpec
from ..model import ProviderReport, SecurityDevice
from .base import DeviceProvider

#: ``ykman info`` application names -> capability identifiers.
APP_CAPS: Dict[str, Tuple[str, ...]] = {
    "yubico otp": ("otp_yubico", "challenge_response", "static_password"),
    "otp": ("otp_yubico", "challenge_response", "static_password"),
    "fido u2f": ("fido_u2f",),
    "fido2": ("fido2",),
    "oath": ("oath_totp", "oath_hotp"),
    "piv": ("piv",),
    "openpgp": ("openpgp",),
}

#: Published Yubico security advisories: (id, title, affected predicate on firmware tuple).
ADVISORIES = [
    ("YSA-2024-03", "EUCLEAK: ECDSA side channel in the Infineon crypto library "
     "(FIDO, PIV and OpenPGP ECDSA keys); fixed in firmware 5.7.0",
     lambda fw: (5, 0, 0) <= fw < (5, 7, 0)),
    ("YSA-2019-02", "Reduced initial randomness on YubiKey FIPS series 4.4.2/4.4.4",
     lambda fw: fw in ((4, 4, 2), (4, 4, 4))),
    ("YSA-2017-01", "ROCA (CVE-2017-15361): weak on-device RSA key generation in PIV/OpenPGP",
     lambda fw: (4, 2, 6) <= fw <= (4, 3, 4)),
]


def parse_version(text: str) -> Optional[Tuple[int, int, int]]:
    """``"5.4.3"`` -> ``(5, 4, 3)``; ``None`` when not a version."""
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", text or "")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def parse_info(text: str) -> Dict[str, object]:
    """Parse ``ykman info`` output.

    :returns: ``{"device_type", "serial", "firmware", "form_factor",
        "usb_interfaces", "nfc", "applications": {name: (usb, nfc)}}``.
    """
    out: Dict[str, object] = {"applications": {}}
    in_apps = False
    for line in text.splitlines():
        if not line.strip():
            continue
        if re.match(r"^\s*Applications(\s|$)", line):
            in_apps = True
            continue
        if in_apps:
            parts = [p.strip() for p in re.split(r"\t+|\s{2,}", line.strip()) if p.strip()]
            if len(parts) >= 2:
                usb = parts[1]
                nfc = parts[2] if len(parts) > 2 else ""
                out["applications"][parts[0]] = (usb, nfc)  # type: ignore[index]
            continue
        key, sep, value = line.partition(":")
        if not sep:
            if "NFC transport is enabled" in line:
                out["nfc"] = True
            continue
        key, value = key.strip().lower(), value.strip()
        if key == "device type":
            out["device_type"] = value
        elif key == "serial number":
            out["serial"] = value
        elif key == "firmware version":
            out["firmware"] = value
        elif key == "form factor":
            out["form_factor"] = value
        elif key == "enabled usb interfaces":
            out["usb_interfaces"] = [v.strip() for v in value.split(",") if v.strip()]
    return out


def parse_piv_info(text: str) -> Dict[str, object]:
    """Parse ``ykman piv info``: PIN tries, management key algorithm and slots."""
    out: Dict[str, object] = {"slots": []}
    current: Optional[Dict[str, str]] = None
    for line in text.splitlines():
        m = re.match(r"^Slot\s+([0-9A-Fa-f]{2})\s*(?:\(([^)]*)\))?\s*:?\s*$", line.strip())
        if m:
            current = {"slot": m.group(1).upper(), "name": (m.group(2) or "").strip()}
            out["slots"].append(current)  # type: ignore[union-attr]
            continue
        key, sep, value = line.strip().partition(":")
        if not sep:
            continue
        k = key.strip().lower()
        if current is not None and line.startswith((" ", "\t")):
            current[k.replace(" ", "_")] = value.strip()
        elif k == "pin tries remaining":
            out["pin_tries"] = value.strip()
        elif k == "management key algorithm":
            out["management_key_algorithm"] = value.strip()
        elif k == "piv version":
            out["version"] = value.strip()
    return out


def advisories_for(firmware: str) -> List[Dict[str, str]]:
    """Advisories affecting ``firmware`` (e.g. ``"5.4.3"``)."""
    fw = parse_version(firmware)
    if not fw:
        return []
    return [{"id": a, "title": t} for a, t, pred in ADVISORIES if pred(fw)]


class YkmanProvider(DeviceProvider):
    """Probes Yubico YubiKeys through ``ykman``."""

    name = "ykman"
    programs = ("ykman",)

    def applies_to(self, device: SecurityDevice) -> bool:
        return bool(device.usb and device.usb.vid == "1050" and device.known_id != "yubihsm2")

    def _serials(self) -> List[str]:
        r = self.runner.run(CommandSpec(["ykman", "list", "--serials"], timeout=15))
        return [s.strip() for s in r.stdout.splitlines() if s.strip().isdigit()] if r.ok else []

    def _info(self, serial: Optional[str]) -> Tuple[bool, str, str]:
        argv = ["ykman"] + (["--device", serial] if serial else []) + ["info"]
        r = self.runner.run(CommandSpec(argv, timeout=20, input_text=""))
        return r.ok, r.stdout, r.stderr

    def _resolve_info(self, device: SecurityDevice) -> Optional[Dict[str, object]]:
        """Find the ``ykman info`` matching this USB device (several keys may be plugged)."""
        usb_serial = device.usb.serial if device.usb else ""
        serials = self._serials()
        candidates = [usb_serial] if usb_serial and usb_serial in serials else serials or [None]
        fallback = None
        for s in candidates:
            ok, out, _ = self._info(s)
            if not ok:
                continue
            info = parse_info(out)
            if len(candidates) == 1:
                return info
            if device.usb and info.get("firmware") == device.usb.version:
                return info
            fallback = fallback or info
        return fallback

    def probe(self, device: SecurityDevice) -> ProviderReport:
        rep = ProviderReport(self.name)
        info = self._resolve_info(device)
        if info is None:
            rep.errors.append("ykman could not read the device (busy, or several keys without visible serial)")
            return rep
        rep.properties.update({k: v for k, v in info.items() if k != "applications"})
        for app, (usb, nfc) in info["applications"].items():  # type: ignore[union-attr]
            caps = APP_CAPS.get(app.lower())
            if not caps:
                continue
            st = usb.lower()
            state = (CapabilityState.AVAILABLE if st == "enabled" else
                     CapabilityState.UNAVAILABLE if st == "disabled" else CapabilityState.UNSUPPORTED)
            detail = "" if state is CapabilityState.AVAILABLE else f"USB: {usb}" + (f", NFC: {nfc}" if nfc else "")
            for c in caps:
                rep.capabilities.set(Capability(c, state, self.name, detail))
        fw = str(info.get("firmware", ""))
        fwv = parse_version(fw)
        if fwv and rep.capabilities.has("fido2"):
            if fwv < (5, 2, 3):
                rep.capabilities.set(Capability("eddsa", CapabilityState.REQUIRES_FIRMWARE, self.name,
                                                "Ed25519 (ed25519-sk, OpenPGP) requires firmware >= 5.2.3"))
            else:
                rep.capabilities.set(Capability("eddsa", CapabilityState.AVAILABLE, self.name))
        rep.properties["advisories"] = advisories_for(fw)
        if rep.capabilities.has("piv"):
            r = self.runner.run(CommandSpec(["ykman"] + (["--device", str(info["serial"])] if info.get("serial") else [])
                                            + ["piv", "info"], timeout=20, input_text=""))
            if r.ok:
                piv = parse_piv_info(r.stdout)
                rep.properties["piv"] = {k: v for k, v in piv.items() if k != "slots"}
                for slot in piv["slots"]:  # type: ignore[union-attr]
                    rep.objects.append({"type": "piv-slot", **slot})
        return rep
