"""OpenPGP card provider: wraps ``gpg --card-status --with-colons``."""

from __future__ import annotations

from typing import Dict, List

from ...core.capability import Capability, CapabilityState
from ...core.runner import CommandSpec
from ..model import ProviderReport, SecurityDevice
from .base import DeviceProvider

#: OpenPGP algorithm ids used in ``keyattr`` records (RFC 4880 / RFC 6637).
ALGOS = {"1": "rsa", "18": "ecdh", "19": "ecdsa", "22": "eddsa"}
SLOTS = ("signature", "encryption", "authentication")


def parse_card_status(text: str) -> Dict[str, object]:
    """Parse ``gpg --card-status --with-colons`` into a dictionary.

    Keys: ``reader``, ``aid``, ``version``, ``vendor``, ``serial``,
    ``name``, ``key_attributes`` (list of 3), ``fingerprints`` (list of 3,
    empty string when no key), ``pin_retries`` (user, reset, admin),
    ``signature_count``, ``forced_pin``, ``kdf``.
    """
    out: Dict[str, object] = {"key_attributes": ["", "", ""], "fingerprints": ["", "", ""]}
    for line in text.splitlines():
        f = line.split(":")
        tag = f[0].lower()
        if tag == "reader" and len(f) > 1:
            out["reader"] = f[1]
            if len(f) > 3 and f[2] == "AID":
                out["aid"] = f[3]
        elif tag == "version" and len(f) > 1:
            v = f[1]
            out["version"] = f"{int(v[:2], 10)}.{int(v[2:], 10)}" if len(v) == 4 and v.isdigit() else v
        elif tag == "vendor" and len(f) > 2:
            out["vendor"] = f[2]
        elif tag == "serial" and len(f) > 1:
            out["serial"] = f[1]
        elif tag == "name" and len(f) > 2:
            out["name"] = " ".join(x for x in (f[1], f[2]) if x)
        elif tag == "keyattr" and len(f) > 3:
            try:
                idx = int(f[1]) - 1
            except ValueError:
                continue
            if not 0 <= idx < len(SLOTS):
                continue
            algo = ALGOS.get(f[2], f[2])
            size = f[3]
            out["key_attributes"][idx] = f"{algo}{size}" if algo == "rsa" else size or algo  # type: ignore[index]
        elif tag == "fpr":
            fprs = (f[1:4] + ["", "", ""])[:3]
            out["fingerprints"] = [x.upper() for x in fprs]
        elif tag == "pinretry" and len(f) > 3:
            out["pin_retries"] = {"user": f[1], "reset": f[2], "admin": f[3]}
        elif tag == "sigcount" and len(f) > 1:
            out["signature_count"] = f[1]
        elif tag == "forcepin" and len(f) > 1:
            out["forced_pin"] = f[1] == "1"
        elif tag == "kdf" and len(f) > 1:
            out["kdf"] = f[1]
    return out


def _same_serial(a: str, b: str) -> bool:
    # ``a`` (gpg) may be decimal or hexadecimal; try each base independently.
    for base in (10, 16):
        try:
            if int(a, base) == int(b, 10):
                return True
        except ValueError:
            continue
    return a.lstrip("0") == b.lstrip("0")


class GpgCardProvider(DeviceProvider):
    """Reads the OpenPGP application of the card gpg currently sees."""

    name = "gpg-card"
    programs = ("gpg",)

    def applies_to(self, device: SecurityDevice) -> bool:
        caps = device.capabilities
        return caps.state("openpgp") in (CapabilityState.AVAILABLE, CapabilityState.UNKNOWN) and \
            bool(device.usb and "ccid" in device.usb.interface_kinds)

    def probe(self, device: SecurityDevice) -> ProviderReport:
        rep = ProviderReport(self.name)
        r = self.runner.run(CommandSpec(["gpg", "--batch", "--card-status", "--with-colons"],
                                        timeout=20, input_text=""))
        if not r.ok:
            rep.errors.append("gpg cannot access the card (is pcscd/scdaemon running? see "
                              "'disable-ccid' in ~/.gnupg/scdaemon.conf)")
            rep.capabilities.set(Capability("openpgp", CapabilityState.UNKNOWN, self.name, "card not readable"))
            return rep
        st = parse_card_status(r.stdout)
        dev_serial = device.serial or (device.usb.serial if device.usb else "")
        if dev_serial and st.get("serial") and not _same_serial(str(st["serial"]), dev_serial):
            rep.errors.append("gpg is attached to another card")
            return rep
        rep.properties["openpgp"] = st
        rep.capabilities.set(Capability("openpgp", CapabilityState.AVAILABLE, self.name,
                                        f"OpenPGP card {st.get('version', '')}"))
        for slot, fpr, attr in zip(SLOTS, st["fingerprints"], st["key_attributes"]):  # type: ignore[arg-type]
            if fpr:
                rep.objects.append({"type": "openpgp-key", "slot": slot, "fingerprint": fpr,
                                    "algorithm": attr})
        return rep

    @staticmethod
    def has_keys(status: Dict[str, object]) -> List[str]:
        """Slots holding a key according to a parsed status."""
        return [s for s, f in zip(SLOTS, status.get("fingerprints", ["", "", ""])) if f]  # type: ignore[arg-type]
