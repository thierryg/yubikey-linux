"""Capability model.

A capability is a function a device *may* offer (``fido2``, ``openpgp``...).
The configurator never claims a function the hardware does not provide: every
capability carries an explicit :class:`CapabilityState` and the source of
that knowledge.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional


class CapabilityState(str, enum.Enum):
    """State of one capability on one device."""

    AVAILABLE = "available"
    """Confirmed usable (probed on the device or implied by the USB interface)."""

    UNAVAILABLE = "unavailable"
    """Supported by the model but currently disabled, locked or missing a tool."""

    UNSUPPORTED = "unsupported"
    """The hardware does not implement it."""

    REQUIRES_FIRMWARE = "requires_firmware"
    """Needs a newer or different firmware than the one detected."""

    UNKNOWN = "unknown"
    """Could not be determined (no probe available)."""


# Canonical capability identifiers with a short English description.
CAPABILITIES: Dict[str, str] = {
    "fido_u2f": "FIDO U2F (CTAP1) second factor",
    "fido2": "FIDO2 / WebAuthn (CTAP2) authenticator",
    "otp_yubico": "Yubico OTP (44-character one-time password)",
    "oath_totp": "OATH TOTP (RFC 6238) on-device secrets",
    "oath_hotp": "OATH HOTP (RFC 4226) on-device secrets",
    "challenge_response": "HMAC-SHA1 challenge-response slot",
    "static_password": "Static password typed as a keyboard",
    "piv": "PIV smart card (NIST SP 800-73) X.509 keys",
    "openpgp": "OpenPGP card application",
    "pkcs11": "PKCS#11 access through a module",
    "hsm_native": "Native HSM command set (vendor SDK)",
    "smartcard_hsm": "SmartCard-HSM applet",
    "tpm2": "TPM 2.0 platform module",
    "rsa": "RSA key generation and use",
    "ecc": "ECC (NIST / Brainpool) keys",
    "eddsa": "EdDSA (Ed25519) keys",
    "aes": "AES symmetric keys",
    "hmac": "HMAC keys",
}


@dataclass
class Capability:
    """One capability of a device.

    :param name: identifier from :data:`CAPABILITIES`.
    :param state: current state.
    :param source: who established it (``knowledge-base``, ``ykman``...).
    :param detail: free text (firmware requirement, reason of unavailability).
    """

    name: str
    state: CapabilityState = CapabilityState.UNKNOWN
    source: str = "knowledge-base"
    detail: str = ""

    def to_dict(self) -> Dict[str, str]:
        """Serialize to a JSON-friendly dictionary."""
        return {"name": self.name, "state": self.state.value,
                "source": self.source, "detail": self.detail}


@dataclass
class CapabilitySet:
    """Ordered collection of capabilities with merge semantics.

    Later, more precise sources override earlier ones: a provider that probed
    the device wins over the static knowledge base.
    """

    items: Dict[str, Capability] = field(default_factory=dict)

    # Precedence used by :meth:`merge` (higher wins).
    _RANK = {
        CapabilityState.UNKNOWN: 0,
        CapabilityState.AVAILABLE: 1,
        CapabilityState.UNAVAILABLE: 2,
        CapabilityState.REQUIRES_FIRMWARE: 2,
        CapabilityState.UNSUPPORTED: 2,
    }

    @classmethod
    def from_names(cls, names: Iterable[str], state: CapabilityState,
                   source: str = "knowledge-base") -> "CapabilitySet":
        """Build a set where every listed capability has ``state``."""
        cs = cls()
        for n in names:
            cs.items[n] = Capability(n, state, source)
        return cs

    def set(self, cap: Capability, authoritative: bool = True) -> None:
        """Insert or replace ``cap``.

        :param authoritative: when ``True`` (probe result) the new value always
            replaces the old one; otherwise it only replaces a less informative
            state.
        """
        old = self.items.get(cap.name)
        if old is None or authoritative or self._RANK[cap.state] > self._RANK[old.state]:
            self.items[cap.name] = cap

    def merge(self, other: "CapabilitySet", authoritative: bool = True) -> None:
        """Merge all capabilities of ``other`` into this set."""
        for cap in other.items.values():
            self.set(cap, authoritative)

    def state(self, name: str) -> CapabilityState:
        """Return the state of ``name`` (``UNSUPPORTED`` when absent)."""
        cap = self.items.get(name)
        return cap.state if cap else CapabilityState.UNSUPPORTED

    def has(self, name: str) -> bool:
        """``True`` when ``name`` is :attr:`CapabilityState.AVAILABLE`."""
        return self.state(name) is CapabilityState.AVAILABLE

    def any_available(self, names: Iterable[str]) -> bool:
        """``True`` when at least one of ``names`` is available."""
        return any(self.has(n) for n in names)

    def names(self) -> List[str]:
        """Capability identifiers in insertion order."""
        return list(self.items)

    def get(self, name: str) -> Optional[Capability]:
        """Return the capability object or ``None``."""
        return self.items.get(name)

    def to_list(self) -> List[Dict[str, str]]:
        """Serialize to a list of dictionaries."""
        return [c.to_dict() for c in self.items.values()]
