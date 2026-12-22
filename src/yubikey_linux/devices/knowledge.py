"""Device knowledge base (Repository pattern over ``data/devices.json``)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from ..core.capability import CAPABILITIES
from ..data import load_json


@dataclass(frozen=True)
class KnownDevice:
    """One entry of the knowledge base."""

    id: str
    vendor: str
    model: str
    category: str
    match: Dict[str, str]
    usb_interfaces: tuple = ()
    capabilities: tuple = ()
    confidence: str = "vidpid"
    notes: str = ""


@dataclass
class KnowledgeBase:
    """In-memory, validated view of the knowledge base."""

    devices: List[KnownDevice] = field(default_factory=list)
    vendors: Dict[str, str] = field(default_factory=dict)
    categories: Dict[str, str] = field(default_factory=dict)
    raw: dict = field(default_factory=dict)

    @classmethod
    def load(cls, raw: Optional[dict] = None) -> "KnowledgeBase":
        """Load and validate (``raw`` defaults to the packaged ``devices.json``).

        :raises ValueError: on duplicated ids, unknown categories/capabilities
            or invalid regular expressions.
        """
        raw = raw if raw is not None else load_json("devices.json")
        kb = cls(vendors={k.lower(): v for k, v in raw.get("vendors", {}).items()},
                 categories=dict(raw.get("categories", {})), raw=raw)
        seen = set()
        for d in raw["devices"]:
            if d["id"] in seen:
                raise ValueError(f"duplicated device id: {d['id']}")
            seen.add(d["id"])
            if kb.categories and d["category"] not in kb.categories:
                raise ValueError(f"{d['id']}: unknown category {d['category']}")
            for c in d.get("capabilities", []):
                if c not in CAPABILITIES:
                    raise ValueError(f"{d['id']}: unknown capability {c}")
            for key in ("product_regex", "atr_regex"):
                if key in d["match"]:
                    re.compile(d["match"][key])
            kb.devices.append(KnownDevice(
                id=d["id"], vendor=d["vendor"], model=d["model"], category=d["category"],
                match={k: (v.lower() if k in ("vid", "pid") else v) for k, v in d["match"].items()},
                usb_interfaces=tuple(d.get("usb_interfaces", ())),
                capabilities=tuple(d.get("capabilities", ())),
                confidence=d.get("confidence", "vidpid"), notes=d.get("notes", "")))
        return kb

    def by_vid_pid(self, vid: str, pid: str) -> Optional[KnownDevice]:
        """Exact VID:PID entry."""
        vid, pid = vid.lower(), pid.lower()
        return next((d for d in self.devices if d.match.get("vid") == vid and d.match.get("pid") == pid), None)

    def by_vendor(self, vid: str) -> Optional[KnownDevice]:
        """Vendor-only entry (``match`` has a VID and no PID)."""
        vid = vid.lower()
        return next((d for d in self.devices
                     if d.match.get("vid") == vid and "pid" not in d.match), None)

    def by_product(self, product: str) -> Optional[KnownDevice]:
        """First entry whose ``product_regex`` matches the USB product string."""
        for d in self.devices:
            rx = d.match.get("product_regex")
            if rx and product and re.search(rx, product):
                return d
        return None

    def by_atr(self, atr_hex: str) -> Optional[KnownDevice]:
        """First entry whose ``atr_regex`` matches (hex, separators ignored)."""
        clean = re.sub(r"[^0-9A-Fa-f]", "", atr_hex or "").upper()
        for d in self.devices:
            rx = d.match.get("atr_regex")
            if rx and clean and re.search(rx, clean, re.IGNORECASE):
                return d
        return None

    def vendor_name(self, vid: str) -> str:
        """Vendor display name for ``vid`` (empty when unknown)."""
        return self.vendors.get(vid.lower(), "")

    def get(self, known_id: str) -> Optional[KnownDevice]:
        """Entry by id."""
        return next((d for d in self.devices if d.id == known_id), None)
