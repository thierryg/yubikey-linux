"""Device knowledge base (Repository pattern over ``data/devices.json``).

The packaged ``devices.json`` is the reference. Operators can declare extra
devices (or override a built-in entry by reusing its ``id``) with *user
definitions*: JSON files under ``devices.d`` directories (see
:mod:`yubikey_linux.devices.userdefs`), merged by
:meth:`KnowledgeBase.load_with_user`. User entries are validated with the same
schema (:func:`validate_entry`); an invalid file is skipped and reported in
:attr:`KnowledgeBase.user_errors`, it never breaks start-up.
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from ..core.capability import CAPABILITIES
from ..data import load_json

#: USB interface labels produced by :attr:`yubikey_linux.devices.model.UsbInterface.kind`.
INTERFACE_KINDS = ("fido", "otp", "ccid", "hid", "vendor", "mass_storage")
#: Allowed keys of a ``match`` block.
MATCH_KEYS = ("vid", "pid", "product_regex", "atr_regex")
#: Allowed ``confidence`` values.
CONFIDENCES = ("vidpid", "product", "vendor", "atr")
_ID_RX = re.compile(r"[a-z0-9][a-z0-9-]*")
_HEX4 = re.compile(r"[0-9a-fA-F]{4}")


#: How the generated udev rules give the session user access to a device:
#: ``hidraw`` every hidraw node of the VID:PID (built-in default), ``usb_device``
#: the raw USB device only (vendor-class HSMs), ``none`` no device-specific rule
#: (FIDO interfaces are covered by the generic security-token rule, CCID by pcscd).
UDEV_ACCESS = ("hidraw", "usb_device", "none")


def validate_entry(d: Any, categories: Optional[Dict[str, str]] = None) -> List[str]:
    """Check one device entry against the ``devices.json`` schema.

    :returns: human-readable problems (empty list = valid).
    """
    if not isinstance(d, dict):
        return ["entry must be a JSON object"]
    errors: List[str] = []
    for key in ("id", "vendor", "model", "category", "match"):
        if not d.get(key):
            errors.append(f"missing required field '{key}'")
    if errors:
        return errors
    if not isinstance(d["id"], str) or not _ID_RX.fullmatch(d["id"]):
        errors.append(f"invalid id {d['id']!r} (lowercase letters, digits and '-')")
    for key in ("vendor", "model", "category"):
        if not isinstance(d[key], str):
            errors.append(f"'{key}' must be a string")
    if categories and d["category"] not in categories:
        errors.append(f"unknown category {d['category']!r} (one of: {', '.join(categories)})")
    m = d["match"]
    if not isinstance(m, dict) or not m:
        errors.append("'match' must be a non-empty object")
    else:
        extra = [k for k in m if k not in MATCH_KEYS]
        if extra:
            errors.append(f"unknown match key(s): {', '.join(extra)}")
        for k in ("vid", "pid"):
            if k in m and not (isinstance(m[k], str) and _HEX4.fullmatch(m[k])):
                errors.append(f"match.{k} must be 4 hexadecimal digits, got {m[k]!r}")
        if "pid" in m and "vid" not in m:
            errors.append("match.pid needs match.vid")
        for k in ("product_regex", "atr_regex"):
            if k in m:
                try:
                    re.compile(m[k])
                except (re.error, TypeError) as exc:
                    errors.append(f"match.{k} is not a valid regular expression: {exc}")
    for c in d.get("capabilities", []) or []:
        if c not in CAPABILITIES:
            errors.append(f"unknown capability {c!r}")
    for i in d.get("usb_interfaces", []) or []:
        if i not in INTERFACE_KINDS:
            errors.append(f"unknown USB interface {i!r} (one of: {', '.join(INTERFACE_KINDS)})")
    if d.get("udev_access", "hidraw") not in UDEV_ACCESS:
        errors.append(f"unknown udev_access {d.get('udev_access')!r} (one of: {', '.join(UDEV_ACCESS)})")
    if d.get("confidence", "vidpid") not in CONFIDENCES:
        errors.append(f"unknown confidence {d.get('confidence')!r}")
    return errors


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
    #: Problems found while loading user definitions (``"<file>: <problem>"``).
    user_errors: List[str] = field(default_factory=list)
    #: Device id -> file it was loaded from, for user definitions.
    user_sources: Dict[str, str] = field(default_factory=dict)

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

    @classmethod
    def load_with_user(cls, user_dirs: Iterable[Path] = (), raw: Optional[dict] = None) -> "KnowledgeBase":
        """Built-in knowledge base plus the user definitions found in ``user_dirs``.

        Directories are read in order; a later definition with the same id
        replaces an earlier one (built-in entries included, in place). New
        ids are put *before* the built-in entries so that a user's
        product-string rule wins over a generic built-in one. Invalid files
        are skipped and listed in :attr:`user_errors`.
        """
        from .userdefs import read_definitions
        raw = copy.deepcopy(raw if raw is not None else load_json("devices.json"))
        base = cls.load(raw)
        categories = base.categories
        merged = list(raw["devices"])
        index = {d["id"]: i for i, d in enumerate(merged)}
        added: List[dict] = []
        errors: List[str] = []
        sources: Dict[str, str] = {}
        for folder in user_dirs:
            entries, errs = read_definitions(Path(folder))
            errors += errs
            for entry, path in entries:
                problems = validate_entry(entry, categories)
                if problems:
                    errors += [f"{path}: {p}" for p in problems]
                    continue
                if entry["id"] in index:
                    merged[index[entry["id"]]] = entry           # override a built-in entry in place
                else:
                    pos = next((i for i, e in enumerate(added) if e["id"] == entry["id"]), None)
                    if pos is None:
                        added.append(entry)
                    else:
                        added[pos] = entry                       # a later directory wins
                sources[entry["id"]] = str(path)
        raw["devices"] = added + merged
        kb = cls.load(raw)
        kb.user_errors = errors
        kb.user_sources = sources
        return kb

    def by_vid_pid(self, vid: str, pid: str, product: Optional[str] = None) -> Optional[KnownDevice]:
        """Exact VID:PID entry.

        An entry that also carries a ``product_regex`` is the more specific
        one: it is preferred, and it only matches when ``product`` matches the
        regex (shared test PIDs such as pid.codes ``1209:0001``). When
        ``product`` is ``None`` the regex is not consulted.
        """
        vid, pid = vid.lower(), pid.lower()
        plain = None
        for d in self.devices:
            if d.match.get("vid") != vid or d.match.get("pid") != pid:
                continue
            rx = d.match.get("product_regex")
            if rx is None:
                plain = plain or d
            elif product is None or re.search(rx, product or ""):
                return d
        return plain

    def by_vendor(self, vid: str) -> Optional[KnownDevice]:
        """Vendor-only entry (``match`` has a VID and no PID)."""
        vid = vid.lower()
        return next((d for d in self.devices
                     if d.match.get("vid") == vid and "pid" not in d.match), None)

    def by_product(self, product: str, vid: Optional[str] = None) -> Optional[KnownDevice]:
        """Entry whose ``product_regex`` matches the USB product string.

        Without ``vid`` the first match wins (file order). With ``vid``,
        entries bound to another vendor ID are skipped and an entry bound to
        this vendor ID is preferred over a vendor-agnostic one (specificity).
        """
        if not product:
            return None
        vid = vid.lower() if vid else None
        fallback = None
        for d in self.devices:
            rx = d.match.get("product_regex")
            if not rx or not re.search(rx, product):
                continue
            entry_vid = d.match.get("vid")
            if vid is None:
                return d
            if entry_vid == vid:
                return d
            if entry_vid is None and fallback is None:
                fallback = d
        return fallback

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
