"""View models of the guided pages (MVVM, Qt-free and unit-tested).

The widgets in :mod:`.pages` and :mod:`.wizards` only lay out what these
functions and classes compute: badges, summaries, readiness checklists,
catalogue cards, plan reviews, history sentences. Everything here takes plain
objects (devices, usages, journal entries, audit reports, health reports) so
it can be tested without Qt and without touching the host.
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from ..audit.model import WEIGHTS, Severity, Status
from ..core.capability import CapabilityState
from ..core.errors import YklError
from ..i18n import _, ngettext
from ..i18n.content import finding_fix, finding_title
from ..usages.base import OptionSpec, Usage, UsageState, coerce
from .viewmodels import STATE_COLORS, score_color

# ================================================================ badges
#: Capability state -> (symbol, color). The symbol keeps the badge readable without color.
CAP_STATE_STYLE: Dict[str, Tuple[str, str]] = {
    CapabilityState.AVAILABLE.value: ("\u2714", "#2e7d32"),
    CapabilityState.UNAVAILABLE.value: ("\u26a0", "#ef6c00"),
    CapabilityState.REQUIRES_FIRMWARE.value: ("\u2191", "#6a1b9a"),
    CapabilityState.UNSUPPORTED.value: ("\u2716", "#757575"),
    CapabilityState.UNKNOWN.value: ("?", "#757575"),
}

#: Status symbols for audit findings, usage states and checklist items.
STATUS_SYMBOLS = {"pass": "\u2714", "ok": "\u2714", "warn": "\u26a0", "fail": "\u2716", "n/a": "\u2013",
                  "error": "!", "configured": "\u2714", "ready": "\u25cb", "missing_dependency": "\u26a0",
                  "no_device": "\u26a0", "unsupported": "\u2716"}

#: Short technical names of capabilities (not translated: they are protocol names).
CAP_LABELS = {
    "fido_u2f": "U2F", "fido2": "FIDO2", "otp_yubico": "Yubico OTP", "oath_totp": "TOTP", "oath_hotp": "HOTP",
    "challenge_response": "HMAC-SHA1", "static_password": "Static password", "piv": "PIV", "openpgp": "OpenPGP",
    "pkcs11": "PKCS#11", "hsm_native": "HSM", "smartcard_hsm": "SmartCard-HSM", "tpm2": "TPM 2.0", "rsa": "RSA",
    "ecc": "ECC", "eddsa": "EdDSA", "aes": "AES", "hmac": "HMAC",
}


@dataclass
class Badge:
    """A colored pill with a symbol and a text (never color only)."""

    text: str
    state: str
    color: str
    symbol: str
    tooltip: str = ""

    @property
    def label(self) -> str:
        """Symbol + text, as displayed."""
        return f"{self.symbol} {self.text}"


def cap_label(name: str) -> str:
    """Display name of a capability."""
    return CAP_LABELS.get(name, name)


def capability_badge(name: str, state: str, detail: str = "") -> Badge:
    """Badge of one capability; the tooltip explains the state."""
    sym, col = CAP_STATE_STYLE.get(state, CAP_STATE_STYLE["unknown"])
    tip = f"{cap_label(name)}: {_('capstate.' + state)} -- {_('capstate.' + state + '.help')}"
    if detail:
        tip += f" ({detail})"
    return Badge(cap_label(name), state, col, sym, tip)


def capability_badges(device) -> List[Badge]:
    """Badges of every capability of ``device`` (available first)."""
    order = list(CAP_STATE_STYLE)
    caps = sorted(device.capabilities.items.values(),
                  key=lambda c: (order.index(c.state.value) if c.state.value in order else 99, c.name))
    return [capability_badge(c.name, c.state.value, c.detail) for c in caps]


def status_badge(state: str, text: Optional[str] = None) -> Badge:
    """Badge of an audit status or usage state."""
    return Badge(text if text is not None else state, state, STATE_COLORS.get(state, "#757575"),
                 STATUS_SYMBOLS.get(state, "\u2022"))


def capability_explanations() -> List[Tuple[Badge, str]]:
    """Legend: one badge per capability state with what it means."""
    return [(capability_badge(_("capstate." + s), s), _("capstate." + s + ".help")) for s in CAP_STATE_STYLE]


def grid_columns(width: int, min_column: int, max_columns: int, spacing: int = 10,
                 allowed: Optional[Sequence[int]] = None) -> int:
    """Number of columns of a responsive card grid: as many as fit at ``min_column`` pixels,
    at most ``max_columns``, restricted to ``allowed`` counts (e.g. ``(4, 2, 1)`` for a 2x2 fallback)."""
    fit = max(1, (max(0, width) + spacing) // (min_column + spacing))
    n = min(fit, max_columns)
    if allowed:
        fitting = [a for a in allowed if a <= n]
        n = max(fitting) if fitting else 1
    return max(1, n)

def device_name(vendor: Any, model: Any) -> str:
    """``Vendor Model``, without repeating the vendor when the model already starts with it
    (``ACME`` + ``ACME FIDO Token`` -> ``ACME FIDO Token``)."""
    v, m = str(vendor or "").strip(), str(model or "").strip()
    if not v:
        return m
    if not m:
        return v
    if m.lower() == v.lower() or m.lower().startswith(v.lower() + " "):
        return m
    return f"{v} {m}"

def display_path(path, home: Optional[str] = None) -> str:
    """``path`` with the home directory shown as ``~`` (shorter and keeps screenshots anonymous)."""
    text = str(path)
    home = os.path.expanduser("~") if home is None else home
    if home and home != "/" and (text == home or text.startswith(home.rstrip("/") + "/")):
        return "~" + text[len(home.rstrip("/")):]
    return text

def fmt_time(stamp: str) -> str:
    """``2026-12-20T14:03:11`` -> ``2026-12-20 14:03`` (unchanged when not ISO)."""
    m = re.match(r"(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})", stamp or "")
    return f"{m.group(1)} {m.group(2)}" if m else (stamp or "-")


# ================================================================ checklists
@dataclass
class CheckItem:
    """One line of a readiness / prerequisites checklist.

    :param action: what the "Fix" button does: ``deps``, ``udev``, ``pcscd``,
        ``autostart``, ``api``, ``plug``, ``page:<id>`` or ``None``.
    """

    id: str
    label: str
    ok: bool
    detail: str = ""
    action: Optional[str] = None
    command: str = ""
    optional: bool = False

    @property
    def state(self) -> str:
        """``pass``, ``warn`` (optional and not OK) or ``fail``."""
        return "pass" if self.ok else "warn" if self.optional else "fail"

    @property
    def badge(self) -> Badge:
        """Badge of the item state."""
        return status_badge(self.state, _("check.ok") if self.ok else _("check.todo"))


def readiness_items(health, autostart_enabled: bool, api_token: bool) -> List[CheckItem]:
    """System readiness checklist of the overview and system pages."""
    items: List[CheckItem] = []
    missing_req = [s.dependency.id for s in health.deps.missing_required]
    missing_opt = [s.dependency.id for s in health.deps.statuses if not s.present and not s.dependency.required]
    items.append(CheckItem("deps", _("ready.deps"), not missing_req,
                           _("ready.deps.missing", deps=", ".join(missing_req)) if missing_req
                           else _("ready.deps.ok", optional=len(missing_opt)),
                           None if not missing_req else "deps", "yubikey-linux deps install"))
    items.append(CheckItem("udev", _("ready.udev"), bool(health.udev.ok),
                           _("ready.udev.ok") if health.udev.ok else _("ready.udev.missing"),
                           None if health.udev.ok else "udev", "sudo yubikey-linux udev install --yes"))
    pcscd = [s for s in health.services if "pcscd" in str(s.get("name", ""))]
    if not pcscd:
        items.append(CheckItem("pcscd", _("ready.pcscd"), False, _("ready.pcscd.absent"), "deps:pcscd",
                               "yubikey-linux deps install --dep pcscd", optional=True))
    else:
        up = any(s.get("active") or s.get("enabled") for s in pcscd)
        items.append(CheckItem("pcscd", _("ready.pcscd"), up, _("ready.pcscd.ok") if up else _("ready.pcscd.off"),
                               None if up else "pcscd", "sudo systemctl enable --now pcscd.socket"))
    items.append(CheckItem("autostart", _("ready.autostart"), autostart_enabled,
                           _("ready.autostart.on") if autostart_enabled else _("ready.autostart.off"),
                           None if autostart_enabled else "page:settings", "yubikey-linux autostart enable",
                           optional=True))
    items.append(CheckItem("api", _("ready.api"), api_token,
                           _("ready.api.on") if api_token else _("ready.api.off"),
                           None if api_token else "page:settings", "yubikey-linux api serve", optional=True))
    return items


def issue_count(items: Iterable[CheckItem]) -> int:
    """Number of mandatory checklist items that fail."""
    return sum(1 for i in items if not i.ok and not i.optional)


# ================================================================ overview
@dataclass
class KeyCard:
    """Summary card of one detected key."""

    id: str
    title: str
    subtitle: str
    badges: List[Badge]
    warnings: List[str]
    recognized: bool
    category: str


def key_cards(devices) -> List[KeyCard]:
    """Cards of the detected security devices."""
    out = []
    for d in devices:
        if not d.is_security_device:
            continue
        bits = [_("category." + d.category)]
        if d.serial:
            bits.append(_("key.serial", serial=d.serial))
        if d.firmware:
            bits.append(_("key.firmware", firmware=d.firmware))
        if d.usb:
            bits.append(f"{d.usb.vid}:{d.usb.pid}")
        warns = [f"{a['id']}: {a['title']}" for r in d.reports for a in r.properties.get("advisories", [])]
        out.append(KeyCard(d.id, device_name(d.vendor, d.model), " \u00b7 ".join(bits), capability_badges(d),
                           warns, is_recognized(d), d.category))
    return out


def is_recognized(device) -> bool:
    """``True`` when the knowledge base (or a user definition) knows the exact device."""
    return bool(getattr(device, "known_id", None)) and getattr(device, "confidence", "") in ("vidpid", "product", "atr")


@dataclass
class ConfiguredItem:
    """One configured usage (active journal entries grouped by usage)."""

    usage_id: str
    title: str
    category: str
    date: str
    count: int
    tx_ids: List[str]
    devices: str
    changes: List[str]
    test_cmd: str
    revert_failed: bool = False


def describe_record(rec: Dict[str, Any]) -> str:
    """Human-readable line of a journal change record."""
    kind = rec.get("type")
    root = " " + _("record.root") if rec.get("requires_root") else ""
    if kind == "file":
        return _("record.file", path=rec.get("path", "?")) + root
    if kind == "block":
        return _("record.block", path=rec.get("path", "?")) + root
    if kind in ("command", "capture"):
        argv = rec.get("argv") or []
        return _("record.command", command=" ".join(str(a) for a in argv)) + root
    return str(rec.get("description") or kind or "?")


def configured_items(entries: Sequence[Dict[str, Any]], usages: Dict[str, Usage], ctx=None) -> List[ConfiguredItem]:
    """Configured usages from the journal (applied and not reverted), most recent first."""
    groups: Dict[str, List[Dict[str, Any]]] = {}
    for e in entries:
        if e.get("reverted"):
            continue
        groups.setdefault(e.get("usage", "?"), []).append(e)
    out = []
    for uid, es in groups.items():
        es = sorted(es, key=lambda e: e.get("time", ""))
        u = usages.get(uid)
        title = _(u.title_key) if u else uid
        devs = "-"
        if u is not None and ctx is not None and u.required_capabilities:
            names = [device_name(d.vendor, d.model) for d in ctx.devices_with(u.required_capabilities)]
            devs = ", ".join(names) or _("installed.no_key_now")
        elif u is not None and not u.required_capabilities:
            devs = _("installed.no_key_needed")
        devs = es[-1].get("device") or devs
        changes = [describe_record(r) for e in es for r in e.get("changes", [])]
        out.append(ConfiguredItem(uid, title, usage_category(uid), fmt_time(es[-1].get("time", "")), len(es),
                                  [e.get("id", "") for e in es], devs, changes, f"yubikey-linux usage test {uid}",
                                  any(e.get("revert_errors") for e in es)))
    out.sort(key=lambda i: i.date, reverse=True)
    return out


@dataclass
class ActionItem:
    """A recommended action (from the security check)."""

    title: str
    detail: str
    severity: str
    usage: Optional[str]


def top_actions(report, n: int = 3) -> List[ActionItem]:
    """The ``n`` most important failed/warned findings (severity, then fail before warn)."""
    bad = [f for f in report.findings if f.status in (Status.FAIL, Status.WARN)]
    bad.sort(key=lambda f: (-WEIGHTS[f.severity], 0 if f.status is Status.FAIL else 1))
    return [ActionItem(finding_title(f), finding_fix(f), f.severity.value, f.usage) for f in bad[:n]]


@dataclass
class OverviewModel:
    """Everything the overview page shows."""

    keys: List[KeyCard]
    configured: List[ConfiguredItem]
    readiness: List[CheckItem]
    score: Optional[int]
    grade: str
    score_color: str
    actions: List[ActionItem]
    issues: int
    unrecognized: int = 0

    @classmethod
    def build(cls, devices, usages: Dict[str, Usage], entries, health=None, report=None, ctx=None,
              autostart_enabled: bool = False, api_token: bool = False) -> "OverviewModel":
        """Assemble the overview (``health``/``report`` may be ``None`` while they are computed)."""
        keys = key_cards(devices)
        readiness = readiness_items(health, autostart_enabled, api_token) if health is not None else []
        score = report.score if report is not None else None
        grade = report.grade if report is not None else "-"
        actions = top_actions(report) if report is not None else []
        failed = len(report.failed()) if report is not None else 0
        return cls(keys, configured_items(entries, usages, ctx), readiness, score, grade, score_color(score),
                   actions, issue_count(readiness) + failed, sum(1 for k in keys if not k.recognized))

    def keys_empty_text(self) -> str:
        """Empty state of the keys block."""
        return _("overview.keys.empty")

    def configured_empty_text(self) -> str:
        """Empty state of the configured-usages block."""
        return _("overview.usages.empty")


# ================================================================ add a key
#: Capability -> dependency ids that the host needs to use it.
CAPABILITY_DEPENDENCIES: Dict[str, Tuple[str, ...]] = {
    "fido2": ("fido2-token", "pamu2fcfg"), "fido_u2f": ("pamu2fcfg", "pam_u2f"),
    "piv": ("ykman", "pcscd", "opensc"), "openpgp": ("gpg", "scdaemon", "pcscd"),
    "oath_totp": ("ykman", "pcscd"), "oath_hotp": ("ykman", "pcscd"), "otp_yubico": ("ykman",),
    "challenge_response": ("ykman",), "static_password": ("ykman",), "pkcs11": ("p11-kit", "opensc"),
    "smartcard_hsm": ("opensc", "pcscd"), "tpm2": ("tpm2-tools",),
}

#: Usages suggested first for a new key (most impactful first).
RECOMMENDED = ["fido2", "pam", "lock-on-removal", "ssh", "git-signing", "openpgp", "oath", "piv", "browser",
               "luks", "sudo-hardening", "device-hardening"]


@dataclass
class Suggestion:
    """A usage suggested for a key."""

    id: str
    title: str
    description: str
    state: str
    state_label: str
    preselected: bool


class AddKeyModel:
    """State of the "Add a security key" wizard (plug -> identify -> support -> usages)."""

    STEPS = ("plug", "identify", "support", "usages")

    def __init__(self) -> None:
        self.device_id: Optional[str] = None

    @staticmethod
    def candidates(devices) -> list:
        """Security devices that can be added (TPMs and ordinary USB devices excluded)."""
        return [d for d in devices if d.is_security_device and d.transport == "usb"]

    def select(self, devices) -> Optional[Any]:
        """Keep the selected device if still present, else pick the first candidate."""
        cands = self.candidates(devices)
        cur = next((d for d in cands if d.id == self.device_id), None)
        if cur is None:
            cur = cands[0] if cands else None
        self.device_id = cur.id if cur else None
        return cur

    @staticmethod
    def detection_text(devices) -> str:
        """Status line of the plug step."""
        n = len(AddKeyModel.candidates(devices))
        return _("addkey.detect.none") if n == 0 else _("addkey.detect.found", count=n)

    @staticmethod
    def troubleshooting() -> List[Tuple[str, str]]:
        """(title, detail) hints shown when nothing is detected."""
        return [(_(f"addkey.trouble.t{i}"), _(f"addkey.trouble.d{i}")) for i in range(1, 6)]

    @staticmethod
    def identify_text(device) -> str:
        """How the device was recognised."""
        if device is None:
            return _("addkey.identify.none")
        key = {"vidpid": "addkey.identify.exact", "product": "addkey.identify.product",
               "vendor": "addkey.identify.vendor", "atr": "addkey.identify.product",
               "class": "addkey.identify.class"}.get(device.confidence, "addkey.identify.unknown")
        return _(key)

    @staticmethod
    def interfaces(device) -> List[str]:
        """Translated USB interface names."""
        if device is None or device.usb is None:
            return []
        from .navigation import has_text
        return [_("iface." + k) if has_text("iface." + k) else k for k in device.usb.interface_kinds]

    @staticmethod
    def support_items(device, health) -> List[CheckItem]:
        """What the host needs for this key: tools per capability, udev rule, pcscd."""
        items: List[CheckItem] = []
        if device is None or health is None:
            return items
        available = [c.name for c in device.capabilities.items.values() if c.state is CapabilityState.AVAILABLE]
        seen: List[str] = []
        for cap in available:
            for dep in CAPABILITY_DEPENDENCIES.get(cap, ()):
                if dep in seen:
                    continue
                seen.append(dep)
                st = next((s for s in health.deps.statuses if s.dependency.id == dep), None)
                if st is None:
                    continue
                items.append(CheckItem("dep:" + dep, _("support.tool", tool=dep, capability=cap_label(cap)),
                                       st.present, st.location or st.dependency.description,
                                       None if st.present else "deps:" + dep,
                                       "yubikey-linux deps install --dep " + dep))
        items.append(CheckItem("udev", _("ready.udev"), bool(health.udev.ok),
                               _("ready.udev.ok") if health.udev.ok else _("ready.udev.missing"),
                               None if health.udev.ok else "udev", "sudo yubikey-linux udev install --yes"))
        if device.usb is not None and "ccid" in device.usb.interface_kinds:
            pcscd = [s for s in health.services if "pcscd" in str(s.get("name", ""))]
            up = any(s.get("active") or s.get("enabled") for s in pcscd)
            items.append(CheckItem("pcscd", _("ready.pcscd"), up, _("ready.pcscd.ok") if up else _("ready.pcscd.off"),
                                   None if up else "pcscd", "sudo systemctl enable --now pcscd.socket"))
        return items

    @staticmethod
    def suggestions(device, usages: Sequence[Usage], ctx) -> List[Suggestion]:
        """Usages this key can serve, recommended ones first; none is preselected (opt-in)."""
        if device is None:
            return []
        avail = {c.name for c in device.capabilities.items.values() if c.state is CapabilityState.AVAILABLE}
        picked = [u for u in usages if u.required_capabilities and avail & set(u.required_capabilities)]
        rank = {uid: i for i, uid in enumerate(RECOMMENDED)}
        picked.sort(key=lambda u: rank.get(u.id, 100))
        out = []
        for u in picked:
            st = u.status(ctx).state.value
            out.append(Suggestion(u.id, _(u.title_key), _(u.description_key), st, _("ustate." + st),
                                  False))
        return out


# ================================================================ new device support
#: Protocol choice -> capabilities written in the definition.
PROTOCOLS: List[Tuple[str, Tuple[str, ...]]] = [
    ("fido2", ("fido2",)), ("u2f", ("fido_u2f",)), ("openpgp", ("openpgp",)), ("piv", ("piv",)),
    ("oath", ("oath_totp", "oath_hotp")), ("otp", ("otp_yubico", "challenge_response")),
    ("pkcs11", ("pkcs11",)), ("hsm", ("hsm_native",)),
]
PROTOCOL_LABELS = {"fido2": "FIDO2 / WebAuthn", "u2f": "FIDO U2F", "openpgp": "OpenPGP card", "piv": "PIV",
                   "oath": "OATH TOTP / HOTP", "otp": "OTP (Yubico OTP, HMAC challenge-response)",
                   "pkcs11": "PKCS#11", "hsm": "HSM (vendor SDK)"}
#: Interface kind -> protocols it suggests.
_IFACE_PROTOCOLS = {"fido": ("fido2", "u2f"), "ccid": ("piv", "openpgp"), "otp": ("otp",)}
CATEGORIES = ("security_key", "authentication_device", "cryptographic_token", "hsm", "secret_manager",
              "smartcard_reader", "unknown")


def slugify(text: str) -> str:
    """Device id from free text (``ACME Key 2`` -> ``acme-key-2``)."""
    s = re.sub(r"[^a-z0-9]+", "-", (text or "").lower()).strip("-")
    return s[:48].strip("-") or "my-device"


@dataclass
class UsbChoice:
    """A detected USB device offered by the new-device wizard."""

    vid: str
    pid: str
    product: str
    manufacturer: str
    interfaces: List[str]
    known_id: Optional[str]
    input_kinds: List[str] = field(default_factory=list)   # "keyboard" / "mouse" (HID boot interfaces)

    @property
    def label(self) -> str:
        """``1209:0001  ACME Key (fido, ccid)``."""
        name = " ".join(x for x in (self.manufacturer, self.product) if x) or "?"
        return f"{self.vid}:{self.pid}  {name}" + (f"  ({', '.join(self.interfaces)})" if self.interfaces else "")


#: Interface kinds that make a device a plausible security device.
SECURITY_KINDS = ("fido", "ccid", "vendor")


def input_kinds(interfaces: Iterable[Any]) -> List[str]:
    """``keyboard`` / ``mouse`` for every HID *boot* keyboard or mouse interface (class 03, subclass 01,
    protocol 01 / 02) that is not a FIDO interface."""
    out: List[str] = []
    for i in interfaces:
        if getattr(i, "cls", None) == 3 and getattr(i, "subclass", None) == 1 and not getattr(i, "hid_fido", False):
            kind = {1: "keyboard", 2: "mouse"}.get(getattr(i, "protocol", None))
            if kind and kind not in out:
                out.append(kind)
    return out


class NewDeviceModel:
    """Form state of the "Add support for a new device" wizard."""

    STEPS = ("pick", "describe", "protocols", "review")

    def __init__(self) -> None:
        self.vid = ""
        self.pid = ""
        self.product = ""
        self.manufacturer = ""
        self.interfaces: List[str] = []
        self.id = ""
        self.vendor = ""
        self.model = ""
        self.category = "security_key"
        self.protocols: List[str] = []
        self.match_product = False
        self.notes = ""
        self.all_kinds: List[str] = []       # every interface kind of the picked device
        self.input_kinds: List[str] = []     # HID boot keyboard / mouse interfaces
        self.allow_raw_hid = False           # explicit confirmation of the input-device risk

    @staticmethod
    def usb_choices(usb_devices, kb) -> List[UsbChoice]:
        """Detected USB devices, unknown ones first (hubs and root hubs skipped)."""
        out = []
        for u in usb_devices:
            if getattr(u, "device_class", None) == 9:
                continue
            known = kb.by_vid_pid(u.vid, u.pid, u.product or "") if kb else None
            out.append(UsbChoice(u.vid, u.pid, u.product or "", u.manufacturer or "", list(u.interface_kinds),
                                 known.id if known else None, input_kinds(getattr(u, "interfaces", ()))))
        # unknown security devices first; keyboards, mice and other non-security devices last
        out.sort(key=lambda c: (c.known_id is not None,
                                bool(c.input_kinds) or not (set(SECURITY_KINDS) & set(c.interfaces)), c.vid, c.pid))
        return out

    def pick(self, choice: UsbChoice, kb=None) -> None:
        """Prefill the form from a detected device."""
        self.vid, self.pid = choice.vid.lower(), choice.pid.lower()
        self.product, self.manufacturer = choice.product, choice.manufacturer
        self.interfaces = [i for i in choice.interfaces if i in ("fido", "otp", "ccid", "hid", "vendor")]
        self.all_kinds = list(choice.interfaces)
        self.input_kinds = list(choice.input_kinds)
        self.allow_raw_hid = False
        self.vendor = choice.manufacturer or (kb.vendor_name(choice.vid) if kb else "") or f"vendor {choice.vid}"
        self.model = choice.product or f"{choice.vid}:{choice.pid}"
        self.id = slugify(f"{self.vendor} {self.model}")
        protos: List[str] = []
        for k in self.interfaces:
            for p in _IFACE_PROTOCOLS.get(k, ()):
                if p not in protos:
                    protos.append(p)
        self.protocols = protos
        self.category = "security_key" if "fido" in self.interfaces and "ccid" in self.interfaces else \
            "authentication_device" if "fido" in self.interfaces else \
            "smartcard_reader" if "ccid" in self.interfaces else "hsm" if "vendor" in self.interfaces else \
            "security_key" if "otp" in self.interfaces and not self.input_risk() else "unknown"

    def capabilities(self) -> List[str]:
        """Capabilities implied by the chosen protocols."""
        out: List[str] = []
        for p, caps in PROTOCOLS:
            if p in self.protocols:
                out += [c for c in caps if c not in out]
        return out

    def to_entry(self) -> Dict[str, Any]:
        """The ``devices.json`` entry."""
        match: Dict[str, str] = {"vid": self.vid.lower(), "pid": self.pid.lower()}
        if self.match_product and self.product:
            match["product_regex"] = "(?i)" + re.escape(self.product)
        entry: Dict[str, Any] = {"id": self.id, "vendor": self.vendor.strip(), "model": self.model.strip(),
                                 "category": self.category, "match": match,
                                 "usb_interfaces": list(self.interfaces), "capabilities": self.capabilities(),
                                 "confidence": "vidpid", "udev_access": self.udev_access()}
        entry["notes"] = (self.notes.strip() + " " if self.notes.strip() else "") + "User definition (devices.d)."
        return entry

    # ---- udev access (security) ------------------------------------------
    def input_risk(self) -> List[str]:
        """Why raw access to this device would be dangerous (empty list = no input-device risk).

        A HID boot keyboard or mouse, or a device without any FIDO, CCID or
        vendor-specific interface: a ``uaccess`` rule on its hidraw nodes would
        let every program of the session read what is typed or clicked on it.
        """
        out = [_("newdev.risk." + k) for k in self.input_kinds]
        if self.all_kinds and not set(SECURITY_KINDS) & set(self.all_kinds):
            out.append(_("newdev.risk.notsecurity"))
        return out

    def needs_raw_hid(self) -> bool:
        """``True`` when the device has HID interfaces that only a hidraw rule would open (OTP, plain HID)."""
        return any(k in ("otp", "hid") for k in self.interfaces)

    def needs_confirmation(self) -> bool:
        """A hidraw rule is wanted on a risky device: the user must confirm explicitly."""
        return bool(self.input_risk()) and self.needs_raw_hid()

    def udev_access(self) -> str:
        """Access the generated udev rules grant (see ``UDEV_ACCESS`` in the knowledge base).

        * HID interfaces other than FIDO on a safe device, or on a risky one after an
          explicit confirmation: every hidraw node (``hidraw``);
        * vendor-class device: the raw USB device only (``usb_device``);
        * otherwise no device rule (``none``): FIDO interfaces are covered by the generic
          security-token rule and CCID by pcscd.
        """
        if self.needs_raw_hid() and (not self.input_risk() or self.allow_raw_hid):
            return "hidraw"
        if "vendor" in self.interfaces:
            return "usb_device"
        return "none"

    def errors(self, categories: Optional[Dict[str, str]] = None) -> List[str]:
        """Schema problems (empty list = can be saved)."""
        from ..devices.knowledge import validate_entry
        return validate_entry(self.to_entry(), categories)

    def warnings(self, kb) -> List[str]:
        """Non-blocking remarks (override of a built-in entry, already known VID:PID, no protocol)."""
        out = []
        if kb is not None:
            if kb.get(self.id) is not None and self.id not in kb.user_sources:
                out.append(_("newdev.warn.override", id=self.id))
            known = kb.by_vid_pid(self.vid or "0000", self.pid or "0000", self.product)
            if known is not None and known.id != self.id:
                out.append(_("newdev.warn.known", id=known.id))
        if not self.protocols:
            out.append(_("newdev.warn.noproto"))
        return out

    def udev_preview(self) -> str:
        """Rules the udev generator will add for this device."""
        from ..system.udev import render_rules
        lines = render_rules({"devices": [self.to_entry()]}).splitlines()
        head = f"# {self.vendor.strip()} {self.model.strip()}"
        if head not in lines:
            return ""
        i = lines.index(head)
        out = [head]
        for line in lines[i + 1:]:
            if not (line.startswith("SUBSYSTEM") or line.startswith("#   ")):
                break
            out.append(line)
        return "\n".join(out)

    def to_json(self) -> str:
        """Pretty JSON of the entry (review step)."""
        return json.dumps(self.to_entry(), indent=2, ensure_ascii=False)


# ================================================================ usage catalogue
#: Catalogue categories (display order) -> usage ids.
CATALOG: List[Tuple[str, Tuple[str, ...]]] = [
    ("login", ("pam", "sudo-hardening", "lock-on-removal", "challenge-response", "oath", "static-password")),
    ("ssh", ("ssh", "sshd-hardening", "ssh-ca")),
    ("git", ("git-signing", "package-signing", "cosign")),
    ("disk", ("luks",)),
    ("browser", ("browser", "fido2", "piv", "pkcs11")),
    ("vpn", ("eap-tls", "openvpn", "wireguard")),
    ("devsecops", ("ansible-vault", "password-store", "sops")),
    ("hardening", ("sysctl-hardening", "usbguard", "audit-rules", "device-hardening", "secureboot")),
    ("other", ()),
]
_CAT_OF = {uid: cat for cat, ids in CATALOG for uid in ids}


def usage_category(usage_id: str) -> str:
    """Catalogue category of a usage (``other`` when not listed)."""
    return _CAT_OF.get(usage_id, "other")


@dataclass
class UsageCard:
    """A usage in the catalogue."""

    id: str
    title: str
    description: str
    category: str
    state: str
    state_label: str
    badge: Badge
    configured: bool
    requirements: str
    compat: List[Badge] = field(default_factory=list)

    @property
    def can_start(self) -> bool:
        """The wizard can be opened (everything except unsupported distributions)."""
        return self.state != UsageState.UNSUPPORTED.value


def requirements_text(u: Usage) -> str:
    """``Needs: gpg, scdaemon · key with OpenPGP``."""
    parts = []
    if u.required_dependencies:
        parts.append(_("catalog.needs.tools", tools=", ".join(u.required_dependencies)))
    if u.required_capabilities:
        parts.append(_("catalog.needs.key", caps=" / ".join(cap_label(c) for c in u.required_capabilities)))
    return " \u00b7 ".join(parts) or _("catalog.needs.nothing")


def short_name(device, limit: int = 24) -> str:
    """Model name of a device, shortened for badges."""
    name = (device.model or device.vendor or "?").strip()
    return name if len(name) <= limit else name[:limit - 1].rstrip() + "\u2026"


def compatibility(u: Usage, devices) -> List[Badge]:
    """One badge per connected key: compatible or not with ``u``."""
    out = []
    if not u.required_capabilities:
        return out
    for d in devices:
        if not d.is_security_device:
            continue
        name = short_name(d)
        ok = d.capabilities.any_available(list(u.required_capabilities))
        out.append(Badge(name, "pass" if ok else "n/a", STATE_COLORS["pass" if ok else "n/a"],
                         "\u2714" if ok else "\u2716",
                         _("catalog.compat.yes") if ok else _("catalog.compat.no")))
    return out


def catalog(usages: Sequence[Usage], ctx, search: str = "") -> List[Tuple[str, str, List[UsageCard]]]:
    """Cards grouped by category, filtered by ``search`` (title, description, id, category)."""
    needle = (search or "").strip().casefold()
    groups: Dict[str, List[UsageCard]] = {c: [] for c, _ids in CATALOG}
    order = {uid: i for _c, ids in CATALOG for i, uid in enumerate(ids)}
    for u in usages:
        cat = usage_category(u.id)
        title, desc = _(u.title_key), _(u.description_key)
        hay = " ".join((u.id, title, desc, _("ucat." + cat))).casefold()
        if needle and needle not in hay:
            continue
        st = u.status(ctx).state.value
        groups[cat].append(UsageCard(u.id, title, desc, cat, st, _("ustate." + st), status_badge(st, _("ustate." + st)),
                                     st == UsageState.CONFIGURED.value, requirements_text(u),
                                     compatibility(u, ctx.devices)))
    out = []
    for cat, _ids in CATALOG:
        cards = sorted(groups[cat], key=lambda c: order.get(c.id, 100))
        if cards:
            out.append((cat, _("ucat." + cat), cards))
    return out


# ================================================================ usage wizard
def prerequisites(u: Usage, ctx) -> List[CheckItem]:
    """Green/red prerequisite list of the wizard introduction."""
    items: List[CheckItem] = []
    if u.families and ctx.distro.family not in u.families:
        items.append(CheckItem("distro", _("prereq.distro"), False,
                               _("prereq.distro.no", distro=ctx.distro.pretty_name)))
    else:
        items.append(CheckItem("distro", _("prereq.distro"), True, ctx.distro.pretty_name))
    for dep in u.required_dependencies:
        ok = ctx.deps.present(dep)
        items.append(CheckItem("dep:" + dep, _("prereq.tool", tool=dep), ok,
                               "" if ok else _("prereq.tool.missing"), None if ok else "deps:" + dep,
                               "yubikey-linux deps install --usage " + u.id))
    if u.required_capabilities:
        devs = ctx.devices_with(u.required_capabilities)
        caps = " / ".join(cap_label(c) for c in u.required_capabilities)
        items.append(CheckItem("key", _("prereq.key", caps=caps), bool(devs),
                               ", ".join(device_name(d.vendor, d.model) for d in devs) or _("prereq.key.missing"),
                               None if devs else "plug"))
    return items


def usage_risk(u: Usage) -> str:
    """Category-level risk statement of a usage."""
    return _("risk." + usage_category(u.id))


def option_problem(spec: OptionSpec, value: Any, values: Dict[str, Any]) -> str:
    """Inline validation message of one option (empty when valid)."""
    if spec.kind == "bool":
        return ""
    if spec.required and spec.visible(values) and value in (None, "", []):
        return _("wizard.v.required")
    if value in (None, "", []):
        return ""
    try:
        coerce(spec, value)
    except YklError as exc:
        return _("wizard.v.invalid", error=exc.message if hasattr(exc, "message") else str(exc))
    return ""


def option_problems(specs: Sequence[OptionSpec], values: Dict[str, Any]) -> Dict[str, str]:
    """Problems of every visible option (``{name: message}``)."""
    out = {}
    for s in specs:
        msg = option_problem(s, values.get(s.name), values)
        if msg:
            out[s.name] = msg
    return out


@dataclass
class PlanReview:
    """Human-readable review of a :class:`~yubikey_linux.core.transaction.Plan`."""

    summary: str
    files: List[Tuple[str, str]]
    commands: List[str]
    manual_steps: List[str]
    warnings: List[str]
    root: bool
    interactive: bool
    empty: bool

    @classmethod
    def from_plan(cls, plan) -> "PlanReview":
        """Classify the changes: files (with diff preview) and commands."""
        files: List[Tuple[str, str]] = []
        commands: List[str] = []
        for c in plan.changes:
            path = getattr(c, "path", None)
            if path and not hasattr(c, "argv"):
                try:
                    pv = c.preview()
                except Exception:  # noqa: BLE001 - a preview must never break the review
                    pv = c.describe()
                files.append((str(path), pv))
            else:
                commands.append(c.describe() + (" " + _("record.root") if c.requires_root else ""))
        return cls(plan.summary, files, commands, list(plan.manual_steps), list(plan.warnings), plan.requires_root,
                   any(getattr(c, "interactive", False) for c in plan.changes), plan.empty)

    def execution_note(self) -> str:
        """How the plan will be applied."""
        if self.empty:
            return _("review.exec.empty")
        if self.root or self.interactive:
            return _("review.exec.terminal")
        return _("review.exec.inprocess")


def result_lines(results) -> List[Tuple[Badge, str]]:
    """Test results as (badge, text)."""
    out = []
    for r in results:
        st = "n/a" if r.skipped else "pass" if r.ok else "fail"
        out.append((status_badge(st, _("test." + ("skip" if r.skipped else "ok" if r.ok else "fail"))),
                    f"{r.name} {r.detail}".strip()))
    return out


# ================================================================ security check
SEVERITY_ORDER = [Severity.CRITICAL.value, Severity.HIGH.value, Severity.MEDIUM.value, Severity.LOW.value]


@dataclass
class FindingRow:
    """One finding as displayed."""

    title: str
    status: str
    status_badge: Badge
    severity: str
    severity_label: str
    evidence: str
    remediation: str
    usage: Optional[str]


@dataclass
class DomainGroup:
    """Findings of one domain."""

    key: str
    title: str
    score: Optional[int]
    color: str
    rows: List[FindingRow]
    failed: int


def audit_groups(report, failed_only: bool = False) -> List[DomainGroup]:
    """Findings grouped by domain, problems first, most severe first."""
    out = []
    status_rank = {"fail": 0, "warn": 1, "error": 2, "pass": 3, "n/a": 4}
    for d in report.domains():
        fs = [f for f in report.findings if f.domain == d.domain]
        if failed_only:
            fs = [f for f in fs if f.status in (Status.FAIL, Status.WARN)]
        fs.sort(key=lambda f: (status_rank.get(f.status.value, 9), SEVERITY_ORDER.index(f.severity.value)))
        rows = [FindingRow(finding_title(f), f.status.value, status_badge(f.status.value, _("astatus." + f.status.value)),
                           f.severity.value, _("severity." + f.severity.value), f.evidence, finding_fix(f), f.usage)
                for f in fs]
        if failed_only and not rows:
            continue
        out.append(DomainGroup(d.domain, _("domain." + d.domain), d.score, score_color(d.score), rows,
                               d.failed + d.warned))
    return out


class ScoreHistory:
    """Security scores of past checks (``~/.local/state/yubikey-linux/score-history.json``)."""

    LIMIT = 60

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def load(self) -> List[Dict[str, Any]]:
        """Entries ``{"time", "score", "grade"}``, oldest first."""
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        return [e for e in data if isinstance(e, dict) and "score" in e] if isinstance(data, list) else []

    def record(self, score: Optional[int], grade: str, now: Optional[str] = None) -> List[Dict[str, Any]]:
        """Append a score (same minute and same score = not duplicated); return the history."""
        if score is None:
            return self.load()
        now = now or time.strftime("%Y-%m-%dT%H:%M:%S")
        hist = self.load()
        if hist and hist[-1].get("score") == score and str(hist[-1].get("time", ""))[:16] == now[:16]:
            return hist
        hist.append({"time": now, "score": score, "grade": grade})
        hist = hist[-self.LIMIT:]
        from ..core.fsutil import atomic_write
        atomic_write(self.path, json.dumps(hist, indent=1) + "\n", 0o600)
        return hist

    @staticmethod
    def trend(hist: Sequence[Dict[str, Any]]) -> str:
        """Short trend text (``62 -> 71 (+9)``) or empty when less than two points."""
        if len(hist) < 2:
            return ""
        a, b = hist[0]["score"], hist[-1]["score"]
        return _("audit.trend", first=a, last=b, delta=f"{b - a:+d}", count=len(hist))


# ================================================================ history
@dataclass
class HistoryRow:
    """One journal entry as a sentence."""

    id: str
    when: str
    usage_id: str
    title: str
    sentence: str
    status: str
    badge: Badge
    changes: List[str]


def history_rows(entries: Sequence[Dict[str, Any]], usages: Dict[str, Usage]) -> List[HistoryRow]:
    """Journal entries, newest first, in plain language."""
    out = []
    for e in reversed(list(entries)):
        uid = e.get("usage", "?")
        u = usages.get(uid)
        title = _(u.title_key) if u else uid
        n = len(e.get("changes", []))
        if e.get("reverted"):
            st, label = "n/a", _("history.reverted", when=fmt_time(e["reverted"]))
        elif e.get("revert_errors"):
            st, label = "fail", _("history.revert_failed")
        else:
            st, label = "pass", _("history.active")
        sentence = ngettext("history.sentence", n, when=fmt_time(e.get("time", "")), usage=title)
        out.append(HistoryRow(e.get("id", ""), fmt_time(e.get("time", "")), uid, title, sentence, st,
                              status_badge(st, label), [describe_record(r) for r in e.get("changes", [])]))
    return out
