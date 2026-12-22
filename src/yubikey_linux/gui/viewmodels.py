"""Qt-independent view models (MVVM): everything the widgets display, computed in plain Python."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from ..core.capability import CapabilityState
from ..i18n import _
from ..usages.base import OptionSpec, Usage, UsageState

STATE_COLORS = {"pass": "#2e7d32", "warn": "#ef6c00", "fail": "#c62828", "n/a": "#757575", "error": "#6a1b9a",
                "configured": "#00838f", "ready": "#2e7d32", "missing_dependency": "#ef6c00",
                "no_device": "#ef6c00", "unsupported": "#757575"}


def score_color(score: Optional[int]) -> str:
    """Traffic-light color of a score."""
    if score is None:
        return "#757575"
    return "#2e7d32" if score >= 75 else "#ef6c00" if score >= 50 else "#c62828"


@dataclass
class DeviceRow:
    """One line of the devices table."""

    id: str
    bus: str
    vidpid: str
    vendor: str
    model: str
    category: str
    firmware: str
    serial: str
    capabilities: str
    warnings: List[str] = field(default_factory=list)


def device_rows(devices) -> List[DeviceRow]:
    """Rows for the devices table."""
    rows = []
    for d in devices:
        caps = [c.name for c in d.capabilities.items.values() if c.state is CapabilityState.AVAILABLE]
        warns = [f"{a['id']}: {a['title']}" for r in d.reports for a in r.properties.get("advisories", [])]
        warns += [f"[{r.provider}] {e}" for r in d.reports for e in r.errors]
        rows.append(DeviceRow(d.id, f"{d.usb.busnum:03d}:{d.usb.devnum:03d}" if d.usb else d.transport,
                              f"{d.usb.vid}:{d.usb.pid}" if d.usb else "-", d.vendor, d.model,
                              _("category." + d.category), d.firmware, d.serial, ", ".join(caps), warns))
    return rows


def device_details(d) -> str:
    """HTML details pane of a device."""
    esc = __import__("html").escape
    out = [f"<h3>{esc(d.vendor)} {esc(d.model)}</h3>",
           f"<p><b>{esc(_('category.' + d.category))}</b> &middot; id <code>{esc(d.id)}</code><br>"
           f"firmware {esc(d.firmware or '-')} &middot; serial {esc(d.serial or '-')} &middot; "
           f"identified by {esc(d.confidence)}</p>"]
    if d.usb:
        out.append(f"<p><code>{esc(d.usb.lsusb_line())}</code><br>interfaces: {esc(', '.join(d.usb.interface_kinds))}"
                   f" &middot; hidraw: {esc(', '.join(d.usb.hidraw) or '-')}</p>")
    out.append("<table cellspacing=4>")
    for c in d.capabilities.items.values():
        col = STATE_COLORS.get("pass" if c.state is CapabilityState.AVAILABLE else
                               "warn" if c.state in (CapabilityState.UNAVAILABLE, CapabilityState.REQUIRES_FIRMWARE)
                               else "n/a")
        out.append(f"<tr><td>{esc(c.name)}</td><td style='color:{col}'><b>{esc(_('capstate.' + c.state.value))}"
                   f"</b></td><td>{esc(c.detail)}</td></tr>")
    out.append("</table>")
    if d.objects:
        out.append("<h4>Objects</h4><ul>" + "".join(
            "<li>" + esc(", ".join(f"{k}={v}" for k, v in o.items() if v)) + "</li>" for o in d.objects) + "</ul>")
    return "".join(out)


@dataclass
class UsageRow:
    """One line of the usages list."""

    id: str
    title: str
    description: str
    group: str
    state: str
    state_label: str
    detail: str


def usage_rows(usages: List[Usage], ctx) -> List[UsageRow]:
    """Rows for the usages list, with their current state."""
    rows = []
    for u in usages:
        st = u.status(ctx)
        detail = ", ".join(st.missing) if st.missing else "; ".join(st.details)
        rows.append(UsageRow(u.id, _(u.title_key), _(u.description_key), u.group, st.state.value,
                             _("ustate." + st.state.value), detail))
    return rows


class WizardModel:
    """Option state of a wizard; computes visible options as values change."""

    def __init__(self, usage: Usage, ctx, advanced: bool) -> None:
        self.usage, self.ctx, self.advanced = usage, ctx, advanced
        self.specs: List[OptionSpec] = usage.options(ctx)
        self.values: Dict[str, Any] = {s.name: s.default for s in self.specs}

    def visible(self) -> List[OptionSpec]:
        """Options to display now."""
        return [s for s in self.specs if (self.advanced or not s.advanced) and s.visible(self.values)]

    def set(self, name: str, value: Any) -> None:
        """Update one value."""
        self.values[name] = value

    def raw(self) -> Dict[str, Any]:
        """Values in the CLI/API raw format (lists joined by commas, ``None`` dropped)."""
        return {k: (",".join(v) if isinstance(v, list) else v) for k, v in self.values.items() if v is not None}

    def cli_args(self) -> List[str]:
        """``-o key=value`` arguments reproducing the choices (secrets excluded)."""
        secret = {s.name for s in self.specs if s.kind == "secret"}
        # defaults in the raw format too, so a list default (["sudo"]) matches its joined value ("sudo")
        defaults = {s.name: (",".join(s.default) if isinstance(s.default, list) else s.default) for s in self.specs}
        out: List[str] = []
        for k, v in self.raw().items():
            if k in secret or v == "" or v == defaults.get(k):
                continue
            out += ["-o", f"{k}={'yes' if v is True else 'no' if v is False else v}"]
        return out


@dataclass
class DashboardModel:
    """Dashboard content derived from an :class:`~yubikey_linux.audit.model.AuditReport`."""

    score: Optional[int]
    grade: str
    domains: List[Dict[str, Any]]
    top: List[Dict[str, Any]]

    @classmethod
    def from_report(cls, rep, top: int = 10) -> "DashboardModel":
        doms = [{"key": d.domain, "title": _("domain." + d.domain), "score": d.score, "pass": d.passed,
                 "warn": d.warned, "fail": d.failed, "color": score_color(d.score)} for d in rep.domains()]
        bad = [{"title": f.title, "severity": f.severity.value, "status": f.status.value, "evidence": f.evidence,
                "remediation": f.remediation, "usage": f.usage, "color": STATE_COLORS[f.status.value]}
               for f in rep.failed()[:top]]
        return cls(rep.score, rep.grade, doms, bad)


def usage_state_is_actionable(state: str) -> bool:
    """``True`` when the configure button should be enabled."""
    return state in (UsageState.READY.value, UsageState.CONFIGURED.value, UsageState.NO_DEVICE.value,
                     UsageState.MISSING_DEPENDENCY.value)
