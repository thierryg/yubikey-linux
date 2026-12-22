"""Desktop environment and session detection."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Dict, Mapping, Optional

#: Canonical desktop names keyed by lower-case tokens found in
#: ``XDG_CURRENT_DESKTOP`` / ``DESKTOP_SESSION``.
_DESKTOPS = [
    ("gnome", "GNOME"), ("ubuntu", "GNOME"), ("unity", "Unity"), ("kde", "KDE Plasma"),
    ("plasma", "KDE Plasma"), ("xfce", "Xfce"), ("x-cinnamon", "Cinnamon"), ("cinnamon", "Cinnamon"),
    ("mate", "MATE"), ("lxqt", "LXQt"), ("lxde", "LXDE"), ("budgie", "Budgie"),
    ("pantheon", "Pantheon"), ("deepin", "Deepin"), ("sway", "Sway"), ("hyprland", "Hyprland"),
    ("i3", "i3"), ("cosmic", "COSMIC"),
]

#: Desktops whose panel shows StatusNotifier/XEmbed tray icons out of the box.
_NATIVE_TRAY = {"KDE Plasma", "Xfce", "Cinnamon", "MATE", "LXQt", "LXDE", "Budgie",
                "Deepin", "Unity", "COSMIC"}


@dataclass(frozen=True)
class DesktopInfo:
    """Current graphical session."""

    name: str
    session_type: str          # x11, wayland, tty or unknown
    has_display: bool

    @property
    def tray_supported(self) -> str:
        """``yes``, ``extension`` (GNOME needs the AppIndicator extension) or ``unknown``."""
        if self.name in _NATIVE_TRAY:
            return "yes"
        if self.name == "GNOME":
            return "extension"
        return "unknown"

    @property
    def tray_hint(self) -> str:
        """Advice shown when the tray icon may be invisible."""
        if self.tray_supported == "extension":
            return ("GNOME hides tray icons by default: enable the 'AppIndicator and "
                    "KStatusNotifierItem Support' extension (package gnome-shell-extension-appindicator).")
        return ""

    def to_dict(self) -> Dict[str, object]:
        """JSON representation."""
        return {"name": self.name, "session_type": self.session_type,
                "has_display": self.has_display, "tray_supported": self.tray_supported}


def detect_desktop(env: Optional[Mapping[str, str]] = None) -> DesktopInfo:
    """Detect the desktop from environment variables (``env`` defaults to ``os.environ``)."""
    env = os.environ if env is None else env
    raw = ":".join([env.get("XDG_CURRENT_DESKTOP", ""), env.get("XDG_SESSION_DESKTOP", ""),
                    env.get("DESKTOP_SESSION", "")]).lower()
    name = "unknown"
    tokens = [t for t in raw.replace("/", ":").split(":") if t]
    for token in tokens:
        for key, canonical in _DESKTOPS:
            if token == key or token.startswith(key):
                name = canonical
                break
        if name != "unknown":
            break
    session = env.get("XDG_SESSION_TYPE", "").lower()
    has_display = bool(env.get("DISPLAY") or env.get("WAYLAND_DISPLAY"))
    if not session:
        session = "wayland" if env.get("WAYLAND_DISPLAY") else "x11" if env.get("DISPLAY") else "tty"
    return DesktopInfo(name=name, session_type=session, has_display=has_display)
