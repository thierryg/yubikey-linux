"""System tray (StatusNotifier/XEmbed through Qt).

Menu: open the configurator, **advanced guided setup** (relaunches the GUI
with ``--advanced``), security dashboard, live device list, refresh, system
check, quit. Plug/unplug notifications come from the
:class:`~yubikey_linux.devices.inventory.DeviceMonitor` events. The GUI runs
as a separate process so the tray stays small and survives GUI crashes.
"""

from __future__ import annotations

import subprocess
import sys

from ..data import DATA_DIR
from .. import APP_ID, APP_NAME
from ..core.events import DEVICE_ADDED, DEVICE_REMOVED, DEVICES_REFRESHED
from ..i18n import _
from ..gui.qt import QtCore, QtWidgets, Signal, exec_, icon


def gui_command(*extra: str):
    """argv launching the GUI in a new process."""
    return [sys.executable, "-m", "yubikey_linux", "gui", *extra]


class Tray(QtCore.QObject):
    """Tray icon controller."""

    changed = Signal(str, str)

    def __init__(self, app) -> None:
        super().__init__()
        self.app = app
        self.icon = QtWidgets.QSystemTrayIcon(icon([APP_ID, "security-high", "dialog-password"], str(DATA_DIR / "yubikey-linux.svg")))
        self.menu = QtWidgets.QMenu()
        self.icon.setContextMenu(self.menu)
        self.icon.activated.connect(self._activated)
        self.changed.connect(self._on_change)
        for topic in (DEVICE_ADDED, DEVICE_REMOVED):
            app.bus.subscribe(topic, lambda e: self.changed.emit(e.topic, e.payload.get("model") or ""))
        app.bus.subscribe(DEVICES_REFRESHED, lambda e: self.changed.emit("", ""))
        self.rebuild()
        self.icon.show()
        app.monitor.start()

    def rebuild(self) -> None:
        """Rebuild the menu (device list included)."""
        m = self.menu
        m.clear()
        m.addAction(_("tray.open"), lambda: self.launch())
        m.addAction(_("tray.advanced"), lambda: self.launch("--advanced"))
        m.addAction(_("tray.dashboard"), lambda: self.launch("--page", "dashboard"))
        m.addSeparator()
        sub = m.addMenu(_("tray.devices"))
        devs = [d for d in self.app.devices(probe=False) if d.is_security_device]
        if not devs:
            a = sub.addAction(_("tray.no_device"))
            a.setEnabled(False)
        for d in devs:
            sub.addAction(f"{d.vendor} {d.model}" + (f" ({d.serial})" if d.serial else ""),
                          lambda: self.launch("--page", "devices"))
        m.addAction(_("tray.refresh"), self.rebuild)
        m.addAction(_("tray.health"), lambda: self.launch("--page", "health"))
        m.addSeparator()
        m.addAction(_("tray.quit"), QtWidgets.QApplication.quit)
        self.icon.setToolTip(f"{APP_NAME}\n" + _("tray.tooltip", count=len(devs)))

    def launch(self, *extra: str) -> None:
        """Start the GUI process (detached)."""
        subprocess.Popen(gui_command(*extra), start_new_session=True)

    def _activated(self, reason) -> None:
        trig = getattr(QtWidgets.QSystemTrayIcon.ActivationReason, "Trigger", None) \
            if hasattr(QtWidgets.QSystemTrayIcon, "ActivationReason") else QtWidgets.QSystemTrayIcon.Trigger
        if reason == trig:
            self.launch()

    def _on_change(self, topic: str, model: str) -> None:
        self.rebuild()
        if topic and self.app.settings.notifications:
            key = "tray.device_added" if topic == DEVICE_ADDED else "tray.device_removed"
            self.icon.showMessage(APP_NAME, _(key, model=model))


def run_tray(app) -> int:
    """Run the tray event loop."""
    qapp = QtWidgets.QApplication.instance() or QtWidgets.QApplication(sys.argv[:1])
    qapp.setQuitOnLastWindowClosed(False)
    if not QtWidgets.QSystemTrayIcon.isSystemTrayAvailable():
        print("yubikey-linux: no system tray available in this session", file=sys.stderr)
        hint = __import__("yubikey_linux.system.desktop", fromlist=["x"]).detect_desktop().tray_hint
        if hint:
            print("  " + hint, file=sys.stderr)
    qapp.setProperty("ykl_tray_alive", True)
    qapp._ykl_tray = Tray(app)          # keep a reference for the lifetime of the event loop
    return exec_(qapp)
