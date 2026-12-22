"""Main window: left navigation sidebar, guided pages, contextual help panel, status bar.

Layout::

    +-----------+--------------------------------------+-------------+
    | sidebar   | page header (title, purpose, guide)   | help panel  |
    | (icon,    | page body                             | (F1 / "?")  |
    |  label,   |                                       |             |
    |  subtitle)|                                       |             |
    +-----------+--------------------------------------+-------------+
    | status bar: keys - usages - score - issues - last refresh       |
    +------------------------------------------------------------------+

The window holds the shared state (devices, health report, audit report,
journal entries) and refreshes it through the
:class:`~yubikey_linux.app.Application` facade; pages only render it. Root
operations go through :func:`~.wizard.run_in_terminal` (the CLI elevates with
sudo/pkexec), exactly like the command line.
"""

from __future__ import annotations

import sys
import time
from typing import Dict, List, Optional

from .. import APP_ID, APP_NAME, __version__
from ..core.events import DEVICES_REFRESHED
from ..core.fsutil import xdg_dir
from ..data import DATA_DIR
from ..i18n import _
from .navigation import PAGES, page_header, resolve_page, sidebar_pages
from .pagemodels import ScoreHistory, issue_count, readiness_items
from .pages import AuditPage, HelpPage, HistoryPage, InstalledPage, KeysPage, OverviewPage, SettingsPage, SystemPage
from .qt import QtCore, QtGui, QtWidgets, Signal, exec_, icon
from .widgets import HelpPanel, apply_style, qflag, theme_icon, tinted_pixmap, wrap_label
from .wizard import AdvancedSetupDialog, UsageWizard, run_in_terminal
from .wizards import AddKeyPage, AddUsagePage, NewDevicePage

PAGE_CLASSES = {"overview": OverviewPage, "add-key": AddKeyPage, "add-usage": AddUsagePage,
                "installed": InstalledPage, "keys": KeysPage, "audit": AuditPage, "system": SystemPage,
                "history": HistoryPage, "settings": SettingsPage, "help": HelpPage, "new-device": NewDevicePage}

#: Legacy mapping kept for callers of version 1 (page name -> sidebar row).
PAGES_INDEX = {p.id: i for i, p in enumerate(PAGES)}


SIDEBAR_WIDTH = 250


class SidebarItem(QtWidgets.QWidget):
    """Icon + label + subtitle of one navigation entry."""

    def __init__(self, page_id: str, ic: QtGui.QIcon) -> None:
        super().__init__()
        h = page_header(page_id)
        lay = QtWidgets.QHBoxLayout(self)
        lay.setContentsMargins(8, 6, 8, 6)
        self.icon = ic
        self.pic = pic = QtWidgets.QLabel()
        pic.setPixmap(ic.pixmap(24, 24))
        lay.addWidget(pic)
        txt = QtWidgets.QVBoxLayout()
        txt.setSpacing(0)
        self.title = QtWidgets.QLabel(f"<b>{h.title}</b>")
        self.title.setWordWrap(True)                 # long translations ("Vérification de sécurité")
        self.title.setFixedWidth(SIDEBAR_WIDTH - 72)
        self.sub = QtWidgets.QLabel(h.subtitle)
        self.sub.setWordWrap(True)
        self.sub.setFixedWidth(SIDEBAR_WIDTH - 72)
        self.sub.setStyleSheet("font-size: 8.5pt;")
        txt.addWidget(self.title)
        txt.addWidget(self.sub)
        lay.addLayout(txt, 1)
        self.setToolTip(h.purpose)

    def set_selected(self, on: bool) -> None:
        # the icon follows the text color so it stays visible on the selection highlight
        pal = self.palette()
        role = QtGui.QPalette.ColorRole.HighlightedText if hasattr(QtGui.QPalette, "ColorRole") \
            else QtGui.QPalette.HighlightedText
        self.pic.setPixmap(tinted_pixmap(self.icon, 24, pal.color(role)) if on else self.icon.pixmap(24, 24))
        color = "color: palette(highlighted-text);" if on else ""
        self.title.setStyleSheet(color)
        self.sub.setStyleSheet("font-size: 8.5pt;" + color)


class MainWindow(QtWidgets.QMainWindow):
    """Top-level window."""

    devices_changed = Signal()

    def __init__(self, app, advanced: bool = False, interactive: bool = True, auto_refresh: bool = True) -> None:
        super().__init__()
        self.app = app
        self.advanced = advanced or app.settings.advanced_mode
        self.interactive = interactive
        self.devices: list = []
        self.health = None
        self.report = None
        self.entries: List[dict] = []
        self.last_refresh: Optional[str] = None
        self._ctx = None
        self.score_history = ScoreHistory(xdg_dir("state") / APP_ID / "score-history.json")
        self.setWindowTitle(f"{APP_NAME} {__version__}")
        self.setWindowIcon(icon([APP_ID, "security-high", "dialog-password"], str(DATA_DIR / "yubikey-linux.svg")))
        self.resize(1280, 820)
        self.setMinimumSize(900, 600)
        qapp = QtWidgets.QApplication.instance()
        if qapp is not None:
            apply_style(qapp)

        central = QtWidgets.QWidget()
        root = QtWidgets.QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        self.sidebar = QtWidgets.QListWidget()
        self.sidebar.setObjectName("sidebar")
        self.sidebar.setFixedWidth(SIDEBAR_WIDTH)
        self.sidebar.setAccessibleName(_("nav.sidebar"))
        self.sidebar.setToolTip(_("nav.sidebar.tip"))
        root.addWidget(self.sidebar)
        self.split = QtWidgets.QSplitter(qflag("Orientation", "Horizontal"))
        self.stack = QtWidgets.QStackedWidget()
        self.split.addWidget(self.stack)
        self.help = HelpPanel()
        self.help.closed.connect(lambda: self.help_action.setChecked(False))
        self.split.addWidget(self.help)
        self.split.setStretchFactor(0, 4)
        self.split.setStretchFactor(1, 1)
        self.split.setSizes([960, 280])          # narrow help panel: the page keeps room for its cards
        root.addWidget(self.split, 1)
        self.setCentralWidget(central)

        tb = self.addToolBar(_("nav.toolbar"))
        tb.setMovable(False)
        tb.setToolButtonStyle(qflag("ToolButtonStyle", "ToolButtonTextBesideIcon"))
        a = tb.addAction(theme_icon(("view-refresh",), "history"), _("gui.refresh"))
        a.setToolTip(_("nav.refresh.tip"))
        a.setShortcut(QtGui.QKeySequence("F5"))
        a.triggered.connect(lambda: self.refresh_all(force=True))
        spacer = QtWidgets.QWidget()
        spacer.setSizePolicy(QtWidgets.QSizePolicy.Policy.Expanding if hasattr(QtWidgets.QSizePolicy, "Policy")
                             else QtWidgets.QSizePolicy.Expanding,
                             QtWidgets.QSizePolicy.Policy.Preferred if hasattr(QtWidgets.QSizePolicy, "Policy")
                             else QtWidgets.QSizePolicy.Preferred)
        tb.addWidget(spacer)
        self.help_action = tb.addAction(theme_icon(("help-contextual", "help-about"), "help"), _("help.button"))
        self.help_action.setCheckable(True)
        self.help_action.setChecked(True)
        self.help_action.setShortcut(QtGui.QKeySequence("F1"))
        self.help_action.setToolTip(_("help.toggle"))
        self.help_action.toggled.connect(self.help.setVisible)

        self.status_lbl = QtWidgets.QLabel()
        self.refresh_lbl = QtWidgets.QLabel()
        self.statusBar().addWidget(self.status_lbl, 1)
        self.statusBar().addPermanentWidget(self.refresh_lbl)

        self.pages: Dict[str, QtWidgets.QWidget] = {}
        self._items: Dict[str, SidebarItem] = {}
        for spec in PAGES:
            page = PAGE_CLASSES[spec.id](self)
            self.pages[spec.id] = page
            self.stack.addWidget(page)
            if spec.in_sidebar:
                it = QtWidgets.QListWidgetItem()
                it.setData(256, spec.id)
                w = SidebarItem(spec.id, theme_icon(spec.icons, spec.fallback))
                it.setSizeHint(QtCore.QSize(SIDEBAR_WIDTH - 14, max(50, w.sizeHint().height())))
                self.sidebar.addItem(it)
                self.sidebar.setItemWidget(it, w)
                self._items[spec.id] = w
        self.sidebar.currentItemChanged.connect(self._on_sidebar)
        for i, spec in enumerate(sidebar_pages()[:9], 1):
            sc = (QtWidgets.QShortcut if hasattr(QtWidgets, "QShortcut") else QtGui.QShortcut)(
                QtGui.QKeySequence(f"Alt+{i}"), self)
            sc.activated.connect(lambda pid=spec.id: self.go(pid))
        self.devices_changed.connect(lambda: self.refresh_devices())       # queued into the GUI thread
        app.bus.subscribe(DEVICES_REFRESHED, lambda e: self.devices_changed.emit())
        self.go("overview")
        if auto_refresh:
            app.monitor.start()
            QtCore.QTimer.singleShot(50, self.refresh_all)

    # ---- navigation ------------------------------------------------------
    def current_page_id(self) -> str:
        w = self.stack.currentWidget()
        return getattr(w, "page_id", "overview")

    def go(self, page_id: str) -> None:
        """Show ``page_id`` (aliases accepted)."""
        pid = resolve_page(page_id) or "overview"
        page = self.pages[pid]
        self.stack.setCurrentWidget(page)
        self.sidebar.blockSignals(True)
        for i in range(self.sidebar.count()):
            item = self.sidebar.item(i)
            sel = item.data(256) == pid
            if sel:
                self.sidebar.setCurrentRow(i)
            self._items[item.data(256)].set_selected(sel)
        if pid not in self._items:
            self.sidebar.clearSelection()
        self.sidebar.blockSignals(False)
        page.refresh()
        self.set_help_context(page.help_context())

    def _on_sidebar(self, cur, _prev) -> None:
        if cur is not None:
            self.go(cur.data(256))

    def set_help_context(self, context: str) -> None:
        self.help.set_context(context)

    # ---- shared state ------------------------------------------------------
    def usages_map(self):
        return {u.id: u for u in self.app.usages.all()}

    def ctx(self):
        if self._ctx is None:
            self._ctx = self.app.context(self.devices)
        return self._ctx

    def autostart_enabled(self) -> bool:
        from ..system.autostart import AutostartManager
        try:
            return AutostartManager().enabled()
        except OSError:
            return False

    def api_token_exists(self) -> bool:
        from ..api.server import token_path
        return token_path().exists()

    def refresh_devices(self, force: bool = False) -> None:
        include_all = self.pages["keys"].show_all.isChecked() if "keys" in self.pages else False
        self.devices = self.app.devices(probe=True, include_all=include_all, refresh=bool(force))
        self._ctx = None
        self._stamp()
        self.refresh_pages()

    def refresh_health(self) -> None:
        self.health = self.app.health()
        self._ctx = None
        self._stamp()
        self.refresh_pages()

    def refresh_audit(self) -> None:
        self.report = self.app.audit(devices=self.devices)
        self.score_history.record(self.report.score, self.report.grade)
        self._stamp()
        self.refresh_pages()

    def refresh_journal(self) -> None:
        self.entries = self.app.journal.load()
        self._ctx = None
        self.refresh_pages()

    def refresh_all(self, force: bool = False) -> None:
        QtWidgets.QApplication.setOverrideCursor(qflag("CursorShape", "WaitCursor"))
        try:
            include_all = self.pages["keys"].show_all.isChecked()
            self.devices = self.app.devices(probe=True, include_all=include_all, refresh=bool(force))
            self.health = self.app.health()
            self.entries = self.app.journal.load()
            self._ctx = None
            self.report = self.app.audit(devices=self.devices)
            self.score_history.record(self.report.score, self.report.grade)
            self._stamp()
            self.refresh_pages()
        finally:
            QtWidgets.QApplication.restoreOverrideCursor()

    def refresh_pages(self) -> None:
        """Re-render the visible page (others refresh when shown) and the status bar."""
        page = self.stack.currentWidget()
        if page is not None:
            page.refresh()
        self.update_status()

    def _stamp(self) -> None:
        self.last_refresh = time.strftime("%H:%M:%S")

    def update_status(self) -> None:
        keys = sum(1 for d in self.devices if d.is_security_device)
        active = len({e.get("usage") for e in self.entries if not e.get("reverted")})
        parts = [_("status.keys", count=keys), _("status.usages", count=active)]
        if self.report is not None:
            parts.append(_("status.score", score=self.report.score if self.report.score is not None else "-",
                           grade=self.report.grade))
        if self.health is not None:
            n = issue_count(readiness_items(self.health, self.autostart_enabled(), self.api_token_exists()))
            parts.append(_("status.issues", count=n) if n else _("status.ready"))
        self.status_lbl.setText("   \u00b7   ".join(parts))
        self.refresh_lbl.setText(_("status.refreshed", time=self.last_refresh) if self.last_refresh
                                 else _("status.refreshing"))

    # ---- actions ------------------------------------------------------------
    def run_action(self, action: str) -> None:
        """Run a "Fix" action through the existing elevation path (terminal + CLI)."""
        if action.startswith("page:"):
            self.go(action[5:])
            return
        if action == "plug":
            QtWidgets.QMessageBox.information(self, _("check.how"), _("prereq.key.how"))
            return
        cmds = {"deps": ["yubikey-linux", "deps", "install"],
                "udev": ["yubikey-linux", "udev", "install", "--yes"],
                "pcscd": ["sudo", "systemctl", "enable", "--now", "pcscd.socket"]}
        if action.startswith("deps:"):
            cmds[action] = cmds["deps"] + ["--dep", action[5:]]
        if action in cmds:
            run_in_terminal(cmds[action])
            self.app.dependencies(refresh=True)
            self.refresh_health()

    def open_usage_wizard(self, usage_id: str) -> None:
        wiz = UsageWizard(self.app, usage_id, self.advanced, self)
        exec_(wiz)
        self.refresh_journal()
        if wiz.open_history:
            self.go("history")

    def configure_queue(self, usage_ids: List[str]) -> None:
        """Run several usage wizards in sequence (from the add-key wizard)."""
        for uid in usage_ids:
            wiz = UsageWizard(self.app, uid, self.advanced, self)
            if not exec_(wiz):
                break
        self.refresh_journal()
        self.go("installed")

    def advanced_setup(self) -> None:
        AdvancedSetupDialog(self.app, self).run()
        self.refresh_journal()

    def closeEvent(self, ev):  # noqa: N802
        self.app.monitor.stop(1)
        super().closeEvent(ev)


#: Page names accepted by ``--page`` (current ids and version-1 aliases).
PAGES_ACCEPTED = sorted(set(PAGE_CLASSES) | set(__import__("yubikey_linux.gui.navigation",
                                                             fromlist=["ALIASES"]).ALIASES))


def run_gui(app, advanced: bool = False, page: Optional[str] = None) -> int:
    """Start the Qt event loop with the main window (``--advanced`` opens the guided setup)."""
    qapp = QtWidgets.QApplication.instance() or QtWidgets.QApplication(sys.argv[:1])
    qapp.setApplicationName(APP_ID)
    qapp.setDesktopFileName(APP_ID)
    win = MainWindow(app, advanced)
    win.show()
    target = resolve_page(page)
    if page and target is None:
        print(f"yubikey-linux: unknown page {page!r}; valid: {', '.join(PAGES_ACCEPTED)}", file=sys.stderr)
    if target:
        win.go(target)
    if advanced:
        QtCore.QTimer.singleShot(400, lambda: AdvancedSetupDialog(app, win).run())
    return exec_(qapp)
