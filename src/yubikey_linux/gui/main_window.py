"""Main window: dashboard, devices (live), usages, system check, journal, settings."""

from __future__ import annotations

import sys
from typing import Optional

from ..data import DATA_DIR
from .. import APP_ID, APP_NAME, __version__
from ..core.events import DEVICES_REFRESHED
from ..i18n import LANGUAGES, _
from .qt import QtCore, QtGui, QtWidgets, Signal, exec_, icon
from .viewmodels import (STATE_COLORS, DashboardModel, device_details, device_rows, score_color, usage_rows,
                         usage_state_is_actionable)
from .wizard import AdvancedSetupDialog, UsageWizard, run_in_terminal


def _table(headers):
    t = QtWidgets.QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.horizontalHeader().setStretchLastSection(True)
    sel = QtWidgets.QAbstractItemView
    t.setSelectionBehavior(sel.SelectionBehavior.SelectRows if hasattr(sel, "SelectionBehavior") else sel.SelectRows)
    t.setEditTriggers(sel.EditTrigger.NoEditTriggers if hasattr(sel, "EditTrigger") else sel.NoEditTriggers)
    t.verticalHeader().setVisible(False)
    return t


def _fill(table, rows, colors=None):
    table.setRowCount(len(rows))
    for r, row in enumerate(rows):
        for c, val in enumerate(row):
            it = QtWidgets.QTableWidgetItem("" if val is None else str(val))
            if colors and colors[r] and c == colors[r][0]:
                it.setForeground(QtGui.QBrush(QtGui.QColor(colors[r][1])))
            table.setItem(r, c, it)
    table.resizeColumnsToContents()


class MainWindow(QtWidgets.QMainWindow):
    """Top-level window."""

    devices_changed = Signal()

    def __init__(self, app, advanced: bool = False) -> None:
        super().__init__()
        self.app = app
        self.advanced = advanced or app.settings.advanced_mode
        self.setWindowTitle(f"{APP_NAME} {__version__}")
        self.setWindowIcon(icon([APP_ID, "security-high", "dialog-password"], str(DATA_DIR / "yubikey-linux.svg")))
        self.resize(1180, 760)
        self.tabs = QtWidgets.QTabWidget()
        self.setCentralWidget(self.tabs)
        self.devices = []
        self._build_dashboard()
        self._build_devices()
        self._build_usages()
        self._build_health()
        self._build_journal()
        self._build_settings()
        self.devices_changed.connect(self.refresh_devices)          # queued into the GUI thread
        app.bus.subscribe(DEVICES_REFRESHED, lambda e: self.devices_changed.emit())
        app.monitor.start()
        QtCore.QTimer.singleShot(50, self.refresh_all)

    # ---- dashboard -------------------------------------------------------
    def _build_dashboard(self):
        w = QtWidgets.QWidget()
        lay = QtWidgets.QVBoxLayout(w)
        top = QtWidgets.QHBoxLayout()
        self.score_lbl = QtWidgets.QLabel()
        self.score_lbl.setMinimumWidth(220)
        top.addWidget(self.score_lbl)
        self.domains_tbl = _table([_("col.domain"), _("col.score"), "pass", "warn", "fail"])
        top.addWidget(self.domains_tbl, 1)
        lay.addLayout(top)
        btns = QtWidgets.QHBoxLayout()
        b = QtWidgets.QPushButton(_("gui.run_audit"))
        b.clicked.connect(self.refresh_dashboard)
        btns.addWidget(b)
        b2 = QtWidgets.QPushButton(_("tray.advanced"))
        b2.clicked.connect(lambda: AdvancedSetupDialog(self.app, self).run())
        btns.addWidget(b2)
        btns.addStretch(1)
        lay.addLayout(btns)
        self.findings_tbl = _table([_("col.state"), _("col.severity"), _("col.check"), _("col.detail"), _("col.fix")])
        self.findings_tbl.cellDoubleClicked.connect(self._fix_finding)
        lay.addWidget(self.findings_tbl, 1)
        self.tabs.addTab(w, _("gui.tab.dashboard"))

    def refresh_dashboard(self):
        rep = self.app.audit(devices=self.devices)
        self._report = rep
        dm = DashboardModel.from_report(rep, top=100)
        col = score_color(dm.score)
        self.score_lbl.setText(f"<div style='font-size:42pt;color:{col}'><b>{dm.score if dm.score is not None else '-'}"
                               f"</b></div><div style='font-size:14pt'>{_('gui.grade', grade=dm.grade)}</div>"
                               f"<div>{_('gui.score')}</div>")
        _fill(self.domains_tbl, [[d["title"], f"{d['score']}%" if d["score"] is not None else "-", d["pass"],
                                  d["warn"], d["fail"]] for d in dm.domains],
              [(1, d["color"]) for d in dm.domains])
        fs = rep.failed() + [f for f in rep.findings if f.status.value not in ("fail", "warn")]
        _fill(self.findings_tbl, [[f.status.value, f.severity.value, f.title, f.evidence,
                                   (f.remediation + (f"  ->  {f.usage}" if f.usage else ""))
                                   if f.status.value in ("fail", "warn") else ""] for f in fs],
              [(0, STATE_COLORS[f.status.value]) for f in fs])
        self._findings = fs

    def _fix_finding(self, row, _col):
        f = self._findings[row]
        if f.usage and f.status.value in ("fail", "warn"):
            exec_(UsageWizard(self.app, f.usage, self.advanced, self))
            self.refresh_all()

    # ---- devices ---------------------------------------------------------
    def _build_devices(self):
        w = QtWidgets.QWidget()
        lay = QtWidgets.QHBoxLayout(w)
        left = QtWidgets.QVBoxLayout()
        bar = QtWidgets.QHBoxLayout()
        self.show_all = QtWidgets.QCheckBox("lsusb (all USB devices)")
        self.show_all.toggled.connect(self.refresh_devices)
        bar.addWidget(self.show_all)
        rb = QtWidgets.QPushButton(_("gui.refresh"))
        rb.clicked.connect(lambda: self.refresh_devices(force=True))
        bar.addWidget(rb)
        bar.addStretch(1)
        left.addLayout(bar)
        self.dev_tbl = _table([_("col.bus"), "ID", _("col.vendor"), _("col.model"), _("col.category"),
                               _("col.firmware"), _("col.serial"), _("col.capabilities")])
        self.dev_tbl.itemSelectionChanged.connect(self._show_device)
        left.addWidget(self.dev_tbl)
        self.dev_empty = QtWidgets.QLabel(_("gui.no_device"))
        left.addWidget(self.dev_empty)
        lay.addLayout(left, 3)
        self.dev_detail = QtWidgets.QTextBrowser()
        lay.addWidget(self.dev_detail, 2)
        self.tabs.addTab(w, _("gui.tab.devices"))

    def refresh_devices(self, force: bool = False):
        self.devices = self.app.devices(probe=True, include_all=self.show_all.isChecked(), refresh=bool(force))
        rows = device_rows(self.devices)
        _fill(self.dev_tbl, [[r.bus, r.vidpid, r.vendor, r.model, r.category, r.firmware, r.serial, r.capabilities]
                             for r in rows], [(3, "#c62828") if r.warnings else None for r in rows])
        self.dev_empty.setVisible(not [d for d in self.devices if d.is_security_device])

    def _show_device(self):
        rows = self.dev_tbl.selectionModel().selectedRows()
        if rows:
            d = self.devices[rows[0].row()]
            self.dev_detail.setHtml(device_details(d))

    # ---- usages ----------------------------------------------------------
    def _build_usages(self):
        w = QtWidgets.QWidget()
        lay = QtWidgets.QVBoxLayout(w)
        self.use_tbl = _table(["ID", _("col.usage"), _("col.state"), _("col.detail")])
        self.use_tbl.cellDoubleClicked.connect(lambda r, c: self._configure(r))
        self.use_tbl.itemSelectionChanged.connect(self._show_usage)
        lay.addWidget(self.use_tbl, 3)
        self.use_desc = QtWidgets.QLabel()
        self.use_desc.setWordWrap(True)
        lay.addWidget(self.use_desc)
        bar = QtWidgets.QHBoxLayout()
        for label, slot in ((_("gui.configure"), lambda: self._configure(self._sel_usage())),
                            (_("gui.test"), self._test_usage), (_("gui.revert"), self._revert_usage)):
            b = QtWidgets.QPushButton(label)
            b.clicked.connect(slot)
            bar.addWidget(b)
        bar.addStretch(1)
        lay.addLayout(bar)
        self.tabs.addTab(w, _("gui.tab.usages"))

    def refresh_usages(self):
        self._usage_rows = usage_rows(self.app.usages.all(), self.app.context(self.devices))
        _fill(self.use_tbl, [[r.id, r.title, r.state_label, r.detail] for r in self._usage_rows],
              [(2, STATE_COLORS.get(r.state, "#000")) for r in self._usage_rows])

    def _sel_usage(self) -> int:
        rows = self.use_tbl.selectionModel().selectedRows()
        return rows[0].row() if rows else -1

    def _show_usage(self):
        i = self._sel_usage()
        if i >= 0:
            self.use_desc.setText(self._usage_rows[i].description)

    def _configure(self, row: int):
        if row < 0 or not usage_state_is_actionable(self._usage_rows[row].state):
            return
        exec_(UsageWizard(self.app, self._usage_rows[row].id, self.advanced, self))
        self.refresh_all()

    def _test_usage(self):
        i = self._sel_usage()
        if i < 0:
            return
        res = self.app.test(self._usage_rows[i].id, {})
        QtWidgets.QMessageBox.information(self, _("gui.test"), "\n".join(
            f"[{'skip' if r.skipped else 'ok' if r.ok else 'FAIL'}] {r.name}  {r.detail}" for r in res) or "-")

    def _revert_usage(self):
        i = self._sel_usage()
        if i < 0:
            return
        uid = self._usage_rows[i].id
        yes = QtWidgets.QMessageBox.question(self, _("gui.revert"), _("usage.confirm_revert", id=uid))
        if yes == (QtWidgets.QMessageBox.StandardButton.Yes if hasattr(QtWidgets.QMessageBox, "StandardButton")
                   else QtWidgets.QMessageBox.Yes):
            run_in_terminal(["yubikey-linux", "usage", "revert", uid, "--yes"])
            self.refresh_all()

    # ---- health ----------------------------------------------------------
    def _build_health(self):
        w = QtWidgets.QWidget()
        lay = QtWidgets.QVBoxLayout(w)
        self.health_lbl = QtWidgets.QLabel()
        self.health_lbl.setWordWrap(True)
        lay.addWidget(self.health_lbl)
        self.deps_tbl = _table([_("col.dependency"), _("col.state"), _("col.group"), _("col.detail")])
        lay.addWidget(self.deps_tbl)
        bar = QtWidgets.QHBoxLayout()
        b1 = QtWidgets.QPushButton(_("gui.install_missing"))
        b1.clicked.connect(lambda: (run_in_terminal(["yubikey-linux", "deps", "install"]), self.refresh_health()))
        b2 = QtWidgets.QPushButton(_("gui.install_udev"))
        b2.clicked.connect(lambda: (run_in_terminal(["yubikey-linux", "udev", "install", "--yes"]), self.refresh_health()))
        bar.addWidget(b1)
        bar.addWidget(b2)
        bar.addStretch(1)
        lay.addLayout(bar)
        self.tabs.addTab(w, _("gui.tab.health"))

    def refresh_health(self):
        h = self.app.health()
        txt = (f"<b>{h.distro.pretty_name}</b> ({h.distro.family}) &middot; {h.desktop.name} "
               f"({h.desktop.session_type}) &middot; udev: {'OK' if h.udev.ok else 'missing'}")
        if h.desktop.tray_hint:
            txt += f"<br><span style='color:#ef6c00'>{h.desktop.tray_hint}</span>"
        if h.issues:
            txt += "<ul>" + "".join(f"<li style='color:#c62828'>{i}</li>" for i in h.issues) + "</ul>"
        self.health_lbl.setText(txt)
        _fill(self.deps_tbl, [[s.dependency.id, _("state.present") if s.present else _("state.missing"),
                               s.dependency.group, s.location or s.dependency.description] for s in h.deps.statuses],
              [(1, "#2e7d32" if s.present else "#c62828" if s.dependency.required else "#ef6c00")
               for s in h.deps.statuses])

    # ---- journal ---------------------------------------------------------
    def _build_journal(self):
        self.jour_tbl = _table(["ID", _("col.usage"), _("col.time"), _("col.summary"), _("col.state")])
        self.tabs.addTab(self.jour_tbl, _("gui.tab.journal"))

    def refresh_journal(self):
        es = self.app.journal.load()
        _fill(self.jour_tbl, [[e["id"], e["usage"], e["time"], e.get("summary", ""),
                               "reverted" if e.get("reverted") else "active"] for e in reversed(es)])

    # ---- settings --------------------------------------------------------
    def _build_settings(self):
        from ..system.autostart import AutostartManager
        s = self.app.settings
        w = QtWidgets.QWidget()
        form = QtWidgets.QFormLayout(w)
        self.lang = QtWidgets.QComboBox()
        self.lang.addItem("(system)", "")
        for code, name in LANGUAGES.items():
            self.lang.addItem(f"{name} ({code})", code)
        self.lang.setCurrentIndex(max(0, self.lang.findData(s.language)))
        form.addRow(_("gui.language"), self.lang)
        self.autostart = QtWidgets.QCheckBox()
        self.autostart.setChecked(AutostartManager().enabled())
        form.addRow(_("gui.autostart"), self.autostart)
        self.adv = QtWidgets.QCheckBox()
        self.adv.setChecked(s.advanced_mode)
        form.addRow(_("gui.advanced_mode"), self.adv)
        self.notif = QtWidgets.QCheckBox()
        self.notif.setChecked(s.notifications)
        form.addRow(_("gui.notifications"), self.notif)
        self.interval = QtWidgets.QDoubleSpinBox()
        self.interval.setRange(0.5, 60)
        self.interval.setValue(s.refresh_interval)
        form.addRow(_("gui.refresh_interval"), self.interval)
        save = QtWidgets.QPushButton(_("gui.save"))
        save.clicked.connect(self._save_settings)
        form.addRow("", save)
        self.tabs.addTab(w, _("gui.tab.settings"))

    def _save_settings(self):
        from ..system.autostart import AutostartManager
        s = self.app.settings
        s.language = self.lang.currentData() or ""
        self.app.translator.set_language(s.language or None)
        s.advanced_mode = self.adv.isChecked()
        s.notifications = self.notif.isChecked()
        s.refresh_interval = float(self.interval.value())
        m = AutostartManager()
        m.enable() if self.autostart.isChecked() else m.disable()
        s.autostart_tray = self.autostart.isChecked()
        self.app.save_settings()
        self.app.monitor.interval = s.refresh_interval
        QtWidgets.QMessageBox.information(self, _("gui.save"), _("gui.saved"))

    # ---- global ----------------------------------------------------------
    def refresh_all(self):
        self.refresh_devices()
        self.refresh_dashboard()
        self.refresh_usages()
        self.refresh_health()
        self.refresh_journal()

    def closeEvent(self, ev):  # noqa: N802
        self.app.monitor.stop(1)
        super().closeEvent(ev)


PAGES = {"dashboard": 0, "devices": 1, "usages": 2, "health": 3, "journal": 4, "settings": 5}


def run_gui(app, advanced: bool = False, page: Optional[str] = None) -> int:
    """Start the Qt event loop with the main window (``--advanced`` opens the guided setup)."""
    qapp = QtWidgets.QApplication.instance() or QtWidgets.QApplication(sys.argv[:1])
    qapp.setApplicationName(APP_ID)
    qapp.setDesktopFileName(APP_ID)
    win = MainWindow(app, advanced)
    win.show()
    if page in PAGES:
        win.tabs.setCurrentIndex(PAGES[page])
    if advanced:
        QtCore.QTimer.singleShot(400, lambda: AdvancedSetupDialog(app, win).run())
    return exec_(qapp)
