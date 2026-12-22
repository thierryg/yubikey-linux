"""Pages of the main window (presentation only; content comes from :mod:`.pagemodels`).

Every page has a :class:`~.widgets.PageHeaderWidget` (title, purpose,
numbered mini-guide), a body, a ``refresh()`` that re-reads the data the
window holds, and a ``help_context()`` for the help panel. Pages never call
system commands themselves: actions go through the window
(``win.run_action``, ``win.open_usage_wizard``, ``win.go``), which uses the
:class:`~yubikey_linux.app.Application` facade and the existing elevation path.
"""

from __future__ import annotations

import html
from typing import Dict, List, Optional

from .. import APP_NAME, __version__
from ..i18n import LANGUAGES, _, ngettext
from .helpcontent import faq_html, getting_started_html, glossary_html
from .navigation import page_spec
from .pagemodels import (CATEGORIES, OverviewModel, device_name, ScoreHistory, audit_groups, capability_explanations,
                         configured_items, display_path, history_rows, key_cards, readiness_items, status_badge, usage_risk)
from .qt import QtCore, QtGui, QtWidgets, exec_
from .viewmodels import device_details, score_color
from .widgets import (BadgeLabel, BadgeRow, Card, CheckList, CtaCard, EmptyState, FlowLayout, PageHeaderWidget,
                      ResponsiveGrid, button, clear_layout, mono_font, qflag, scroll, size_policy, theme_icon, wrap_label)


def _esc(s) -> str:
    return html.escape("" if s is None else str(s))


def _header_mode(name: str):
    hv = QtWidgets.QHeaderView
    return getattr(hv.ResizeMode, name) if hasattr(hv, "ResizeMode") else getattr(hv, name)


def _tree(headers: List[str]) -> QtWidgets.QTreeWidget:
    t = QtWidgets.QTreeWidget()
    t.setHeaderLabels(headers)
    t.setAlternatingRowColors(True)
    t.setUniformRowHeights(False)
    t.setWordWrap(True)
    t.header().setStretchLastSection(True)
    return t


def _color_item(item: QtWidgets.QTreeWidgetItem, col: int, color: str) -> None:
    item.setForeground(col, QtGui.QBrush(QtGui.QColor(color)))
    f = item.font(col)
    f.setBold(True)
    item.setFont(col, f)


class Page(QtWidgets.QWidget):
    """Base page: header + body."""

    page_id = ""
    scrollable = True

    def __init__(self, win) -> None:
        super().__init__()
        self.win = win
        self.app = win.app
        outer = QtWidgets.QVBoxLayout(self)
        outer.setContentsMargins(18, 14, 18, 10)
        content = QtWidgets.QWidget()
        self.body = QtWidgets.QVBoxLayout(content)
        self.body.setContentsMargins(0, 0, 6, 0)
        self.body.setSpacing(12)
        self.header = PageHeaderWidget(self.page_id)
        self.body.addWidget(self.header)
        self.build()
        outer.addWidget(scroll(content) if self.scrollable else content)

    def build(self) -> None:
        """Create the widgets."""

    def refresh(self) -> None:
        """Re-read the window state."""

    def help_context(self) -> str:
        """Help context shown in the help panel."""
        return self.page_id

    def icon(self) -> QtGui.QIcon:
        spec = page_spec(self.page_id)
        return theme_icon(spec.icons, spec.fallback)


# ================================================================ overview
class OverviewPage(Page):
    """Start page: what is installed, readiness, score, calls to action."""

    page_id = "overview"

    def build(self) -> None:
        # 4 cards in a row when there is room, 2x2 otherwise (titles stay on at most two lines)
        self.cta_grid = ResponsiveGrid(min_column=215, max_columns=4, allowed=(4, 2, 1), align_top=False)
        self.cta_key = CtaCard(_("overview.cta.key"), _("overview.cta.key.text"), _("overview.cta.key.action"),
                               theme_icon((), "add-key"))
        self.cta_key.clicked.connect(lambda: self.win.go("add-key"))
        self.cta_usage = CtaCard(_("overview.cta.usage"), _("overview.cta.usage.text"),
                                 _("overview.cta.usage.action"), theme_icon((), "add-usage"))
        self.cta_usage.clicked.connect(lambda: self.win.go("add-usage"))
        self.cta_audit = CtaCard(_("overview.cta.audit"), _("overview.cta.audit.text"),
                                 _("overview.cta.audit.action"), theme_icon((), "audit"))
        self.cta_audit.clicked.connect(lambda: (self.win.go("audit"), self.win.refresh_audit()))
        self.cta_fix = CtaCard(_("overview.cta.fix", count=0), _("overview.cta.fix.text"),
                               _("overview.cta.fix.action"), theme_icon((), "system"))
        self.cta_fix.clicked.connect(self._fix_issues)
        self.cta_grid.set_widgets([self.cta_key, self.cta_usage, self.cta_audit, self.cta_fix])
        self.body.addWidget(self.cta_grid)

        grid = QtWidgets.QGridLayout()
        grid.setSpacing(12)
        grid.setColumnStretch(0, 3)
        grid.setColumnStretch(1, 2)
        self.keys_card = Card(_("overview.keys"))
        self.keys_box = QtWidgets.QVBoxLayout()
        self.keys_card.body.addLayout(self.keys_box)
        row = QtWidgets.QHBoxLayout()
        row.addWidget(button(_("overview.keys.manage"), _("overview.keys.manage.tip"), lambda: self.win.go("keys")))
        row.addWidget(button(_("overview.keys.add"), _("overview.cta.key.text"), lambda: self.win.go("add-key")))
        row.addStretch(1)
        self.keys_card.body.addLayout(row)
        grid.addWidget(self.keys_card, 0, 0, qflag("AlignmentFlag", "AlignTop"))

        self.score_card = Card(_("overview.score"))
        self.score_lbl = wrap_label("", rich=True)
        self.score_card.body.addWidget(self.score_lbl)
        self.actions_box = QtWidgets.QVBoxLayout()
        self.score_card.body.addLayout(self.actions_box)
        self.score_card.body.addWidget(button(_("overview.score.open"), _("overview.cta.audit.text"),
                                              lambda: self.win.go("audit")), 0, qflag("AlignmentFlag", "AlignLeft"))
        grid.addWidget(self.score_card, 0, 1, qflag("AlignmentFlag", "AlignTop"))

        self.usages_card = Card(_("overview.usages"))
        self.usages_box = QtWidgets.QVBoxLayout()
        self.usages_card.body.addLayout(self.usages_box)
        row = QtWidgets.QHBoxLayout()
        row.addWidget(button(_("overview.usages.manage"), _("overview.usages.manage.tip"),
                             lambda: self.win.go("installed")))
        row.addWidget(button(_("overview.cta.usage"), _("overview.cta.usage.text"), lambda: self.win.go("add-usage")))
        row.addStretch(1)
        self.usages_card.body.addLayout(row)
        grid.addWidget(self.usages_card, 1, 0, qflag("AlignmentFlag", "AlignTop"))

        self.ready_card = Card(_("overview.ready"))
        self.ready = CheckList(show_commands=False)
        self.ready.fix_requested.connect(self.win.run_action)
        self.ready_card.body.addWidget(self.ready)
        self.ready_card.body.addWidget(button(_("overview.ready.open"), _("overview.ready.open.tip"),
                                              lambda: self.win.go("system")), 0, qflag("AlignmentFlag", "AlignLeft"))
        grid.addWidget(self.ready_card, 1, 1, qflag("AlignmentFlag", "AlignTop"))
        for c in (self.keys_card, self.score_card, self.usages_card, self.ready_card):
            c.setSizePolicy(size_policy("Preferred", "Maximum"))
        self.body.addLayout(grid)
        self.body.addStretch(1)

    def _fix_issues(self) -> None:
        m = self.model
        if m and any(not i.ok and not i.optional for i in m.readiness):
            self.win.go("system")
        else:
            self.win.go("audit")

    model: Optional[OverviewModel] = None

    def refresh(self) -> None:
        w = self.win
        m = OverviewModel.build(w.devices, w.usages_map(), w.entries, w.health, w.report, w.ctx(),
                                w.autostart_enabled(), w.api_token_exists())
        self.model = m
        clear_layout(self.keys_box)
        if not m.keys:
            self.keys_box.addWidget(EmptyState(_("overview.keys.empty"), _("overview.keys.empty.hint")))
        for k in m.keys:
            self.keys_box.addWidget(wrap_label(f"<b>{_esc(k.title)}</b><br><span>{_esc(k.subtitle)}</span>",
                                               rich=True, selectable=True))
            self.keys_box.addWidget(BadgeRow(k.badges))
            for wtxt in k.warnings:
                lbl = wrap_label("\u26a0 " + wtxt)
                lbl.setStyleSheet("color:#c62828;")
                self.keys_box.addWidget(lbl)
            if not k.recognized:
                self.keys_box.addWidget(button(_("keys.unknown.add"), _("keys.unknown.tip"),
                                               lambda: self.win.go("new-device")), 0,
                                        qflag("AlignmentFlag", "AlignLeft"))
        clear_layout(self.usages_box)
        if not m.configured:
            self.usages_box.addWidget(EmptyState(_("overview.usages.empty"), _("overview.usages.empty.hint")))
        for it in m.configured[:8]:
            line = QtWidgets.QHBoxLayout()
            line.addWidget(BadgeLabel(status_badge("fail" if it.revert_failed else "configured",
                                                   _("installed.state.failed") if it.revert_failed
                                                   else _("installed.state.active"))), 0,
                           qflag("AlignmentFlag", "AlignTop"))
            line.addWidget(wrap_label(f"<b>{_esc(it.title)}</b> &middot; {_esc(it.date)}<br>"
                                      f"{_esc(_('installed.key', keys=it.devices))}<br>"
                                      f"<small>{_esc(_('installed.test_hint'))} <code>{_esc(it.test_cmd)}</code>"
                                      f"</small>", rich=True, selectable=True), 1)
            self.usages_box.addLayout(line)
        if len(m.configured) > 8:
            self.usages_box.addWidget(wrap_label(_("overview.usages.more", count=len(m.configured) - 8)))
        self.ready.set_items(m.readiness)
        if m.score is None:
            self.score_lbl.setText(_esc(_("overview.score.pending")))
        else:
            self.score_lbl.setText(f"<span style='font-size:30pt;font-weight:700;color:{m.score_color}'>{m.score}"
                                   f"</span><span style='font-size:14pt'> / 100</span>&nbsp;&nbsp;"
                                   f"<b>{_esc(_('gui.grade', grade=m.grade))}</b>")
        clear_layout(self.actions_box)
        if m.actions:
            self.actions_box.addWidget(wrap_label(f"<b>{_esc(_('overview.actions'))}</b>", rich=True))
        elif m.score is not None:
            self.actions_box.addWidget(wrap_label(_("overview.actions.none")))
        for i, a in enumerate(m.actions, 1):
            row = QtWidgets.QHBoxLayout()
            row.addWidget(wrap_label(f"{i}. <b>{_esc(a.title)}</b> ({_esc(_('severity.' + a.severity))})"
                                     f"<br><small>{_esc(a.detail)}</small>", rich=True), 1)
            if a.usage:
                row.addWidget(button(_("audit.fix"), _("audit.fix.tip"),
                                     lambda u=a.usage: self.win.open_usage_wizard(u)), 0,
                              qflag("AlignmentFlag", "AlignTop"))
            self.actions_box.addLayout(row)
        n = m.issues
        self.cta_fix.title.setText(_("overview.cta.fix", count=n) if n else _("overview.cta.nofix"))
        self.cta_fix.text.setText(_("overview.cta.fix.text") if n else _("overview.cta.nofix.text"))


# ================================================================ keys
class KeysPage(Page):
    """Detected keys with per-capability explanations."""

    page_id = "keys"
    scrollable = False

    def build(self) -> None:
        bar = QtWidgets.QHBoxLayout()
        bar.addWidget(button(_("gui.refresh"), _("keys.refresh.tip"), lambda: self.win.refresh_devices(force=True),
                             icon_names=("view-refresh",)))
        self.show_all = QtWidgets.QCheckBox(_("keys.show_all"))
        self.show_all.setToolTip(_("keys.show_all.tip"))
        self.show_all.toggled.connect(lambda _c: self.win.refresh_devices())
        bar.addWidget(self.show_all)
        bar.addStretch(1)
        bar.addWidget(button(_("keys.unknown.add"), _("keys.unknown.tip"), lambda: self.win.go("new-device")))
        self.body.addLayout(bar)
        self.empty = EmptyState(_("overview.keys.empty"), _("overview.keys.empty.hint"))
        self.body.addWidget(self.empty)
        split = QtWidgets.QSplitter(qflag("Orientation", "Horizontal"))
        self.list = QtWidgets.QListWidget()
        self.list.setWordWrap(True)
        self.list.setSpacing(2)
        self.list.setToolTip(_("keys.list.tip"))
        self.list.currentRowChanged.connect(self._show)
        split.addWidget(self.list)
        self.detail = QtWidgets.QTextBrowser()
        split.addWidget(self.detail)
        split.setStretchFactor(0, 2)
        split.setStretchFactor(1, 3)
        self.body.addWidget(split, 1)
        self._devices: list = []

    def refresh(self) -> None:
        devs = [d for d in self.win.devices if d.is_security_device or self.show_all.isChecked()]
        self._devices = devs
        cur = self.list.currentRow()
        self.list.clear()
        cards = {c.id: c for c in key_cards(devs)}
        for d in devs:
            c = cards.get(d.id)
            sub = c.subtitle if c else (d.usb.lsusb_line() if d.usb else d.transport)
            it = QtWidgets.QListWidgetItem(f"{device_name(d.vendor, d.model)}\n{sub}")
            it.setToolTip(sub)
            self.list.addItem(it)
        self.empty.setVisible(not any(d.is_security_device for d in devs))
        if devs:
            self.list.setCurrentRow(min(max(cur, 0), len(devs) - 1))
        else:
            self.detail.setHtml(f"<p>{_esc(_('keys.select'))}</p>" + self._legend())

    def _legend(self) -> str:
        rows = "".join(f"<tr><td><b style='color:{b.color}'>{_esc(b.symbol)} {_esc(b.text)}</b></td>"
                       f"<td>{_esc(t)}</td></tr>" for b, t in capability_explanations())
        return f"<h4>{_esc(_('keys.legend'))}</h4><table cellspacing=6>{rows}</table>"

    def _show(self, row: int) -> None:
        if not (0 <= row < len(self._devices)):
            return
        d = self._devices[row]
        extra = ""
        if not d.is_security_device or d.confidence in ("class", "none", "vendor"):
            extra = f"<p style='color:#ef6c00'><b>{_esc(_('keys.unknown'))}</b> {_esc(_('keys.unknown.tip'))}</p>"
        if d.notes:
            extra += f"<p><i>{_esc(d.notes)}</i></p>"
        self.detail.setHtml(device_details(d) + extra + self._legend())


# ================================================================ installed usages
class InstalledPage(Page):
    """Configured usages: test, details, revert."""

    page_id = "installed"

    def build(self) -> None:
        self.empty = EmptyState(_("overview.usages.empty"), _("overview.usages.empty.hint"))
        self.body.addWidget(self.empty)
        self.empty_btn = button(_("overview.cta.usage"), _("overview.cta.usage.text"),
                                lambda: self.win.go("add-usage"), primary=True)
        self.body.addWidget(self.empty_btn, 0, qflag("AlignmentFlag", "AlignLeft"))
        self.box = QtWidgets.QVBoxLayout()
        self.box.setSpacing(10)
        self.body.addLayout(self.box)
        self.body.addStretch(1)

    def refresh(self) -> None:
        items = configured_items(self.win.entries, self.win.usages_map(), self.win.ctx())
        self.empty.setVisible(not items)
        self.empty_btn.setVisible(not items)
        clear_layout(self.box)
        for it in items:
            card = Card()
            top = QtWidgets.QHBoxLayout()
            top.addWidget(wrap_label(f"<span style='font-size:12pt'><b>{_esc(it.title)}</b></span> &middot; "
                                     f"{_esc(_('ucat.' + it.category))}", rich=True), 1)
            top.addWidget(BadgeLabel(status_badge("fail" if it.revert_failed else "configured",
                                                  _("installed.state.failed") if it.revert_failed
                                                  else _("installed.state.active"))))
            card.body.addLayout(top)
            card.body.addWidget(wrap_label(
                f"{_esc(ngettext('installed.when', it.count, date=it.date))}<br>"
                f"{_esc(_('installed.key', keys=it.devices))}<br>"
                f"{_esc(_('installed.test_hint'))} <code>{_esc(it.test_cmd)}</code>", rich=True, selectable=True))
            row = QtWidgets.QHBoxLayout()
            row.addWidget(button(_("gui.test"), _("installed.test.tip"), lambda u=it.usage_id: self._test(u)))
            row.addWidget(button(_("gui.details"), _("installed.details.tip"), lambda i=it: self._details(i)))
            row.addWidget(button(_("installed.reconfigure"), _("installed.reconfigure.tip"),
                                 lambda u=it.usage_id: self.win.open_usage_wizard(u)))
            row.addStretch(1)
            row.addWidget(button(_("gui.revert"), _("installed.revert.tip"), lambda i=it: self._revert(i)))
            card.body.addLayout(row)
            self.box.addWidget(card)

    def _test(self, uid: str) -> None:
        from ..core.errors import YklError
        try:
            res = self.app.test(uid, {}, self.win.ctx())
            text = "\n".join(f"[{'skip' if r.skipped else 'ok' if r.ok else 'FAIL'}] {r.name}  {r.detail}"
                             for r in res) or _("installed.test.none")
        except YklError as exc:
            text = _("gui.wizard.failed", error=exc.message)
        QtWidgets.QMessageBox.information(self, _("gui.test"), text)

    def _details(self, it) -> None:
        dlg = QtWidgets.QDialog(self)
        dlg.setWindowTitle(_("installed.details.title", usage=it.title))
        dlg.resize(720, 460)
        lay = QtWidgets.QVBoxLayout(dlg)
        view = QtWidgets.QTextBrowser()
        view.setHtml(f"<h3>{_esc(it.title)}</h3><p>{_esc(_('installed.details.intro'))}</p><ul>" +
                     "".join(f"<li><code>{_esc(c)}</code></li>" for c in it.changes) + "</ul>" +
                     f"<p>{_esc(_('installed.details.tx'))} {_esc(', '.join(it.tx_ids))}</p>")
        lay.addWidget(view)
        bb = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.StandardButton.Close
                                        if hasattr(QtWidgets.QDialogButtonBox, "StandardButton")
                                        else QtWidgets.QDialogButtonBox.Close)
        bb.rejected.connect(dlg.reject)
        lay.addWidget(bb)
        exec_(dlg)

    def _revert(self, it) -> None:
        mb = QtWidgets.QMessageBox(self)
        mb.setWindowTitle(_("gui.revert"))
        mb.setIcon(QtWidgets.QMessageBox.Icon.Warning if hasattr(QtWidgets.QMessageBox, "Icon")
                   else QtWidgets.QMessageBox.Warning)
        u = self.win.usages_map().get(it.usage_id)
        mb.setText(_("installed.revert.question", usage=it.title))
        mb.setInformativeText(ngettext("installed.revert.explain", len(it.changes)) +
                              ("\n\n" + usage_risk(u) if u else ""))
        mb.setDetailedText("\n".join(it.changes))
        sb = QtWidgets.QMessageBox.StandardButton if hasattr(QtWidgets.QMessageBox, "StandardButton") \
            else QtWidgets.QMessageBox
        mb.setStandardButtons(sb.Yes | sb.Cancel)
        mb.setDefaultButton(sb.Cancel)
        if exec_(mb) == sb.Yes:
            from .wizard import run_in_terminal
            run_in_terminal(["yubikey-linux", "usage", "revert", it.usage_id, "--yes"])
            self.win.refresh_journal()


# ================================================================ security check
class AuditPage(Page):
    """Findings grouped by domain with explanations and guided fixes."""

    page_id = "audit"
    scrollable = False

    def build(self) -> None:
        top = QtWidgets.QHBoxLayout()
        self.score_lbl = wrap_label("", rich=True)
        top.addWidget(self.score_lbl, 1)
        self.only = QtWidgets.QCheckBox(_("audit.only_problems"))
        self.only.setChecked(True)
        self.only.setToolTip(_("audit.only_problems.tip"))
        self.only.toggled.connect(lambda _c: self.refresh())
        top.addWidget(self.only)
        top.addWidget(button(_("audit.rerun"), _("audit.rerun.tip"), self.win.refresh_audit, primary=True,
                             icon_names=("view-refresh",)))
        self.body.addLayout(top)
        split = QtWidgets.QSplitter(qflag("Orientation", "Vertical"))
        self.tree = _tree([_("col.check"), _("col.state"), _("col.severity")])
        self.tree.setToolTip(_("audit.tree.tip"))
        hdr = self.tree.header()                 # the check title takes the free width, state/severity fit
        hdr.setStretchLastSection(False)
        hdr.setSectionResizeMode(0, _header_mode("Stretch"))
        hdr.setSectionResizeMode(1, _header_mode("ResizeToContents"))
        hdr.setSectionResizeMode(2, _header_mode("ResizeToContents"))
        self.tree.currentItemChanged.connect(lambda cur, _p: self._show(cur))
        self.tree.itemDoubleClicked.connect(lambda it, _c: self._fix(it))
        split.addWidget(self.tree)
        bottom = QtWidgets.QWidget()
        bl = QtWidgets.QVBoxLayout(bottom)
        bl.setContentsMargins(0, 0, 0, 0)
        self.detail = QtWidgets.QTextBrowser()
        bl.addWidget(self.detail, 1)
        self.fix_btn = button(_("audit.fix"), _("audit.fix.tip"), lambda: self._fix(self.tree.currentItem()),
                              primary=True)
        self.fix_btn.setEnabled(False)
        bl.addWidget(self.fix_btn, 0, qflag("AlignmentFlag", "AlignLeft"))
        split.addWidget(bottom)
        split.setStretchFactor(0, 3)
        split.setStretchFactor(1, 2)
        self.body.addWidget(split, 1)

    def refresh(self) -> None:
        rep = self.win.report
        hist = self.win.score_history.load()
        if rep is None:
            self.score_lbl.setText(_esc(_("overview.score.pending")))
            return
        trend = ScoreHistory.trend(hist)
        col = score_color(rep.score)
        self.score_lbl.setText(f"<span style='font-size:26pt;font-weight:700;color:{col}'>"
                               f"{rep.score if rep.score is not None else '-'}</span> / 100 &nbsp; "
                               f"<b>{_esc(_('gui.grade', grade=rep.grade))}</b> &nbsp; "
                               f"{_esc(_('audit.summary', failed=len(rep.failed())))}"
                               + (f"<br><small>{_esc(trend)}</small>" if trend else ""))
        self.tree.clear()
        self._rows: Dict[int, object] = {}
        for g in audit_groups(rep, self.only.isChecked()):
            top = QtWidgets.QTreeWidgetItem([f"{g.title}", f"{g.score}%" if g.score is not None else "-",
                                             _("audit.problems", count=g.failed)])
            _color_item(top, 1, g.color)
            self.tree.addTopLevelItem(top)
            for r in g.rows:
                it = QtWidgets.QTreeWidgetItem([r.title, r.status_badge.label, r.severity_label])
                _color_item(it, 1, r.status_badge.color)
                it.setData(0, 256, r)
                it.setToolTip(0, r.remediation or r.evidence)
                top.addChild(it)
            top.setExpanded(True)
        if not self.tree.topLevelItemCount():
            self.detail.setHtml(f"<p>{_esc(_('audit.all_good'))}</p>")

    def _show(self, item) -> None:
        r = item.data(0, 256) if item is not None else None
        if r is None:
            self.fix_btn.setEnabled(False)
            self.detail.setHtml(f"<p>{_esc(_('audit.select'))}</p>")
            return
        u = self.win.usages_map().get(r.usage) if r.usage else None
        parts = [f"<h3>{_esc(r.title)}</h3>",
                 f"<p><b style='color:{r.status_badge.color}'>{_esc(r.status_badge.label)}</b> &middot; "
                 f"{_esc(_('audit.severity', severity=r.severity_label))}</p>"]
        if r.evidence:
            parts.append(f"<p><b>{_esc(_('audit.evidence'))}</b><br><code>{_esc(r.evidence)}</code></p>")
        if r.remediation:
            parts.append(f"<p><b>{_esc(_('audit.why'))}</b><br>{_esc(r.remediation)}</p>")
        if u:
            parts.append(f"<p><b>{_esc(_('audit.fix_with'))}</b> {_esc(_(u.title_key))}</p>")
        self.detail.setHtml("".join(parts))
        self.fix_btn.setEnabled(bool(u) and r.status in ("fail", "warn"))

    def _fix(self, item) -> None:
        r = item.data(0, 256) if item is not None else None
        if r is not None and r.usage and r.status in ("fail", "warn"):
            self.win.open_usage_wizard(r.usage)


# ================================================================ system readiness
class SystemPage(Page):
    """Dependencies, udev rules, pcscd, platform."""

    page_id = "system"
    scrollable = False

    def build(self) -> None:
        self.platform = wrap_label("", rich=True, selectable=True)
        self.body.addWidget(self.platform)
        self.checks = CheckList()
        self.checks.fix_requested.connect(self.win.run_action)
        self.body.addWidget(self.checks)
        bar = QtWidgets.QHBoxLayout()
        bar.addWidget(button(_("gui.install_missing"), _("system.deps.tip"), lambda: self.win.run_action("deps"),
                             primary=True))
        bar.addWidget(button(_("gui.install_udev"), _("system.udev.tip"), lambda: self.win.run_action("udev")))
        bar.addWidget(button(_("system.recheck"), _("system.recheck.tip"), self.win.refresh_health,
                             icon_names=("view-refresh",)))
        bar.addStretch(1)
        self.body.addLayout(bar)
        self.tree = _tree([_("col.dependency"), _("col.state"), _("system.col.need"), _("col.detail")])
        self.tree.setToolTip(_("system.tree.tip"))
        self.body.addWidget(self.tree, 1)

    def refresh(self) -> None:
        h = self.win.health
        if h is None:
            return
        txt = (f"<b>{_esc(h.distro.pretty_name)}</b> ({_esc(h.distro.family)}) &middot; "
               f"{_esc(_('system.desktop', desktop=h.desktop.name, session=h.desktop.session_type))}")
        if h.desktop.tray_hint:
            txt += f"<br><span style='color:#ef6c00'>\u26a0 {_esc(h.desktop.tray_hint)}</span>"
        self.platform.setText(txt)
        self.checks.set_items(readiness_items(h, self.win.autostart_enabled(), self.win.api_token_exists()))
        self.tree.clear()
        groups: Dict[str, QtWidgets.QTreeWidgetItem] = {}
        for s in h.deps.statuses:
            g = s.dependency.group or "-"
            if g not in groups:
                groups[g] = QtWidgets.QTreeWidgetItem([g])
                self.tree.addTopLevelItem(groups[g])
            st = "pass" if s.present else "fail" if s.dependency.required else "warn"
            b = status_badge(st, _("state.present") if s.present else _("state.missing"))
            it = QtWidgets.QTreeWidgetItem([s.dependency.id, b.label,
                                            _("system.required") if s.dependency.required else _("system.optional"),
                                            s.location or s.dependency.description])
            _color_item(it, 1, b.color)
            groups[g].addChild(it)
        for g in groups.values():
            g.setExpanded(any(g.child(i).text(1).startswith("\u2716") or g.child(i).text(1).startswith("\u26a0")
                              for i in range(g.childCount())))
        for c in range(3):
            self.tree.resizeColumnToContents(c)


# ================================================================ history
class HistoryPage(Page):
    """Journal in plain language."""

    page_id = "history"
    scrollable = False

    def build(self) -> None:
        bar = QtWidgets.QHBoxLayout()
        self.show_reverted = QtWidgets.QCheckBox(_("history.show_reverted"))
        self.show_reverted.setChecked(True)
        self.show_reverted.setToolTip(_("history.show_reverted.tip"))
        self.show_reverted.toggled.connect(lambda _c: self.refresh())
        bar.addWidget(self.show_reverted)
        bar.addStretch(1)
        bar.addWidget(button(_("overview.usages.manage"), _("overview.usages.manage.tip"),
                             lambda: self.win.go("installed")))
        self.body.addLayout(bar)
        self.empty = EmptyState(_("history.empty"), _("history.empty.hint"))
        self.body.addWidget(self.empty)
        # three columns that always fit; the changes of an entry are spanned child rows
        self.tree = _tree([_("col.time"), _("col.usage"), _("col.state")])
        self.tree.setToolTip(_("history.tree.tip"))
        hdr = self.tree.header()
        hdr.setStretchLastSection(False)
        hdr.setSectionResizeMode(0, _header_mode("ResizeToContents"))
        hdr.setSectionResizeMode(1, _header_mode("Stretch"))
        hdr.setSectionResizeMode(2, _header_mode("ResizeToContents"))
        self.body.addWidget(self.tree, 1)

    def refresh(self) -> None:
        rows = history_rows(self.win.entries, self.win.usages_map())
        if not self.show_reverted.isChecked():
            rows = [r for r in rows if r.status != "n/a"]
        self.empty.setVisible(not rows)
        self.tree.clear()
        for r in rows:
            it = QtWidgets.QTreeWidgetItem([r.when, r.title, r.badge.label])
            _color_item(it, 2, r.badge.color)
            for col in range(3):
                it.setToolTip(col, r.sentence)
            self.tree.addTopLevelItem(it)
            for c in r.changes:
                child = QtWidgets.QTreeWidgetItem([c])
                child.setToolTip(0, c)
                it.addChild(child)
                child.setFirstColumnSpanned(True)


# ================================================================ settings
class SettingsPage(Page):
    """Preferences, each with an explanation."""

    page_id = "settings"

    def build(self) -> None:
        s = self.app.settings
        card = Card(_("settings.general"))
        form = QtWidgets.QFormLayout()
        form.setRowWrapPolicy(QtWidgets.QFormLayout.RowWrapPolicy.WrapLongRows
                              if hasattr(QtWidgets.QFormLayout, "RowWrapPolicy") else QtWidgets.QFormLayout.WrapLongRows)
        card.body.addLayout(form)

        def row(label: str, widget, help_key: str) -> None:
            widget.setToolTip(_(help_key))
            box = QtWidgets.QVBoxLayout()
            box.setSpacing(2)
            box.addWidget(widget)
            h = wrap_label(_(help_key))
            h.setObjectName("muted")
            box.addWidget(h)
            form.addRow(f"<b>{_esc(label)}</b>", box)

        self.lang = QtWidgets.QComboBox()
        self.lang.addItem(_("settings.lang.system"), "")
        for code, name in LANGUAGES.items():
            self.lang.addItem(f"{name} ({code})", code)
        self.lang.setCurrentIndex(max(0, self.lang.findData(s.language)))
        row(_("gui.language"), self.lang, "settings.lang.help")
        self.autostart = QtWidgets.QCheckBox(_("settings.enable"))
        self.autostart.setChecked(self.win.autostart_enabled())
        row(_("gui.autostart"), self.autostart, "settings.autostart.help")
        self.notif = QtWidgets.QCheckBox(_("settings.enable"))
        self.notif.setChecked(s.notifications)
        row(_("gui.notifications"), self.notif, "settings.notif.help")
        self.interval = QtWidgets.QDoubleSpinBox()
        self.interval.setRange(0.5, 60)
        self.interval.setSuffix(" s")
        self.interval.setValue(s.refresh_interval)
        row(_("gui.refresh_interval"), self.interval, "settings.interval.help")
        self.adv = QtWidgets.QCheckBox(_("settings.enable"))
        self.adv.setChecked(s.advanced_mode)
        row(_("gui.advanced_mode"), self.adv, "settings.advanced.help")
        self.body.addWidget(card)

        api = Card(_("settings.api"))
        aform = QtWidgets.QFormLayout()
        api.body.addLayout(aform)
        self.port = QtWidgets.QSpinBox()
        self.port.setRange(1024, 65535)
        self.port.setValue(int(s.api_port))
        self.port.setToolTip(_("settings.port.help"))
        aform.addRow(f"<b>{_esc(_('settings.port'))}</b>", self.port)
        tok = QtWidgets.QHBoxLayout()
        self.token = QtWidgets.QLineEdit()
        self.token.setReadOnly(True)
        self.token.setEchoMode(QtWidgets.QLineEdit.EchoMode.Password if hasattr(QtWidgets.QLineEdit, "EchoMode")
                               else QtWidgets.QLineEdit.Password)
        self.token.setToolTip(_("settings.token.help"))
        tok.addWidget(self.token, 1)
        self.reveal = QtWidgets.QCheckBox(_("settings.token.reveal"))
        self.reveal.setToolTip(_("settings.token.reveal.tip"))
        self.reveal.toggled.connect(self._reveal)
        tok.addWidget(self.reveal)
        tok.addWidget(button(_("settings.token.create"), _("settings.token.create.tip"), self._create_token))
        aform.addRow(f"<b>{_esc(_('settings.token'))}</b>", tok)
        h = wrap_label(_("settings.api.help"))
        h.setObjectName("muted")
        api.body.addWidget(h)
        api.body.addWidget(wrap_label("<code>yubikey-linux api serve</code> &nbsp; <code>yubikey-linux api token</code>",
                                      rich=True, selectable=True))
        self.body.addWidget(api)

        defs = Card(_("settings.devices"))
        self.defs_lbl = wrap_label("", rich=True, selectable=True)
        defs.body.addWidget(self.defs_lbl)
        defs.body.addWidget(button(_("keys.unknown.add"), _("keys.unknown.tip"), lambda: self.win.go("new-device")),
                            0, qflag("AlignmentFlag", "AlignLeft"))
        self.body.addWidget(defs)

        save = button(_("gui.save"), _("settings.save.tip"), self._save, primary=True)
        self.body.addWidget(save, 0, qflag("AlignmentFlag", "AlignLeft"))
        self.body.addStretch(1)

    def _token_path(self):
        from ..api.server import token_path
        return token_path()

    def _reveal(self, on: bool) -> None:
        mode = QtWidgets.QLineEdit.EchoMode if hasattr(QtWidgets.QLineEdit, "EchoMode") else QtWidgets.QLineEdit
        self.token.setEchoMode(mode.Normal if on else mode.Password)

    def _create_token(self) -> None:
        from ..api.server import load_or_create_token
        self.token.setText(load_or_create_token())
        self.win.refresh_pages()

    def refresh(self) -> None:
        from ..core.fsutil import read_text
        self.token.setText((read_text(self._token_path()) or "").strip())
        self.token.setPlaceholderText(_("settings.token.none"))
        kb = self.app.kb
        store = self.app.device_store()
        lines = [_esc(_("settings.devices.where", path=display_path(store.folder)))]
        if kb.user_sources:
            lines.append("<ul>" + "".join(f"<li><b>{_esc(i)}</b> &mdash; <code>{_esc(p)}</code></li>"
                                          for i, p in kb.user_sources.items()) + "</ul>")
        else:
            lines.append(_esc(_("settings.devices.none")))
        if kb.user_errors:
            lines.append(f"<p style='color:#c62828'><b>{_esc(_('settings.devices.errors'))}</b></p><ul>" +
                         "".join(f"<li><code>{_esc(e)}</code></li>" for e in kb.user_errors) + "</ul>")
        self.defs_lbl.setText("<br>".join(lines))

    def _save(self) -> None:
        from ..core.errors import YklError
        from ..system.autostart import AutostartManager
        s = self.app.settings
        s.language = self.lang.currentData() or ""
        s.advanced_mode = self.adv.isChecked()
        s.notifications = self.notif.isChecked()
        s.refresh_interval = float(self.interval.value())
        s.api_port = int(self.port.value())
        m = AutostartManager()
        m.enable() if self.autostart.isChecked() else m.disable()
        s.autostart_tray = self.autostart.isChecked()
        try:
            self.app.save_settings()
        except YklError as exc:
            QtWidgets.QMessageBox.warning(self, _("gui.error"), exc.message)
            return
        self.app.monitor.interval = s.refresh_interval
        self.win.advanced = s.advanced_mode
        QtWidgets.QMessageBox.information(self, _("gui.save"), _("gui.saved"))
        self.win.refresh_pages()


# ================================================================ help
class HelpPage(Page):
    """Getting started, glossary, FAQ / troubleshooting, about."""

    page_id = "help"
    scrollable = False

    def build(self) -> None:
        tabs = QtWidgets.QTabWidget()
        for title, content in ((_("helppage.start"), getting_started_html()), (_("helppage.glossary"), glossary_html()),
                               (_("helppage.faq"), faq_html()), (_("helppage.about"), self._about())):
            v = QtWidgets.QTextBrowser()
            v.setOpenExternalLinks(True)
            v.setHtml(content)
            tabs.addTab(v, title)
        self.tabs = tabs
        self.body.addWidget(tabs, 1)

    @staticmethod
    def _about() -> str:
        return (f"<h2>{_esc(APP_NAME)} {_esc(__version__)}</h2><p>{_esc(_('helppage.about.text'))}</p>"
                f"<p>{_esc(_('helppage.about.license'))}</p>"
                "<p><code>yubikey-linux --help</code> &middot; <code>man yubikey-linux</code> &middot; "
                "<code>docs/user-guide/README.md</code></p>")


#: Category ids offered in the new-device wizard (exported for the wizard module).
DEVICE_CATEGORIES = CATEGORIES
