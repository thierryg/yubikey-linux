"""Guided pages: "Add a security key", "Add support for a new device" and the usage catalogue.

The step logic lives in :class:`~.pagemodels.AddKeyModel`,
:class:`~.pagemodels.NewDeviceModel` and :func:`~.pagemodels.catalog`; these
classes only lay it out in a :class:`~.widgets.StepWizard`.
"""

from __future__ import annotations

import html
from typing import Dict, List, Optional

from ..i18n import _
from .pagemodels import (PROTOCOL_LABELS, PROTOCOLS, AddKeyModel, NewDeviceModel, device_name, capability_explanations,
                         catalog, display_path, is_recognized)
from .pages import DEVICE_CATEGORIES, Page
from .qt import QtWidgets, exec_
from .widgets import (BadgeLabel, BadgeRow, Card, CheckList, EmptyState, FlowLayout, ResponsiveGrid, StepWizard,
                      button,
                      clear_layout, mono_font, qflag, size_policy, wrap_label)


def _esc(s) -> str:
    return html.escape("" if s is None else str(s))


def _muted(text: str) -> QtWidgets.QLabel:
    lbl = wrap_label(text)
    lbl.setObjectName("muted")
    return lbl


# ================================================================ add a key
class AddKeyPage(Page):
    """Wizard: plug in -> identify -> system support -> suggested usages."""

    page_id = "add-key"
    scrollable = False

    def build(self) -> None:
        self.model = AddKeyModel()
        self.wiz = StepWizard("add-key", finish_text=_("addkey.finish"))
        self.wiz.validator = self._validate
        self.wiz.on_enter = self._enter
        self.wiz.step_changed.connect(self.win.set_help_context)
        self.wiz.finished.connect(self._finish)
        self.wiz.add_step("plug", _("addkey.step.plug"), self._plug_step())
        self.wiz.add_step("identify", _("addkey.step.identify"), self._identify_step())
        self.wiz.add_step("support", _("addkey.step.support"), self._support_step())
        self.wiz.add_step("usages", _("addkey.step.usages"), self._usages_step())
        self.body.addWidget(self.wiz, 1)
        self.wiz.go_to(0)

    def help_context(self) -> str:
        return self.wiz.context()

    # -- step 1
    def _plug_step(self) -> QtWidgets.QWidget:
        w = QtWidgets.QWidget()
        lay = QtWidgets.QVBoxLayout(w)
        lay.addWidget(wrap_label(_("addkey.plug.intro")))
        self.detect_lbl = wrap_label("", rich=True)
        lay.addWidget(self.detect_lbl)
        self.found = QtWidgets.QListWidget()
        self.found.setToolTip(_("addkey.found.tip"))
        self.found.setMaximumHeight(120)
        self.found.currentRowChanged.connect(self._pick_row)
        lay.addWidget(self.found)
        row = QtWidgets.QHBoxLayout()
        row.addWidget(button(_("addkey.detect"), _("addkey.detect.tip"), lambda: self.win.refresh_devices(force=True),
                             icon_names=("view-refresh",)))
        row.addWidget(button(_("addkey.lsusb"), _("addkey.lsusb.tip"), self._lsusb))
        row.addWidget(button(_("keys.unknown.add"), _("keys.unknown.tip"), lambda: self.win.go("new-device")))
        row.addStretch(1)
        lay.addLayout(row)
        self.trouble = Card(_("addkey.trouble"))
        for t, d in AddKeyModel.troubleshooting():
            self.trouble.body.addWidget(wrap_label(f"<b>{_esc(t)}</b><br>{_esc(d)}", rich=True, selectable=True))
        lay.addWidget(self.trouble)
        self.lsusb_view = QtWidgets.QPlainTextEdit()
        self.lsusb_view.setReadOnly(True)
        self.lsusb_view.setFont(mono_font())
        self.lsusb_view.setMaximumHeight(160)
        self.lsusb_view.hide()
        lay.addWidget(self.lsusb_view)
        lay.addStretch(1)
        return w

    def _lsusb(self) -> None:
        devs = self.app.devices(probe=False, include_all=True)
        self.lsusb_view.setPlainText("\n".join(d.usb.lsusb_line() for d in devs if d.usb) or "-")
        self.lsusb_view.show()

    def _pick_row(self, row: int) -> None:
        cands = AddKeyModel.candidates(self.win.devices)
        if 0 <= row < len(cands):
            self.model.device_id = cands[row].id

    # -- step 2
    def _identify_step(self) -> QtWidgets.QWidget:
        w = QtWidgets.QWidget()
        lay = QtWidgets.QVBoxLayout(w)
        self.id_lbl = wrap_label("", rich=True, selectable=True)
        lay.addWidget(self.id_lbl)
        self.id_badges = BadgeRow()
        lay.addWidget(self.id_badges)
        self.unknown_box = Card(_("addkey.unknown"))
        self.unknown_box.body.addWidget(wrap_label(_("addkey.unknown.text")))
        self.unknown_box.body.addWidget(button(_("keys.unknown.add"), _("keys.unknown.tip"),
                                               lambda: self.win.go("new-device"), primary=True), 0,
                                        qflag("AlignmentFlag", "AlignLeft"))
        lay.addWidget(self.unknown_box)
        legend = Card(_("keys.legend"))
        for b, text in capability_explanations():
            r = QtWidgets.QHBoxLayout()
            r.addWidget(BadgeLabel(b))
            r.addWidget(wrap_label(text), 1)
            legend.body.addLayout(r)
        lay.addWidget(legend)
        lay.addStretch(1)
        return w

    # -- step 3
    def _support_step(self) -> QtWidgets.QWidget:
        w = QtWidgets.QWidget()
        lay = QtWidgets.QVBoxLayout(w)
        lay.addWidget(wrap_label(_("addkey.support.intro")))
        self.support = CheckList()
        self.support.fix_requested.connect(self.win.run_action)
        lay.addWidget(self.support)
        lay.addWidget(button(_("system.recheck"), _("system.recheck.tip"), self.win.refresh_health,
                             icon_names=("view-refresh",)), 0, qflag("AlignmentFlag", "AlignLeft"))
        lay.addStretch(1)
        return w

    # -- step 4
    def _usages_step(self) -> QtWidgets.QWidget:
        w = QtWidgets.QWidget()
        lay = QtWidgets.QVBoxLayout(w)
        lay.addWidget(wrap_label(_("addkey.usages.intro")))
        self.sugg_box = QtWidgets.QVBoxLayout()
        lay.addLayout(self.sugg_box)
        lay.addStretch(1)
        self._checks: Dict[str, QtWidgets.QCheckBox] = {}
        return w

    def _device(self):
        return next((d for d in AddKeyModel.candidates(self.win.devices) if d.id == self.model.device_id), None)

    def refresh(self) -> None:
        devs = self.win.devices
        dev = self.model.select(devs)
        cands = AddKeyModel.candidates(devs)
        n = len(cands)
        col = "#2e7d32" if n else "#ef6c00"
        sym = "\u2714" if n else "\u26a0"
        self.detect_lbl.setText(f"<b style='color:{col}'>{sym} {_esc(AddKeyModel.detection_text(devs))}</b>")
        self.found.blockSignals(True)
        self.found.clear()
        for d in cands:
            self.found.addItem(device_name(d.vendor, d.model) + (f"  ({d.serial})" if d.serial else ""))
        if dev is not None:
            self.found.setCurrentRow(cands.index(dev))
        self.found.blockSignals(False)
        self.found.setVisible(bool(n))
        self.trouble.setVisible(not n)
        self._enter(self.wiz.index)

    def _enter(self, index: int) -> None:
        d = self._device()
        step = self.wiz.ids[index] if self.wiz.ids else ""
        if step == "identify":
            if d is None:
                self.id_lbl.setText(_esc(AddKeyModel.identify_text(None)))
                self.id_badges.set_badges([])
                self.unknown_box.hide()
                return
            rows = [(_("col.vendor"), d.vendor), (_("col.model"), d.model), (_("col.category"), _("category." + d.category)),
                    (_("col.serial"), d.serial or "-"), (_("col.firmware"), d.firmware or "-"),
                    ("USB", f"{d.usb.vid}:{d.usb.pid}" if d.usb else "-"),
                    (_("addkey.interfaces"), ", ".join(AddKeyModel.interfaces(d)) or "-")]
            table = "".join(f"<tr><td><b>{_esc(k)}</b></td><td>{_esc(v)}</td></tr>" for k, v in rows)
            self.id_lbl.setText(f"<p>{_esc(AddKeyModel.identify_text(d))}</p><table cellspacing=4>{table}</table>"
                                f"<p><b>{_esc(_('col.capabilities'))}</b></p>")
            from .pagemodels import capability_badges
            self.id_badges.set_badges(capability_badges(d))
            self.unknown_box.setVisible(not is_recognized(d))
        elif step == "support":
            self.support.set_items(AddKeyModel.support_items(d, self.win.health))
        elif step == "usages":
            clear_layout(self.sugg_box)
            self._checks = {}
            sugg = AddKeyModel.suggestions(d, self.app.usages.all(), self.win.ctx())
            if not sugg:
                self.sugg_box.addWidget(EmptyState(_("addkey.usages.none"), _("addkey.usages.none.hint")))
            for s in sugg:
                cb = QtWidgets.QCheckBox(f"{s.title}  \u2014  {s.state_label}")
                cb.setChecked(s.preselected)
                cb.setToolTip(s.description)
                cb.setEnabled(s.state != "unsupported")
                self._checks[s.id] = cb
                self.sugg_box.addWidget(cb)
                self.sugg_box.addWidget(_muted(s.description))

    def _validate(self, index: int) -> str:
        if self.wiz.ids[index] == "plug" and self._device() is None:
            return _("addkey.v.nodevice")
        return ""

    def _finish(self) -> None:
        ids = [uid for uid, cb in self._checks.items() if cb.isChecked()]
        if not ids:
            self.win.go("add-usage")
            return
        self.win.configure_queue(ids)
        self.wiz.restart()


# ================================================================ new device support
class NewDevicePage(Page):
    """Wizard: pick a USB device -> describe it -> protocols -> review and save."""

    page_id = "new-device"
    scrollable = False

    def build(self) -> None:
        self.model = NewDeviceModel()
        self._choices: list = []
        self._picked: Optional[str] = None
        self.wiz = StepWizard("new-device", finish_text=_("newdev.save"))
        self.wiz.validator = self._validate
        self.wiz.on_enter = self._enter
        self.wiz.step_changed.connect(self.win.set_help_context)
        self.wiz.finished.connect(self._save)
        self.wiz.add_step("pick", _("newdev.step.pick"), self._pick_step())
        self.wiz.add_step("describe", _("newdev.step.describe"), self._describe_step())
        self.wiz.add_step("protocols", _("newdev.step.protocols"), self._protocols_step())
        self.wiz.add_step("review", _("newdev.step.review"), self._review_step())
        self.export_btn = button(_("newdev.export"), _("newdev.export.tip"), self._export)
        self.wiz.extra.addWidget(self.export_btn)
        self.body.addWidget(self.wiz, 1)
        self.wiz.go_to(0)

    def help_context(self) -> str:
        return self.wiz.context()

    def _pick_step(self) -> QtWidgets.QWidget:
        w = QtWidgets.QWidget()
        lay = QtWidgets.QVBoxLayout(w)
        lay.addWidget(wrap_label(_("newdev.pick.intro")))
        row = QtWidgets.QHBoxLayout()
        self.show_known = QtWidgets.QCheckBox(_("newdev.show_known"))
        self.show_known.setToolTip(_("newdev.show_known.tip"))
        self.show_known.toggled.connect(lambda _c: self.refresh())
        row.addWidget(self.show_known)
        row.addStretch(1)
        row.addWidget(button(_("addkey.detect"), _("addkey.detect.tip"), self.refresh, icon_names=("view-refresh",)))
        lay.addLayout(row)
        self.usb_list = QtWidgets.QListWidget()
        self.usb_list.setToolTip(_("newdev.list.tip"))
        self.usb_list.setMinimumHeight(180)
        lay.addWidget(self.usb_list, 1)
        self.pick_empty = EmptyState(_("newdev.pick.empty"), _("newdev.pick.empty.hint"))
        lay.addWidget(self.pick_empty)
        return w

    def _describe_step(self) -> QtWidgets.QWidget:
        w = QtWidgets.QWidget()
        form = QtWidgets.QFormLayout(w)
        self.f_id = QtWidgets.QLineEdit()
        self.f_vendor = QtWidgets.QLineEdit()
        self.f_model = QtWidgets.QLineEdit()
        self.f_cat = QtWidgets.QComboBox()
        for c in DEVICE_CATEGORIES:
            self.f_cat.addItem(_("category." + c), c)
        self.f_product = QtWidgets.QCheckBox(_("newdev.f.product"))
        self.f_notes = QtWidgets.QLineEdit()
        for label, widget, help_key in ((_("newdev.f.id"), self.f_id, "newdev.f.id.help"),
                                        (_("col.vendor"), self.f_vendor, "newdev.f.vendor.help"),
                                        (_("col.model"), self.f_model, "newdev.f.model.help"),
                                        (_("col.category"), self.f_cat, "newdev.f.category.help"),
                                        ("", self.f_product, "newdev.f.product.help"),
                                        (_("newdev.f.notes"), self.f_notes, "newdev.f.notes.help")):
            widget.setToolTip(_(help_key))
            box = QtWidgets.QVBoxLayout()
            box.setSpacing(2)
            box.addWidget(widget)
            box.addWidget(_muted(_(help_key)))
            form.addRow(f"<b>{_esc(label)}</b>" if label else "", box)
        self.usb_lbl = wrap_label("", rich=True, selectable=True)
        form.insertRow(0, self.usb_lbl)
        return w

    def _protocols_step(self) -> QtWidgets.QWidget:
        w = QtWidgets.QWidget()
        lay = QtWidgets.QVBoxLayout(w)
        lay.addWidget(wrap_label(_("newdev.proto.intro")))
        self.proto_checks: Dict[str, QtWidgets.QCheckBox] = {}
        for p, caps in PROTOCOLS:
            cb = QtWidgets.QCheckBox(PROTOCOL_LABELS[p])
            cb.setToolTip(_("proto." + p))
            self.proto_checks[p] = cb
            lay.addWidget(cb)
            lab = _muted(_("proto." + p) + "  [" + ", ".join(caps) + "]")
            lab.setContentsMargins(24, 0, 0, 4)
            lay.addWidget(lab)
        lay.addWidget(wrap_label(f"<b>{_esc(_('newdev.ifaces'))}</b>", rich=True))
        self.iface_checks: Dict[str, QtWidgets.QCheckBox] = {}
        row = FlowLayout()
        for k in ("fido", "otp", "ccid", "hid", "vendor"):
            cb = QtWidgets.QCheckBox(_("iface." + k))
            cb.setToolTip(_("newdev.ifaces.tip"))
            self.iface_checks[k] = cb
            row.addWidget(cb)
        holder = QtWidgets.QWidget()
        holder.setLayout(row)
        lay.addWidget(holder)
        lay.addStretch(1)
        return w

    def _review_step(self) -> QtWidgets.QWidget:
        w = QtWidgets.QWidget()
        lay = QtWidgets.QVBoxLayout(w)
        self.review_msgs = wrap_label("", rich=True)
        lay.addWidget(self.review_msgs)
        # input-device risk (keyboard / mouse / not a security device): red box + explicit confirmation
        self.risk_box = QtWidgets.QFrame()
        self.risk_box.setObjectName("riskBox")
        self.risk_box.setStyleSheet("QFrame#riskBox { border: 2px solid #c62828; border-radius: 6px; }")
        rl = QtWidgets.QVBoxLayout(self.risk_box)
        self.risk_text = wrap_label("", rich=True)
        rl.addWidget(self.risk_text)
        # check box + wrapping label: the long sentence must never widen the page
        self.risk_confirm_row = QtWidgets.QWidget()
        row = QtWidgets.QHBoxLayout(self.risk_confirm_row)
        row.setContentsMargins(0, 0, 0, 0)
        self.risk_confirm = QtWidgets.QCheckBox()
        self.risk_confirm.setToolTip(_("newdev.risk.confirm.tip"))
        self.risk_confirm.setAccessibleName(_("newdev.risk.confirm"))
        self.risk_confirm.toggled.connect(self._risk_toggled)
        lbl = wrap_label(_("newdev.risk.confirm"))
        lbl.setToolTip(_("newdev.risk.confirm.tip"))
        lbl.mousePressEvent = lambda _e: self.risk_confirm.toggle()
        row.addWidget(self.risk_confirm, 0, qflag("AlignmentFlag", "AlignTop"))
        row.addWidget(lbl, 1)
        rl.addWidget(self.risk_confirm_row)
        self.risk_box.hide()
        lay.addWidget(self.risk_box)
        lay.addWidget(wrap_label(f"<b>{_esc(_('newdev.review.json'))}</b>", rich=True))
        self.json_view = QtWidgets.QPlainTextEdit()
        self.json_view.setReadOnly(True)
        self.json_view.setFont(mono_font())
        self.json_view.setMinimumHeight(170)
        lay.addWidget(self.json_view)
        lay.addWidget(wrap_label(f"<b>{_esc(_('newdev.review.udev'))}</b>", rich=True))
        self.udev_view = QtWidgets.QPlainTextEdit()
        self.udev_view.setReadOnly(True)
        self.udev_view.setFont(mono_font())
        self.udev_view.setMaximumHeight(90)
        lay.addWidget(self.udev_view)
        self.where = _muted("")
        lay.addWidget(self.where)
        return w

    # -- data
    def refresh(self) -> None:
        usb = self.app.enumerator.list()
        choices = NewDeviceModel.usb_choices(usb, self.app.kb)
        if not self.show_known.isChecked():
            choices = [c for c in choices if c.known_id is None]
        self._choices = choices
        self.usb_list.clear()
        for c in choices:
            it = QtWidgets.QListWidgetItem(c.label + (f"   [{_('newdev.known', id=c.known_id)}]" if c.known_id else ""))
            it.setToolTip(c.label)
            self.usb_list.addItem(it)
        self.pick_empty.setVisible(not choices)
        self.export_btn.setVisible(self.wiz.ids[self.wiz.index] == "review" if self.wiz.ids else False)

    def _current_choice(self):
        r = self.usb_list.currentRow()
        return self._choices[r] if 0 <= r < len(self._choices) else None

    def _read_form(self) -> None:
        m = self.model
        m.id = self.f_id.text().strip()
        m.vendor = self.f_vendor.text().strip()
        m.model = self.f_model.text().strip()
        m.category = self.f_cat.currentData() or "security_key"
        m.match_product = self.f_product.isChecked()
        m.notes = self.f_notes.text().strip()

    def _read_protocols(self) -> None:
        self.model.protocols = [p for p, cb in self.proto_checks.items() if cb.isChecked()]
        self.model.interfaces = [k for k, cb in self.iface_checks.items() if cb.isChecked()]

    def _enter(self, index: int) -> None:
        step = self.wiz.ids[index]
        self.export_btn.setVisible(step == "review")
        m = self.model
        if step == "describe":
            c = self._current_choice()
            key = f"{c.vid}:{c.pid}:{c.product}" if c else None
            if c is not None and key != self._picked:
                m.pick(c, self.app.kb)
                self._picked = key
                self.f_id.setText(m.id)
                self.f_vendor.setText(m.vendor)
                self.f_model.setText(m.model)
                self.f_cat.setCurrentIndex(max(0, self.f_cat.findData(m.category)))
                self.f_product.setChecked(m.match_product)
                for p, cb in self.proto_checks.items():
                    cb.setChecked(p in m.protocols)
                for k, cb in self.iface_checks.items():
                    cb.setChecked(k in m.interfaces)
            self.usb_lbl.setText(f"<b>USB</b> <code>{_esc(m.vid)}:{_esc(m.pid)}</code> &middot; "
                                 f"{_esc(m.manufacturer)} {_esc(m.product)}")
        elif step == "review":
            self._read_form()
            self._read_protocols()
            errs = m.errors(self.app.kb.categories)
            warns = m.warnings(self.app.kb)
            msgs = "".join(f"<p style='color:#c62828'>\u2716 {_esc(e)}</p>" for e in errs)
            msgs += "".join(f"<p style='color:#ef6c00'>\u26a0 {_esc(w)}</p>" for w in warns)
            if not errs:
                msgs = f"<p style='color:#2e7d32'><b>\u2714 {_esc(_('newdev.review.ok'))}</b></p>" + msgs
            self.review_msgs.setText(msgs)
            risk = m.input_risk()
            self.risk_box.setVisible(bool(risk))
            if risk:
                self.risk_text.setText(
                    f"<p style='color:#c62828'><b>\u26a0 {_esc(_('newdev.risk.title'))}</b></p>"
                    + "".join(f"<p style='color:#c62828'>\u2716 {_esc(r)}</p>" for r in risk)
                    + f"<p>{_esc(_('newdev.risk.default'))}</p>")
                self.risk_confirm_row.setVisible(m.needs_confirmation())
                self.risk_confirm.blockSignals(True)
                self.risk_confirm.setChecked(m.allow_raw_hid)
                self.risk_confirm.blockSignals(False)
            self._show_rules()
            self.where.setText(_("newdev.review.where", path=display_path(self.app.device_store().path_for(m.id or "x"))))

    def _show_rules(self) -> None:
        self.json_view.setPlainText(self.model.to_json())
        self.udev_view.setPlainText(self.model.udev_preview())

    def _risk_toggled(self, on: bool) -> None:
        self.model.allow_raw_hid = bool(on)
        self._show_rules()

    def _validate(self, index: int) -> str:
        step = self.wiz.ids[index]
        if step == "pick" and self._current_choice() is None:
            return _("newdev.v.pick")
        if step == "describe":
            self._read_form()
            errs = [e for e in self.model.errors(self.app.kb.categories) if "capabilit" not in e]
            return errs[0] if errs else ""
        if step == "protocols":
            self._read_protocols()
        if step == "review":
            errs = self.model.errors(self.app.kb.categories)
            return errs[0] if errs else ""
        return ""

    def _save(self) -> None:
        entry = self.model.to_entry()
        try:
            path = self.app.device_store().save(entry, self.app.kb.categories)
        except (ValueError, OSError) as exc:
            QtWidgets.QMessageBox.warning(self, _("gui.error"), str(exc))
            return
        self.app.reload_knowledge()
        self.win.refresh_devices(force=True)
        mb = QtWidgets.QMessageBox(self)
        mb.setWindowTitle(_("newdev.saved.title"))
        mb.setText(_("newdev.saved", path=str(path)))
        mb.setInformativeText(_("newdev.saved.udev"))
        sb = QtWidgets.QMessageBox.StandardButton if hasattr(QtWidgets.QMessageBox, "StandardButton") \
            else QtWidgets.QMessageBox
        mb.setStandardButtons(sb.Yes | sb.No)
        if self.win.interactive and exec_(mb) == sb.Yes:
            self.win.run_action("udev")
        self._picked = None
        self.wiz.restart()
        self.win.go("keys")

    def _export(self) -> None:
        from ..devices.userdefs import export_definition
        self._read_form()
        self._read_protocols()
        path, _f = QtWidgets.QFileDialog.getSaveFileName(self, _("newdev.export"), f"{self.model.id or 'device'}.json",
                                                         "JSON (*.json)")
        if path:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(export_definition(self.model.to_entry()))


# ================================================================ usage catalogue
#: Narrowest catalogue card; the grid adds a column each time another one fits.
CARD_MIN_WIDTH = 290


class AddUsagePage(Page):
    """Catalogue of usages grouped by category, with search and compatibility badges."""

    page_id = "add-usage"

    def build(self) -> None:
        bar = QtWidgets.QHBoxLayout()
        self.search = QtWidgets.QLineEdit()
        self.search.setPlaceholderText(_("catalog.search"))
        self.search.setToolTip(_("catalog.search.tip"))
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(lambda _t: self.refresh())
        self.search.setMinimumWidth(260)
        bar.addWidget(self.search, 1)
        self.body.addLayout(bar)
        # filters on their own row so long translations never squeeze the search field
        filters = QtWidgets.QHBoxLayout()
        self.compat_only = QtWidgets.QCheckBox(_("catalog.compat_only"))
        self.compat_only.setToolTip(_("catalog.compat_only.tip"))
        self.compat_only.toggled.connect(lambda _c: self.refresh())
        filters.addWidget(self.compat_only)
        filters.addStretch(1)
        filters.addWidget(button(_("tray.advanced").rstrip("."), _("catalog.advanced.tip"), self.win.advanced_setup))
        self.body.addLayout(filters)
        self.box = QtWidgets.QVBoxLayout()
        self.box.setSpacing(8)
        self.body.addLayout(self.box)
        self.body.addStretch(1)

    def refresh(self) -> None:
        clear_layout(self.box)
        groups = catalog(self.app.usages.all(), self.win.ctx(), self.search.text())
        shown = 0
        for cat, title, cards in groups:
            if self.compat_only.isChecked():
                cards = [c for c in cards if c.state in ("ready", "configured", "missing_dependency")]
            if not cards:
                continue
            self.box.addWidget(wrap_label(f"<span style='font-size:13pt'><b>{_esc(title)}</b></span>"
                                          f" &nbsp;<small>{_esc(_('ucat.' + cat + '.sub'))}</small>", rich=True))
            grid = ResponsiveGrid(min_column=CARD_MIN_WIDTH, max_columns=4)   # columns follow the width
            grid.set_widgets([self._card(c) for c in cards])
            shown += len(cards)
            self.box.addWidget(grid)
        if not shown:
            self.box.addWidget(EmptyState(_("catalog.empty"), _("catalog.empty.hint")))

    def _card(self, c) -> QtWidgets.QWidget:
        card = Card()
        card.setMinimumWidth(CARD_MIN_WIDTH)
        top = QtWidgets.QHBoxLayout()
        top.addWidget(wrap_label(f"<b>{_esc(c.title)}</b>", rich=True), 1)
        top.addWidget(BadgeLabel(c.badge), 0, qflag("AlignmentFlag", "AlignTop"))
        card.body.addLayout(top)
        card.body.addWidget(wrap_label(c.description))
        card.body.addWidget(_muted(c.requirements))
        if c.compat:
            card.body.addWidget(BadgeRow(c.compat, max_badge_width=CARD_MIN_WIDTH - 40))
        b = button(_("catalog.reconfigure") if c.configured else _("catalog.setup"),
                   _("catalog.setup.tip", usage=c.title), lambda u=c.id: self.win.open_usage_wizard(u),
                   primary=not c.configured)
        b.setEnabled(c.can_start)
        card.body.addWidget(b, 0, qflag("AlignmentFlag", "AlignLeft"))
        return card
