"""Qt wizard generated from a usage's :class:`OptionSpec` list.

Pages: introduction (state, missing dependencies) -> options (one widget
per visible option, rebuilt when a choice changes) -> plan review (with
diffs) -> apply. Plans that need root or an interactive terminal (PIN,
touch) are executed by the CLI in a terminal window, which elevates with
sudo; other plans are applied in-process.
"""

from __future__ import annotations

import subprocess
from typing import Any, Dict

from ..core.errors import YklError
from ..i18n import _
from ..usages.base import OptionSpec, UsageState
from .qt import QtCore, QtWidgets, exec_
from .terminal import terminal_argv
from .viewmodels import WizardModel


def _widget_for(spec: OptionSpec, value: Any):
    """Create the editor widget of one option and return ``(widget, getter, change_signal)``."""
    W = QtWidgets
    if spec.kind == "bool":
        w = W.QCheckBox(spec.label)
        w.setChecked(bool(value))
        return w, w.isChecked, w.toggled
    if spec.kind == "choice":
        w = W.QComboBox()
        w.addItems(list(spec.choices))
        if value in spec.choices:
            w.setCurrentText(value)
        return w, w.currentText, w.currentTextChanged
    if spec.kind == "multichoice":
        w = W.QListWidget()
        w.setMaximumHeight(min(160, 22 * len(spec.choices) + 8))
        for c in spec.choices:
            it = W.QListWidgetItem(c)
            it.setFlags(it.flags() | QtCore.Qt.ItemFlag.ItemIsUserCheckable if hasattr(QtCore.Qt, "ItemFlag")
                        else it.flags() | QtCore.Qt.ItemIsUserCheckable)
            checked = c in (value or [])
            st = QtCore.Qt.CheckState if hasattr(QtCore.Qt, "CheckState") else QtCore.Qt
            it.setCheckState(st.Checked if checked else st.Unchecked)
            w.addItem(it)

        def get():
            st = QtCore.Qt.CheckState if hasattr(QtCore.Qt, "CheckState") else QtCore.Qt
            return [w.item(i).text() for i in range(w.count()) if w.item(i).checkState() == st.Checked]
        return w, get, w.itemChanged
    if spec.kind == "int":
        w = W.QSpinBox()
        w.setRange(-1, 100000)
        w.setValue(int(value or 0))
        return w, w.value, w.valueChanged
    w = W.QLineEdit("" if value is None else str(value))
    if spec.kind == "secret":
        w.setEchoMode(W.QLineEdit.EchoMode.Password if hasattr(W.QLineEdit, "EchoMode") else W.QLineEdit.Password)
    return w, w.text, w.textChanged


class UsageWizard(QtWidgets.QWizard):
    """Guided configuration of one usage."""

    def __init__(self, app, usage_id: str, advanced: bool = False, parent=None) -> None:
        super().__init__(parent)
        self.app = app
        self.ctx = app.context()
        self.usage = app.usage(usage_id)
        self.model = WizardModel(self.usage, self.ctx, advanced)
        self.plan = None
        self.setWindowTitle(_("gui.wizard.title", usage=_(self.usage.title_key)))
        self.resize(760, 560)
        self.addPage(self._intro_page(advanced))
        self.options_page = QtWidgets.QWizardPage()
        self.options_page.setTitle(_("gui.wizard.options"))
        scroll = QtWidgets.QScrollArea()
        scroll.setWidgetResizable(True)
        inner = QtWidgets.QWidget()
        self.form = QtWidgets.QFormLayout(inner)
        scroll.setWidget(inner)
        QtWidgets.QVBoxLayout(self.options_page).addWidget(scroll)
        self.addPage(self.options_page)
        self.plan_page = QtWidgets.QWizardPage()
        self.plan_page.setTitle(_("gui.wizard.plan"))
        lay = QtWidgets.QVBoxLayout(self.plan_page)
        self.plan_view = QtWidgets.QPlainTextEdit()
        self.plan_view.setReadOnly(True)
        from .qt import QtGui
        mono = QtGui.QFontDatabase.systemFont(QtGui.QFontDatabase.SystemFont.FixedFont
                                              if hasattr(QtGui.QFontDatabase, "SystemFont") else QtGui.QFontDatabase.FixedFont)
        self.plan_view.setFont(mono)
        self.plan_note = QtWidgets.QLabel()
        self.plan_note.setWordWrap(True)
        lay.addWidget(self.plan_view)
        lay.addWidget(self.plan_note)
        self.addPage(self.plan_page)
        self.result_page = QtWidgets.QWizardPage()
        self.result_page.setTitle(_("gui.wizard.result"))
        self.result_view = QtWidgets.QPlainTextEdit()
        self.result_view.setReadOnly(True)
        QtWidgets.QVBoxLayout(self.result_page).addWidget(self.result_view)
        self.addPage(self.result_page)
        self.currentIdChanged.connect(self._on_page)
        self._getters: Dict[str, Any] = {}
        self._build_options()

    def _intro_page(self, advanced: bool):
        page = QtWidgets.QWizardPage()
        page.setTitle(_(self.usage.title_key))
        lay = QtWidgets.QVBoxLayout(page)
        st = self.usage.status(self.ctx)
        text = f"<p>{_(self.usage.description_key)}</p><p><b>{_('ustate.' + st.state.value)}</b></p>"
        if st.missing:
            text += "<p>" + _("wizard.missing", deps=", ".join(st.missing)) + "</p>"
        if st.details:
            text += "<ul>" + "".join(f"<li>{d}</li>" for d in st.details) + "</ul>"
        if advanced:
            text += f"<p><i>{_('gui.wizard.advanced_intro')}</i></p>"
        lbl = QtWidgets.QLabel(text)
        lbl.setWordWrap(True)
        lay.addWidget(lbl)
        if st.state is UsageState.MISSING_DEPENDENCY:
            btn = QtWidgets.QPushButton(_("gui.install_missing"))
            btn.clicked.connect(lambda: run_in_terminal(["yubikey-linux", "deps", "install"]))
            lay.addWidget(btn)
        lay.addStretch(1)
        return page

    def _build_options(self) -> None:
        while self.form.rowCount():
            self.form.removeRow(0)
        self._getters.clear()
        for spec in self.model.visible():
            w, getter, signal = _widget_for(spec, self.model.values.get(spec.name))
            w.setToolTip(spec.help)
            self._getters[spec.name] = getter
            if spec.kind in ("choice", "bool", "multichoice"):
                signal.connect(lambda *_a, n=spec.name: self._changed(n))
            label = "" if spec.kind == "bool" else spec.label + (" *" if spec.required else "")
            self.form.addRow(label, w)
            if spec.help:
                h = QtWidgets.QLabel(f"<small>{spec.help}</small>")
                h.setWordWrap(True)
                sp = QtWidgets.QSizePolicy
                pol = sp.Policy if hasattr(sp, "Policy") else sp
                h.setSizePolicy(pol.Preferred, pol.MinimumExpanding)
                h.setMinimumHeight(h.heightForWidth(480))
                self.form.addRow("", h)

    def _collect(self) -> None:
        for name, getter in self._getters.items():
            self.model.set(name, getter())

    def _changed(self, name: str) -> None:
        self._collect()
        QtCore.QTimer.singleShot(0, self._build_options)

    def _on_page(self, page_id: int) -> None:
        if self.page(page_id) is self.plan_page:
            self._collect()
            try:
                self.plan = self.app.plan(self.usage.id, self.model.raw(), self.ctx)
                text = self.plan.render()
                for c in self.plan.changes:
                    pv = c.preview()
                    if pv != c.describe():
                        text += "\n\n" + pv
                self.plan_view.setPlainText(text)
                notes = []
                if self.plan.requires_root:
                    notes.append(_("gui.wizard.root"))
                if any(getattr(c, "interactive", False) for c in self.plan.changes):
                    notes.append(_("gui.wizard.interactive"))
                self.plan_note.setText("\n".join(notes))
            except YklError as exc:
                self.plan = None
                self.plan_view.setPlainText(str(exc))
                self.plan_note.setText(_("gui.wizard.failed", error=exc.message))
        elif self.page(page_id) is self.result_page:
            self.result_view.setPlainText(self._apply())

    def _apply(self) -> str:
        if self.plan is None or self.plan.empty:
            return _("usage.nothing_to_apply")
        needs_terminal = self.plan.requires_root or any(getattr(c, "interactive", False) for c in self.plan.changes)
        if needs_terminal:
            cmd = ["yubikey-linux", "usage", "apply", self.usage.id] + self.model.cli_args()
            rc = run_in_terminal(cmd)
            return (_("gui.wizard.success") if rc == 0 else _("gui.wizard.failed", error=f"exit {rc}")) + \
                "\n\n$ " + " ".join(cmd)
        try:
            tx = self.app.apply(self.plan)
        except YklError as exc:
            return _("gui.wizard.failed", error=str(exc))
        lines = [_("gui.wizard.success"), _("usage.applied", id=tx), ""]
        for r in self.app.test(self.usage.id, self.model.raw(), self.ctx):
            lines.append(f"[{'skip' if r.skipped else 'ok' if r.ok else 'FAIL'}] {r.name} {r.detail}")
        return "\n".join(lines)


def run_in_terminal(cmd) -> int:
    """Run ``cmd`` in a terminal window and wait; returns its exit status."""
    argv = terminal_argv(cmd)
    if argv is None:
        QtWidgets.QMessageBox.warning(None, _("gui.error"), "No terminal emulator found. Run:\n" + " ".join(cmd))
        return 127
    try:
        return subprocess.call(argv)
    except OSError as exc:
        QtWidgets.QMessageBox.critical(None, _("gui.error"), str(exc))
        return 126


class AdvancedSetupDialog(QtWidgets.QDialog):
    """Advanced *guided* setup: choose several usages, then run their wizards in sequence."""

    #: Recommended order for a workstation (most impactful first).
    RECOMMENDED = ["fido2", "openpgp", "pam", "sudo-hardening", "lock-on-removal", "ssh", "git-signing",
                   "sshd-hardening", "browser", "sysctl-hardening", "audit-rules", "usbguard"]

    def __init__(self, app, parent=None, preselect=None) -> None:
        super().__init__(parent)
        self.app = app
        self.setWindowTitle(_("gui.advanced.title"))
        self.resize(640, 600)
        lay = QtWidgets.QVBoxLayout(self)
        lay.addWidget(QtWidgets.QLabel(_("gui.advanced.pick")))
        intro = QtWidgets.QLabel(_("gui.wizard.advanced_intro"))
        intro.setWordWrap(True)
        lay.addWidget(intro)
        self.list = QtWidgets.QListWidget()
        ctx = app.context()
        order = self.RECOMMENDED + [u.id for u in app.usages.all() if u.id not in self.RECOMMENDED]
        st_enum = QtCore.Qt.CheckState if hasattr(QtCore.Qt, "CheckState") else QtCore.Qt
        flag = QtCore.Qt.ItemFlag.ItemIsUserCheckable if hasattr(QtCore.Qt, "ItemFlag") else QtCore.Qt.ItemIsUserCheckable
        for uid in order:
            u = app.usage(uid)
            st = u.status(ctx).state.value
            it = QtWidgets.QListWidgetItem(f"{_(u.title_key)}   [{_('ustate.' + st)}]")
            it.setData(256, uid)
            it.setFlags(it.flags() | flag)
            pre = (uid in (preselect or [])) or (preselect is None and st == "ready" and uid in self.RECOMMENDED[:6])
            it.setCheckState(st_enum.Checked if pre else st_enum.Unchecked)
            it.setToolTip(_(u.description_key))
            self.list.addItem(it)
        lay.addWidget(self.list)
        bb = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.StandardButton.Ok |
                                        QtWidgets.QDialogButtonBox.StandardButton.Cancel
                                        if hasattr(QtWidgets.QDialogButtonBox, "StandardButton") else
                                        QtWidgets.QDialogButtonBox.Ok | QtWidgets.QDialogButtonBox.Cancel)
        bb.accepted.connect(self.accept)
        bb.rejected.connect(self.reject)
        lay.addWidget(bb)

    def selected(self):
        st_enum = QtCore.Qt.CheckState if hasattr(QtCore.Qt, "CheckState") else QtCore.Qt
        return [self.list.item(i).data(256) for i in range(self.list.count())
                if self.list.item(i).checkState() == st_enum.Checked]

    def run(self) -> None:
        if exec_(self):
            for uid in self.selected():
                exec_(UsageWizard(self.app, uid, advanced=True, parent=self.parent()))
