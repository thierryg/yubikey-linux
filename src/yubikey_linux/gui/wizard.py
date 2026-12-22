"""Qt usage wizard generated from a usage's :class:`OptionSpec` list.

Steps: introduction (what it does, prerequisites with fixes, risks, how to
undo) -> options (one widget per visible option with its explanation,
default and inline validation; secrets use hidden fields and are never
stored) -> review (human-readable plan: files with diffs, commands, root,
backups) -> apply (progress and log) -> test & finish (tests, what changed,
how to revert). Plans that need root or an interactive terminal (PIN, touch)
are executed by the CLI in a terminal window, which elevates with sudo;
other plans are applied in-process.
"""

from __future__ import annotations

import html
import subprocess
from typing import Any, Dict, Optional

from ..core.errors import YklError
from ..i18n import _
from ..i18n.content import choice_label, option_help, option_label, value_text
from ..usages.base import OptionSpec, UsageState
from .pagemodels import PlanReview, option_problems, prerequisites, result_lines, status_badge, usage_risk
from .qt import QtCore, QtGui, QtWidgets, exec_
from .terminal import terminal_argv
from .viewmodels import WizardModel
from .widgets import (BadgeLabel, CheckList, HelpPanel, StepWizard, button, clear_layout, mono_font, qflag,
                      wrap_label)


def _esc(s) -> str:
    return html.escape("" if s is None else str(s))


def _widget_for(spec: OptionSpec, value: Any, usage_id: str = ""):
    """Create the editor widget of one option and return ``(widget, getter, change_signal)``.

    Choice values are shown with their human, translated label; the raw value is the item data.
    """
    W = QtWidgets
    role = QtCore.Qt.ItemDataRole.UserRole if hasattr(QtCore.Qt, "ItemDataRole") else QtCore.Qt.UserRole
    if spec.kind == "bool":
        # the option name is the row label (an empty form label makes Qt mis-size the row)
        w = W.QCheckBox(_("settings.enable"))
        w.setChecked(bool(value))
        return w, w.isChecked, w.toggled
    if spec.kind == "choice":
        w = W.QComboBox()
        for c in spec.choices:
            w.addItem(choice_label(usage_id, spec, c), c)
            w.setItemData(w.count() - 1, str(c), QtCore.Qt.ItemDataRole.ToolTipRole
                          if hasattr(QtCore.Qt, "ItemDataRole") else QtCore.Qt.ToolTipRole)
        if value in spec.choices:
            w.setCurrentIndex(list(spec.choices).index(value))
        return w, w.currentData, w.currentIndexChanged
    if spec.kind == "multichoice":
        w = W.QListWidget()
        w.setMaximumHeight(min(160, 22 * len(spec.choices) + 8))
        for c in spec.choices:
            it = W.QListWidgetItem(choice_label(usage_id, spec, c))
            it.setData(role, c)
            it.setToolTip(str(c))
            it.setFlags(it.flags() | QtCore.Qt.ItemFlag.ItemIsUserCheckable if hasattr(QtCore.Qt, "ItemFlag")
                        else it.flags() | QtCore.Qt.ItemIsUserCheckable)
            checked = c in (value or [])
            st = QtCore.Qt.CheckState if hasattr(QtCore.Qt, "CheckState") else QtCore.Qt
            it.setCheckState(st.Checked if checked else st.Unchecked)
            w.addItem(it)

        def get():
            st = QtCore.Qt.CheckState if hasattr(QtCore.Qt, "CheckState") else QtCore.Qt
            return [w.item(i).data(role) for i in range(w.count()) if w.item(i).checkState() == st.Checked]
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


class UsageWizard(QtWidgets.QDialog):
    """Guided configuration of one usage: intro -> options -> review -> apply -> test & finish.

    The right-hand help panel follows the current step (F1 or "?" toggles it).
    State lives in :class:`~.viewmodels.WizardModel` and the helpers of
    :mod:`.pagemodels`; this class only renders them.
    """

    STEPS = ("intro", "options", "review", "apply", "finish")

    def __init__(self, app, usage_id: str, advanced: bool = False, parent=None) -> None:
        super().__init__(parent)
        self.app = app
        self.ctx = app.context()
        self.usage = app.usage(usage_id)
        self.advanced = advanced
        self.model = WizardModel(self.usage, self.ctx, advanced)
        self.plan = None
        self.applied = False
        self.result_ok: Optional[bool] = None
        self.open_history = False
        self.setWindowTitle(_("gui.wizard.title", usage=_(self.usage.title_key)))
        self.resize(1000, 680)
        root = QtWidgets.QHBoxLayout(self)
        main = QtWidgets.QVBoxLayout()
        head = QtWidgets.QHBoxLayout()
        head.addWidget(wrap_label(f"<span style='font-size:15pt'><b>{_esc(_(self.usage.title_key))}</b></span><br>"
                                  f"{_esc(_(self.usage.description_key))}", rich=True), 1)
        self.help_btn = QtWidgets.QToolButton()
        self.help_btn.setText("?")
        self.help_btn.setCheckable(True)
        self.help_btn.setChecked(True)
        self.help_btn.setToolTip(_("help.toggle"))
        self.help_btn.toggled.connect(lambda on: self.help.setVisible(on))
        head.addWidget(self.help_btn, 0, qflag("AlignmentFlag", "AlignTop"))
        main.addLayout(head)
        self.wiz = StepWizard("usage", finish_text=_("wizard.close"))
        self.wiz.validator = self._validate
        self.wiz.on_enter = self._enter
        self.wiz.finished.connect(self.accept)
        self.wiz.add_step("intro", _("gui.wizard.intro"), self._intro_page())
        self.wiz.add_step("options", _("gui.wizard.options"), self._options_page())
        self.wiz.add_step("review", _("gui.wizard.plan"), self._review_page())
        self.wiz.add_step("apply", _("gui.wizard.apply"), self._apply_page())
        self.wiz.add_step("finish", _("wizard.step.finish"), self._finish_page())
        self.cancel_btn = button(_("wizard.cancel"), _("wizard.cancel.tip"), self.reject)
        self.wiz.extra.addWidget(self.cancel_btn)
        main.addWidget(self.wiz, 1)
        root.addLayout(main, 3)
        self.help = HelpPanel()
        self.help.closed.connect(lambda: self.help_btn.setChecked(False))
        root.addWidget(self.help, 1)
        self.wiz.step_changed.connect(self.help.set_context)
        sc = QtWidgets.QShortcut(QtGui.QKeySequence("F1"), self) if hasattr(QtWidgets, "QShortcut") \
            else QtGui.QShortcut(QtGui.QKeySequence("F1"), self)
        sc.activated.connect(self.help_btn.toggle)
        self._getters: Dict[str, Any] = {}
        self._errors: Dict[str, QtWidgets.QLabel] = {}
        self._build_options()
        self.wiz.go_to(0)

    # ---- step 1: introduction ------------------------------------------
    def _intro_page(self):
        page = QtWidgets.QWidget()
        lay = QtWidgets.QVBoxLayout(page)
        st = self.usage.status(self.ctx)
        lay.addWidget(wrap_label(f"<b>{_esc(_('wizard.intro.state'))}</b>", rich=True))
        lay.addWidget(BadgeLabel(status_badge(st.state.value, _("ustate." + st.state.value))))
        if st.details:
            lay.addWidget(wrap_label("<ul>" + "".join(f"<li>{_esc(d)}</li>" for d in st.details) + "</ul>", rich=True))
        lay.addWidget(wrap_label(f"<b>{_esc(_('wizard.intro.prereq'))}</b>", rich=True))
        self.prereq = CheckList()
        self.prereq.fix_requested.connect(self._fix)
        self.prereq.set_items(prerequisites(self.usage, self.ctx))
        lay.addWidget(self.prereq)
        lay.addWidget(wrap_label(f"<b>{_esc(_('wizard.intro.risks'))}</b><br>{_esc(usage_risk(self.usage))}", rich=True))
        lay.addWidget(wrap_label(f"<b>{_esc(_('wizard.intro.undo'))}</b><br>{_esc(_('wizard.undo'))}", rich=True))
        if self.advanced:
            lay.addWidget(wrap_label(f"<i>{_esc(_('gui.wizard.advanced_intro'))}</i>", rich=True))
        lay.addStretch(1)
        return page

    def _fix(self, action: str) -> None:
        if action.startswith("deps"):
            run_in_terminal(["yubikey-linux", "deps", "install", "--usage", self.usage.id])
            self.app.dependencies(refresh=True)
            self.ctx = self.app.context()
            self.prereq.set_items(prerequisites(self.usage, self.ctx))
        elif action == "plug":
            QtWidgets.QMessageBox.information(self, _("check.how"), _("prereq.key.how"))
            self.ctx = self.app.context()
            self.prereq.set_items(prerequisites(self.usage, self.ctx))

    # ---- step 2: options -------------------------------------------------
    def _options_page(self):
        page = QtWidgets.QWidget()
        lay = QtWidgets.QVBoxLayout(page)
        lay.addWidget(wrap_label(_("wizard.options.intro")))
        holder = QtWidgets.QWidget()
        self.form = QtWidgets.QFormLayout(holder)
        self.form.setRowWrapPolicy(QtWidgets.QFormLayout.RowWrapPolicy.WrapLongRows
                                   if hasattr(QtWidgets.QFormLayout, "RowWrapPolicy")
                                   else QtWidgets.QFormLayout.WrapLongRows)
        lay.addWidget(holder)
        self.no_options = wrap_label(_("wizard.options.none"))
        lay.addWidget(self.no_options)
        lay.addStretch(1)
        return page

    def _build_options(self) -> None:
        while self.form.rowCount():
            self.form.removeRow(0)
        self._getters.clear()
        self._errors.clear()
        visible = self.model.visible()
        self.no_options.setVisible(not visible)
        for spec in visible:
            uid = self.usage.id
            label_text, help_text = option_label(uid, spec), option_help(uid, spec)
            w, getter, signal = _widget_for(spec, self.model.values.get(spec.name), uid)
            w.setToolTip(help_text or label_text)
            w.setAccessibleName(label_text)
            self._getters[spec.name] = getter
            if spec.kind in ("choice", "bool", "multichoice"):
                signal.connect(lambda *_a, n=spec.name: self._changed(n))
            else:
                signal.connect(lambda *_a: self._validate_inline())
            holder = QtWidgets.QWidget()          # a widget (not a bare layout) keeps row heights tight
            box = QtWidgets.QVBoxLayout(holder)
            box.setContentsMargins(0, 0, 0, 0)
            box.setSpacing(2)
            box.addWidget(w)
            extra = []
            if help_text:
                extra.append(_esc(help_text))
            if spec.default not in (None, "", []) and spec.kind != "secret":
                extra.append(_esc(_("wizard.option.default", value=value_text(uid, spec, spec.default))))
            if spec.kind == "secret":
                extra.append(_esc(_("wizard.option.secret")))
            if extra:
                h = wrap_label("<br>".join(extra), rich=True)
                h.setObjectName("muted")
                box.addWidget(h)
            err = wrap_label("")
            err.setStyleSheet("color:#c62828; font-weight:600;")
            err.hide()
            box.addWidget(err)
            self._errors[spec.name] = err
            label = f"<b>{_esc(label_text)}</b>" + (" *" if spec.required and spec.kind != "bool" else "")
            self.form.addRow(label, holder)
        self._validate_inline()

    def _collect(self) -> None:
        for name, getter in self._getters.items():
            self.model.set(name, getter())

    def _validate_inline(self) -> Dict[str, str]:
        self._collect()
        problems = option_problems(self.model.visible(), self.model.values)
        for name, lbl in self._errors.items():
            msg = problems.get(name, "")
            lbl.setText("\u2716 " + msg if msg else "")
            lbl.setVisible(bool(msg))
        return problems

    def _changed(self, name: str) -> None:
        self._collect()
        QtCore.QTimer.singleShot(0, self._build_options)

    # ---- step 3: review ----------------------------------------------------
    def _review_page(self):
        page = QtWidgets.QWidget()
        lay = QtWidgets.QVBoxLayout(page)
        self.review_lbl = wrap_label("", rich=True, selectable=True)
        lay.addWidget(self.review_lbl)
        self.plan_view = QtWidgets.QPlainTextEdit()
        self.plan_view.setReadOnly(True)
        self.plan_view.setFont(mono_font())
        self.plan_view.setMinimumHeight(200)
        self.plan_view.setToolTip(_("review.diff.tip"))
        lay.addWidget(self.plan_view, 1)
        lay.addStretch(0)          # keeps the summary at the top when there is no diff to show
        return page

    def _build_review(self) -> None:
        self._collect()
        try:
            self.plan = self.app.plan(self.usage.id, self.model.raw(), self.ctx)
        except YklError as exc:
            self.plan = None
            self.review_lbl.setText(f"<p style='color:#c62828'><b>\u2716 {_esc(_('gui.wizard.failed', error=exc.message))}"
                                    f"</b></p>" + (f"<p>{_esc(exc.hint)}</p>" if exc.hint else ""))
            self.plan_view.setPlainText("")
            return
        r = PlanReview.from_plan(self.plan)
        parts = [f"<p><b>{_esc(r.summary)}</b></p>"]
        if r.warnings:
            parts.append("".join(f"<p style='color:#ef6c00'>\u26a0 {_esc(w)}</p>" for w in r.warnings))
        parts.append(f"<p><b>{_esc(_('review.exec'))}</b> {_esc(r.execution_note())}"
                     + (f"<br>\U0001f512 {_esc(_('gui.wizard.root'))}" if r.root else "")
                     + (f"<br>\u2328 {_esc(_('gui.wizard.interactive'))}" if r.interactive else "") + "</p>")
        if r.files:
            parts.append(f"<p><b>{_esc(_('review.files', count=len(r.files)))}</b></p><ul>" +
                         "".join(f"<li><code>{_esc(p)}</code></li>" for p, _d in r.files) + "</ul>")
        if r.commands:
            parts.append(f"<p><b>{_esc(_('review.commands', count=len(r.commands)))}</b></p><ul>" +
                         "".join(f"<li><code>{_esc(c)}</code></li>" for c in r.commands) + "</ul>")
        if r.manual_steps:
            parts.append(f"<p><b>{_esc(_('review.manual'))}</b></p><ul>" +
                         "".join(f"<li>{_esc(m)}</li>" for m in r.manual_steps) + "</ul>")
        parts.append(f"<p><b>{_esc(_('review.backup.title'))}</b> {_esc(_('review.backup'))}</p>")
        if r.files:
            parts.append(f"<p><b>{_esc(_('review.diff'))}</b></p>")
        self.review_lbl.setText("".join(parts))
        self.plan_view.setVisible(bool(r.files))
        self.plan_view.setPlainText("\n".join(f"### {p}\n{d}" for p, d in r.files))

    # ---- step 4: apply -----------------------------------------------------
    def _apply_page(self):
        page = QtWidgets.QWidget()
        lay = QtWidgets.QVBoxLayout(page)
        self.apply_intro = wrap_label("")
        lay.addWidget(self.apply_intro)
        self.apply_btn = button(_("wizard.apply_now"), _("wizard.apply_now.tip"), self._do_apply, primary=True)
        lay.addWidget(self.apply_btn, 0, qflag("AlignmentFlag", "AlignLeft"))
        self.progress = QtWidgets.QProgressBar()
        self.progress.setRange(0, 1)
        self.progress.setValue(0)
        self.progress.setToolTip(_("wizard.progress.tip"))
        lay.addWidget(self.progress)
        self.result_view = QtWidgets.QPlainTextEdit()
        self.result_view.setReadOnly(True)
        self.result_view.setFont(mono_font())
        self.result_view.setToolTip(_("wizard.log.tip"))
        lay.addWidget(self.result_view, 1)
        return page

    def _do_apply(self) -> None:
        self.apply_btn.setEnabled(False)
        self.progress.setRange(0, 0)
        self.result_view.setPlainText(_("wizard.applying"))
        QtWidgets.QApplication.processEvents()
        text = self._apply()
        self.progress.setRange(0, 1)
        self.progress.setValue(1)
        self.result_view.setPlainText(text)
        self.applied = True

    # ---- step 5: test & finish ---------------------------------------------
    def _finish_page(self):
        page = QtWidgets.QWidget()
        lay = QtWidgets.QVBoxLayout(page)
        self.finish_lbl = wrap_label("", rich=True, selectable=True)
        lay.addWidget(self.finish_lbl)
        self.tests_box = QtWidgets.QVBoxLayout()
        lay.addLayout(self.tests_box)
        row = QtWidgets.QHBoxLayout()
        row.addWidget(button(_("wizard.retest"), _("wizard.retest.tip"), self._run_tests))
        row.addWidget(button(_("wizard.open_history"), _("wizard.open_history.tip"), self._history))
        row.addStretch(1)
        lay.addLayout(row)
        lay.addStretch(1)
        return page

    def _history(self) -> None:
        self.open_history = True
        self.accept()

    def _run_tests(self) -> None:
        clear_layout(self.tests_box)
        try:
            res = self.app.test(self.usage.id, self.model.raw(), self.app.context())
        except YklError as exc:
            self.tests_box.addWidget(wrap_label(_("gui.wizard.failed", error=exc.message)))
            return
        if not res:
            self.tests_box.addWidget(wrap_label(_("installed.test.none")))
        for b, text in result_lines(res):
            r = QtWidgets.QHBoxLayout()
            r.addWidget(BadgeLabel(b))
            r.addWidget(wrap_label(text), 1)
            self.tests_box.addLayout(r)

    def _build_finish(self) -> None:
        ok = self.result_ok
        head = (_("gui.wizard.success") if ok else _("wizard.finish.failed")) if ok is not None \
            else _("wizard.finish.notapplied")
        col = "#2e7d32" if ok else "#c62828" if ok is False else "#ef6c00"
        changes = ""
        if self.plan is not None and self.plan.changes:
            changes = "<ul>" + "".join(f"<li><code>{_esc(c.describe())}</code></li>" for c in self.plan.changes) + "</ul>"
        self.finish_lbl.setText(
            f"<p style='color:{col}'><b>{_esc(head)}</b></p>"
            f"<p><b>{_esc(_('wizard.finish.changed'))}</b></p>{changes or '<p>-</p>'}"
            f"<p><b>{_esc(_('wizard.finish.test'))}</b><br><code>yubikey-linux usage test {_esc(self.usage.id)}</code></p>"
            f"<p><b>{_esc(_('wizard.finish.revert'))}</b><br>{_esc(_('wizard.finish.revert.text'))}<br>"
            f"<code>yubikey-linux usage revert {_esc(self.usage.id)}</code></p>"
            f"<p><b>{_esc(_('wizard.finish.tests'))}</b></p>")
        self._run_tests()

    # ---- navigation ----------------------------------------------------------
    def _enter(self, index: int) -> None:
        step = self.STEPS[index]
        if hasattr(self, "cancel_btn"):
            self.cancel_btn.setVisible(step != "finish")
        if step == "review":
            self._build_review()
        elif step == "apply":
            empty = self.plan is None or self.plan.empty
            self.apply_intro.setText(_("usage.nothing_to_apply") if empty else _("wizard.apply.intro"))
            self.apply_btn.setEnabled(not empty and not self.applied)
        elif step == "finish":
            self._build_finish()

    def _validate(self, index: int) -> str:
        step = self.STEPS[index]
        if step == "intro" and self.usage.status(self.ctx).state is UsageState.UNSUPPORTED:
            return _("wizard.v.unsupported")
        if step == "options" and self._validate_inline():
            return _("wizard.v.fix_options")
        if step == "review" and self.plan is None:
            return _("wizard.v.plan")
        if step == "apply" and not self.applied and self.plan is not None and not self.plan.empty:
            return _("wizard.v.apply")
        return ""

    def _apply(self) -> str:
        if self.plan is None or self.plan.empty:
            self.result_ok = None
            return _("usage.nothing_to_apply")
        needs_terminal = self.plan.requires_root or any(getattr(c, "interactive", False) for c in self.plan.changes)
        if needs_terminal:
            cmd = ["yubikey-linux", "usage", "apply", self.usage.id] + self.model.cli_args()
            rc = run_in_terminal(cmd)
            self.result_ok = rc == 0
            return (_("gui.wizard.success") if rc == 0 else _("gui.wizard.failed", error=f"exit {rc}")) + \
                "\n\n$ " + " ".join(cmd)
        try:
            tx = self.app.apply(self.plan)
        except YklError as exc:
            self.result_ok = False
            return _("gui.wizard.failed", error=str(exc))
        self.result_ok = True
        return "\n".join([_("gui.wizard.success"), _("usage.applied", id=tx)])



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
            pre = uid in (preselect or [])      # opt-in: nothing is ticked for the user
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
