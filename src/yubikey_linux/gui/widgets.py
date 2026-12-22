"""Reusable widgets of the guided GUI: badges, cards, page header, help panel, checklists, step wizard.

Only presentation lives here; the content comes from :mod:`.pagemodels`,
:mod:`.navigation` and :mod:`.helpcontent`. Colors are taken from the palette
(``palette(...)`` in the style sheet) so light and dark themes both work;
state colors are always paired with a symbol and a text.
"""

from __future__ import annotations

import html
from typing import Callable, List, Optional, Sequence

from ..data import DATA_DIR
from ..i18n import _
from .helpcontent import help_html
from .navigation import page_header
from .pagemodels import Badge, CheckItem
from .qt import QtCore, QtGui, QtWidgets, Signal, enum

ICON_DIR = DATA_DIR / "icons"

STYLE = """
QListWidget#sidebar { border: none; background: palette(base); padding: 4px; }
QListWidget#sidebar::item { border-radius: 6px; margin: 1px 2px; }
QListWidget#sidebar::item:selected { background: palette(highlight); }
QFrame#card { border: 1px solid palette(mid); border-radius: 8px; background: palette(base); }
QFrame#ctaCard { border: 1px solid palette(mid); border-radius: 10px; background: palette(base); }
QFrame#ctaCard:hover { border: 1px solid palette(highlight); }
QFrame#guide { border: 1px solid palette(midlight); border-radius: 8px; background: palette(alternate-base); }
QFrame#helpPanel { border-left: 1px solid palette(mid); background: palette(alternate-base); }
QLabel#pageTitle { font-size: 17pt; font-weight: 600; }
QLabel#cardTitle { font-size: 11.5pt; font-weight: 600; }
QLabel#stepCurrent { font-weight: 700; color: palette(highlighted-text); background: palette(highlight);
                     border-radius: 10px; padding: 3px 10px; }
QLabel#stepOther { border: 1px solid palette(mid); border-radius: 10px; padding: 3px 10px; }
QPushButton#primary { font-weight: 600; padding: 6px 14px; }
QPlainTextEdit#mono, QTextBrowser#mono { font-family: monospace; }
"""


# ================================================================ small helpers
def qflag(scope: str, name: str):
    """Qt enum value working with PyQt5 and PyQt6."""
    return enum(scope, name)


def tinted_pixmap(ic: QtGui.QIcon, size: int, color: QtGui.QColor) -> QtGui.QPixmap:
    """``ic`` rendered at ``size`` and recolored with ``color`` (keeps the alpha channel):
    readable on a selection highlight whatever the icon's own color."""
    pm = ic.pixmap(size, size)
    if pm.isNull():
        return pm
    out = QtGui.QPixmap(pm.size())
    out.setDevicePixelRatio(pm.devicePixelRatio())
    out.fill(QtGui.QColor(0, 0, 0, 0))
    p = QtGui.QPainter(out)
    p.drawPixmap(0, 0, pm)
    mode = QtGui.QPainter.CompositionMode.CompositionMode_SourceIn if hasattr(QtGui.QPainter, "CompositionMode") \
        else QtGui.QPainter.CompositionMode_SourceIn
    p.setCompositionMode(mode)
    p.fillRect(out.rect(), color)
    p.end()
    return out


def wrap_label(text: str = "", rich: bool = False, obj: str = "", selectable: bool = False) -> QtWidgets.QLabel:
    """A word-wrapped label."""
    lbl = QtWidgets.QLabel(text)
    lbl.setWordWrap(True)
    lbl.setTextFormat(qflag("TextFormat", "RichText") if rich else qflag("TextFormat", "PlainText"))
    if obj:
        lbl.setObjectName(obj)
    if selectable:
        lbl.setTextInteractionFlags(qflag("TextInteractionFlag", "TextSelectableByMouse"))
    return lbl


def button(text: str, tooltip: str = "", slot: Optional[Callable] = None, primary: bool = False,
           icon_names: Sequence[str] = ()) -> QtWidgets.QPushButton:
    """A push button with a tooltip (every actionable control has one)."""
    b = QtWidgets.QPushButton(text)
    b.setToolTip(tooltip or text)
    b.setAccessibleName(text)
    if primary:
        b.setObjectName("primary")
        b.setDefault(False)
    if icon_names:
        b.setIcon(theme_icon(icon_names))
    if slot is not None:
        b.clicked.connect(lambda *_a: slot())
    return b


def theme_icon(names: Sequence[str], fallback: str = "") -> QtGui.QIcon:
    """Theme icon, else the bundled ``data/icons/<fallback>.svg``."""
    for n in names:
        ic = QtGui.QIcon.fromTheme(n)
        if not ic.isNull():
            return ic
    if fallback:
        path = ICON_DIR / f"{fallback}.svg"
        if path.exists():
            return QtGui.QIcon(str(path))
    return QtGui.QIcon()


def mono_font() -> QtGui.QFont:
    """System fixed-width font."""
    fd = QtGui.QFontDatabase
    return fd.systemFont(fd.SystemFont.FixedFont if hasattr(fd, "SystemFont") else fd.FixedFont)


def size_policy(h: str, v: str) -> QtWidgets.QSizePolicy:
    """``QSizePolicy`` from names (``Expanding``, ``Preferred``...)."""
    sp = QtWidgets.QSizePolicy
    pol = sp.Policy if hasattr(sp, "Policy") else sp
    return sp(getattr(pol, h), getattr(pol, v))


def scroll(widget: QtWidgets.QWidget) -> QtWidgets.QScrollArea:
    """Wrap ``widget`` in a frameless, resizable scroll area."""
    sa = QtWidgets.QScrollArea()
    sa.setWidgetResizable(True)
    sa.setFrameShape(QtWidgets.QFrame.Shape.NoFrame if hasattr(QtWidgets.QFrame, "Shape") else QtWidgets.QFrame.NoFrame)
    sa.setHorizontalScrollBarPolicy(qflag("ScrollBarPolicy", "ScrollBarAlwaysOff"))
    sa.setWidget(widget)
    return sa


def clear_layout(layout: QtWidgets.QLayout) -> None:
    """Delete every item of ``layout`` (widgets and nested layouts)."""
    while layout.count():
        item = layout.takeAt(0)
        w = item.widget()
        if w is not None:
            w.setParent(None)
            w.deleteLater()
        elif item.layout() is not None:
            clear_layout(item.layout())


def muted_color(palette: Optional[QtGui.QPalette] = None) -> str:
    """Secondary text color: 62 % text on the window background (readable in light and dark themes)."""
    pal = palette or QtWidgets.QApplication.palette()
    role = QtGui.QPalette.ColorRole if hasattr(QtGui.QPalette, "ColorRole") else QtGui.QPalette
    fg, bg = pal.color(role.WindowText), pal.color(role.Window)
    mix = [int(a * 0.62 + b * 0.38) for a, b in ((fg.red(), bg.red()), (fg.green(), bg.green()), (fg.blue(), bg.blue()))]
    return "#%02x%02x%02x" % tuple(mix)


def apply_style(app: QtWidgets.QApplication) -> None:
    """Install the application style sheet."""
    app.setStyleSheet(STYLE + f"QLabel#muted {{ color: {muted_color(app.palette())}; }}\n")


# ================================================================ flow layout
class FlowLayout(QtWidgets.QLayout):
    """Left-to-right layout that wraps (used for badges and chips)."""

    def __init__(self, parent=None, spacing: int = 6) -> None:
        super().__init__(parent)
        self._items: List[QtWidgets.QLayoutItem] = []
        self._spacing = spacing
        self.setContentsMargins(0, 0, 0, 0)

    def addItem(self, item):  # noqa: N802
        self._items.append(item)

    def count(self):
        return len(self._items)

    def itemAt(self, i):  # noqa: N802
        return self._items[i] if 0 <= i < len(self._items) else None

    def takeAt(self, i):  # noqa: N802
        return self._items.pop(i) if 0 <= i < len(self._items) else None

    def hasHeightForWidth(self):  # noqa: N802
        return True

    def heightForWidth(self, width):  # noqa: N802
        return self._layout(QtCore.QRect(0, 0, width, 0), True)

    def setGeometry(self, rect):  # noqa: N802
        super().setGeometry(rect)
        self._layout(rect, False)

    def sizeHint(self):  # noqa: N802
        return self.minimumSize()

    def minimumSize(self):  # noqa: N802
        size = QtCore.QSize()
        for it in self._items:
            size = size.expandedTo(it.minimumSize())
        return size

    def _layout(self, rect, test: bool) -> int:
        x, y, line_h = rect.x(), rect.y(), 0
        for it in self._items:
            hint = it.sizeHint()
            if it.hasHeightForWidth():
                hint = QtCore.QSize(hint.width(), max(hint.height(), it.heightForWidth(hint.width())))
            nx = x + hint.width() + self._spacing
            if nx - self._spacing > rect.right() and line_h > 0:
                x, y = rect.x(), y + line_h + self._spacing
                nx, line_h = x + hint.width() + self._spacing, 0
            if not test:
                it.setGeometry(QtCore.QRect(QtCore.QPoint(x, y), hint))
            x, line_h = nx, max(line_h, hint.height())
        return y + line_h - rect.y()


# ================================================================ badges
class ResponsiveGrid(QtWidgets.QWidget):
    """Grid of cards whose column count follows the available width
    (:func:`~yubikey_linux.gui.pagemodels.grid_columns`); columns share the width equally."""

    def __init__(self, min_column: int, max_columns: int, allowed: Optional[Sequence[int]] = None,
                 spacing: int = 10, align_top: bool = True, parent=None) -> None:
        super().__init__(parent)
        self.min_column, self.max_columns, self.allowed, self.spacing = min_column, max_columns, allowed, spacing
        self.align_top = align_top
        self.grid = QtWidgets.QGridLayout(self)
        self.grid.setContentsMargins(0, 0, 0, 0)
        self.grid.setSpacing(spacing)
        self.items: List[QtWidgets.QWidget] = []
        self.columns = 0

    def set_widgets(self, widgets: Sequence[QtWidgets.QWidget]) -> None:
        self.items = list(widgets)
        self.columns = 0
        self._relayout(self.width() or self.min_column * self.max_columns)

    def resizeEvent(self, event) -> None:  # noqa: N802 - Qt override
        super().resizeEvent(event)
        self._relayout(event.size().width())

    def _relayout(self, width: int) -> None:
        from .pagemodels import grid_columns
        n = grid_columns(width, self.min_column, self.max_columns, self.spacing, self.allowed)
        if n == self.columns:
            return
        self.columns = n
        while self.grid.count():
            self.grid.takeAt(0)
        for c in range(self.max_columns):
            self.grid.setColumnStretch(c, 1 if c < n else 0)
        for i, w in enumerate(self.items):
            if self.align_top:
                self.grid.addWidget(w, i // n, i % n, qflag("AlignmentFlag", "AlignTop"))
            else:
                self.grid.addWidget(w, i // n, i % n)


class BadgeLabel(QtWidgets.QLabel):
    """Filled pill: symbol + text in white on the state color (readable in light and dark themes)."""

    def __init__(self, badge: Badge, parent=None, max_width: Optional[int] = None) -> None:
        super().__init__(badge.label, parent)
        self.setStyleSheet(f"QLabel {{ background: {badge.color}; color: white; border-radius: 9px;"
                           f" padding: 2px 8px; font-weight: 600; }}")
        tip = badge.tooltip or badge.label
        if max_width:
            # elide inside the pill so it never runs past its card; the full text stays in the tooltip
            f = QtGui.QFont(self.font())
            f.setBold(True)
            mode = qflag("TextElideMode", "ElideRight")
            text = QtGui.QFontMetrics(f).elidedText(badge.label, mode, max_width - 22)
            if text != badge.label:
                self.setText(text)
                tip = badge.label if not badge.tooltip else f"{badge.label}\n{badge.tooltip}"
            self.setMaximumWidth(max_width)
        self.setToolTip(tip)
        self.setAccessibleName(badge.label)
        self.setSizePolicy(size_policy("Fixed", "Fixed"))


class BadgeRow(QtWidgets.QWidget):
    """Wrapping row of badges."""

    def __init__(self, badges: Sequence[Badge] = (), parent=None, max_badge_width: Optional[int] = None) -> None:
        super().__init__(parent)
        self.flow = FlowLayout(self)
        self.max_badge_width = max_badge_width
        self.set_badges(badges)

    def set_badges(self, badges: Sequence[Badge]) -> None:
        clear_layout(self.flow)
        for b in badges:
            self.flow.addWidget(BadgeLabel(b, max_width=self.max_badge_width))
        self.updateGeometry()


# ================================================================ cards
class Card(QtWidgets.QFrame):
    """Bordered block with a title and a vertical body."""

    def __init__(self, title: str = "", parent=None, obj: str = "card") -> None:
        super().__init__(parent)
        self.setObjectName(obj)
        self.body = QtWidgets.QVBoxLayout(self)
        self.body.setContentsMargins(14, 12, 14, 12)
        self.body.setSpacing(8)
        self.title = wrap_label(title, obj="cardTitle")
        if title:
            self.body.addWidget(self.title)


class CtaCard(QtWidgets.QFrame):
    """Big call-to-action card (icon, title, one line, button)."""

    clicked = Signal()

    def __init__(self, title: str, text: str, action: str, icon: QtGui.QIcon, tooltip: str = "", parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("ctaCard")
        lay = QtWidgets.QVBoxLayout(self)
        lay.setContentsMargins(14, 12, 14, 12)
        top = QtWidgets.QHBoxLayout()
        ic = QtWidgets.QLabel()
        ic.setPixmap(icon.pixmap(28, 28))
        top.addWidget(ic)
        self.title = wrap_label(title, obj="cardTitle")
        top.addWidget(self.title, 1)
        lay.addLayout(top)
        self.text = wrap_label(text)
        lay.addWidget(self.text, 1)
        self.button = button(action, tooltip or text, self.clicked.emit, primary=True)
        lay.addWidget(self.button, 0, qflag("AlignmentFlag", "AlignLeft"))
        self.setSizePolicy(size_policy("Expanding", "Preferred"))
        # never clip the button label (long translations): the card is at least as wide as it
        self.setMinimumWidth(max(150, self.button.sizeHint().width() + 28))


# ================================================================ page header
class PageHeaderWidget(QtWidgets.QWidget):
    """Title, purpose and the numbered "What you can do here" mini-guide."""

    def __init__(self, page_id: str, parent=None) -> None:
        super().__init__(parent)
        h = page_header(page_id)
        lay = QtWidgets.QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 4)
        lay.setSpacing(4)
        self.title = wrap_label(h.title, obj="pageTitle")
        lay.addWidget(self.title)
        self.purpose = wrap_label(h.purpose)
        lay.addWidget(self.purpose)
        if h.steps:
            guide = QtWidgets.QFrame()
            guide.setObjectName("guide")
            gl = QtWidgets.QVBoxLayout(guide)
            gl.setContentsMargins(12, 8, 12, 8)
            gl.setSpacing(2)
            gl.addWidget(wrap_label(f"<b>{html.escape(_('page.guide'))}</b>", rich=True))
            for i, s in enumerate(h.steps, 1):
                gl.addWidget(wrap_label(f"<b>{i}.</b>&nbsp;{html.escape(s)}", rich=True))
            lay.addWidget(guide)


# ================================================================ help panel
class HelpPanel(QtWidgets.QFrame):
    """Right-hand contextual help (toggled with the "?" button or F1)."""

    closed = Signal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("helpPanel")
        self.context = ""
        lay = QtWidgets.QVBoxLayout(self)
        lay.setContentsMargins(10, 8, 10, 8)
        top = QtWidgets.QHBoxLayout()
        top.addWidget(wrap_label(f"<b>{html.escape(_('help.panel'))}</b>", rich=True), 1)
        close = QtWidgets.QToolButton()
        close.setText("\u2715")
        close.setToolTip(_("help.close"))
        close.setAccessibleName(_("help.close"))
        close.clicked.connect(self.closed.emit)
        top.addWidget(close)
        lay.addLayout(top)
        self.view = QtWidgets.QTextBrowser()
        # documentation links are file:// URLs: open them with the desktop's viewer, never inside the panel
        self.view.setOpenLinks(False)
        self.view.anchorClicked.connect(lambda url: QtGui.QDesktopServices.openUrl(url))
        self.view.setFrameShape(QtWidgets.QFrame.Shape.NoFrame if hasattr(QtWidgets.QFrame, "Shape")
                                else QtWidgets.QFrame.NoFrame)
        lay.addWidget(self.view, 1)
        self.setMinimumWidth(240)
        self.setMaximumWidth(420)

    def set_context(self, context: str) -> None:
        """Show the help of ``context`` (a page id or ``page.step``)."""
        if context == self.context:
            return
        self.context = context
        self.view.setHtml(help_html(context))


# ================================================================ checklist
class CheckList(QtWidgets.QWidget):
    """Readiness / prerequisites list: badge, label, detail, command and an optional Fix button."""

    fix_requested = Signal(str)

    def __init__(self, parent=None, show_commands: bool = True) -> None:
        super().__init__(parent)
        self.grid = QtWidgets.QGridLayout(self)
        self.grid.setContentsMargins(0, 0, 0, 0)
        self.grid.setHorizontalSpacing(10)
        self.grid.setVerticalSpacing(6)
        self.grid.setColumnStretch(1, 1)
        self.show_commands = show_commands

    def set_items(self, items: Sequence[CheckItem]) -> None:
        clear_layout(self.grid)
        for r, it in enumerate(items):
            self.grid.addWidget(BadgeLabel(it.badge), r, 0, qflag("AlignmentFlag", "AlignTop"))
            text = f"<b>{html.escape(it.label)}</b>"
            if it.detail:
                text += f"<br>{html.escape(it.detail)}"
            if self.show_commands and it.command and not it.ok:
                text += f"<br><code>{html.escape(it.command)}</code>"
            self.grid.addWidget(wrap_label(text, rich=True, selectable=True), r, 1)
            if it.action and not it.ok:
                label = _("check.fix") if not it.action.startswith("page:") else _("check.open")
                if it.action == "plug":
                    label = _("check.how")
                b = button(label, _("check.fix.tip", item=it.label), lambda a=it.action: self.fix_requested.emit(a))
                self.grid.addWidget(b, r, 2, qflag("AlignmentFlag", "AlignTop"))


# ================================================================ step wizard
class StepBar(QtWidgets.QWidget):
    """``1 Plug in › 2 Identify › ...`` with the current step highlighted."""

    def __init__(self, titles: Sequence[str], parent=None) -> None:
        super().__init__(parent)
        self.flow = FlowLayout(self, spacing=4)
        self.titles = list(titles)
        self.set_current(0)

    def set_current(self, index: int) -> None:
        clear_layout(self.flow)
        for i, t in enumerate(self.titles):
            lbl = QtWidgets.QLabel(f"{i + 1}. {t}")
            lbl.setObjectName("stepCurrent" if i == index else "stepOther")
            lbl.setAccessibleName(_("wizard.step_of", n=i + 1, total=len(self.titles), title=t))
            self.flow.addWidget(lbl)
            if i < len(self.titles) - 1:
                self.flow.addWidget(QtWidgets.QLabel("\u203a"))
        self.updateGeometry()


class StepWizard(QtWidgets.QWidget):
    """Generic guided sequence: step bar, stacked step widgets, Back / Next buttons.

    Owners register steps with :meth:`add_step` and may set
    ``validator(index) -> str`` (non-empty = message that blocks Next) and
    ``on_enter(index)``. :attr:`step_changed` carries the help context
    ``<prefix>.<step id>``.
    """

    step_changed = Signal(str)
    finished = Signal()

    def __init__(self, prefix: str, parent=None, finish_text: str = "") -> None:
        super().__init__(parent)
        self.prefix = prefix
        self.ids: List[str] = []
        self.titles: List[str] = []
        self.validator: Optional[Callable[[int], str]] = None
        self.on_enter: Optional[Callable[[int], None]] = None
        self.finish_text = finish_text or _("wizard.finish")
        lay = QtWidgets.QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        self.bar = StepBar([])
        lay.addWidget(self.bar)
        self.stack = QtWidgets.QStackedWidget()
        lay.addWidget(self.stack, 1)
        self.message = wrap_label("")
        self.message.setStyleSheet("color: #c62828; font-weight: 600;")
        self.message.hide()
        lay.addWidget(self.message)
        nav = QtWidgets.QHBoxLayout()
        self.back = button("\u2039 " + _("wizard.back"), _("wizard.back.tip"), self.go_back)
        self.next = button(_("wizard.next") + " \u203a", _("wizard.next.tip"), self.go_next, primary=True)
        nav.addWidget(self.back)
        nav.addStretch(1)
        self.extra = QtWidgets.QHBoxLayout()
        nav.addLayout(self.extra)
        nav.addWidget(self.next)
        lay.addLayout(nav)

    def add_step(self, step_id: str, title: str, widget: QtWidgets.QWidget) -> None:
        self.ids.append(step_id)
        self.titles.append(title)
        self.stack.addWidget(scroll(widget))
        self.bar.titles = list(self.titles)
        self.bar.set_current(self.stack.currentIndex())

    @property
    def index(self) -> int:
        return self.stack.currentIndex()

    def context(self) -> str:
        return f"{self.prefix}.{self.ids[self.index]}" if self.ids else self.prefix

    def go_to(self, index: int) -> None:
        index = max(0, min(index, len(self.ids) - 1))
        self.stack.setCurrentIndex(index)
        self.bar.set_current(index)
        self.message.hide()
        self.back.setEnabled(index > 0)
        last = index == len(self.ids) - 1
        self.next.setText(self.finish_text if last else _("wizard.next") + " \u203a")
        if self.on_enter:
            self.on_enter(index)
        self.step_changed.emit(self.context())

    def go_back(self) -> None:
        self.go_to(self.index - 1)

    def go_next(self) -> None:
        msg = self.validator(self.index) if self.validator else ""
        if msg:
            self.message.setText(msg)
            self.message.show()
            return
        if self.index == len(self.ids) - 1:
            self.finished.emit()
            return
        self.go_to(self.index + 1)

    def restart(self) -> None:
        self.go_to(0)


class EmptyState(QtWidgets.QFrame):
    """Explains what to do when a list is empty."""

    def __init__(self, text: str = "", hint: str = "", parent=None) -> None:
        super().__init__(parent)
        lay = QtWidgets.QVBoxLayout(self)
        lay.setContentsMargins(6, 6, 6, 6)
        self.text = wrap_label(f"<b>{html.escape(text)}</b>", rich=True)
        self.hint = wrap_label(hint)
        lay.addWidget(self.text)
        lay.addWidget(self.hint)

    def set_text(self, text: str, hint: str = "") -> None:
        self.text.setText(f"<b>{html.escape(text)}</b>")
        self.hint.setText(hint)
        self.hint.setVisible(bool(hint))
