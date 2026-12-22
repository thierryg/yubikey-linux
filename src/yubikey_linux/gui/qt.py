"""Qt binding compatibility shim: PyQt6 first, then PyQt5.

Exposes ``QtCore``, ``QtGui``, ``QtWidgets``, ``Signal``, ``QT_API`` and
helpers that hide the enum-scoping differences between Qt 5 and Qt 6.
"""

from __future__ import annotations

try:  # pragma: no cover - depends on the host
    from PyQt6 import QtCore, QtGui, QtWidgets  # type: ignore  # noqa: F401
    from PyQt6.QtCore import pyqtSignal as Signal  # type: ignore
    QT_API = "PyQt6"
except ImportError:  # pragma: no cover
    try:
        from PyQt5 import QtCore, QtGui, QtWidgets  # type: ignore
        from PyQt5.QtCore import pyqtSignal as Signal  # type: ignore
        QT_API = "PyQt5"
    except ImportError as exc:
        raise ImportError("PyQt6 or PyQt5 is required for the GUI and tray "
                          "(Debian/Ubuntu: python3-pyqt5, Fedora/RHEL: python3-qt5, Gentoo: dev-python/pyqt6)") from exc


def exec_(obj) -> int:
    """``exec()`` (Qt 6) or ``exec_()`` (Qt 5)."""
    return obj.exec() if hasattr(obj, "exec") else obj.exec_()


def enum(scope: str, name: str):
    """Resolve ``QtCore.Qt.AlignmentFlag.AlignLeft`` / ``Qt.AlignLeft`` style enums."""
    base = QtCore.Qt
    scoped = getattr(base, scope, None)
    if scoped is not None and hasattr(scoped, name):
        return getattr(scoped, name)
    return getattr(base, name)


def icon(theme_names, fallback_path: str = "") -> "QtGui.QIcon":
    """The bundled file icon when given (always available), else the first theme icon found."""
    if fallback_path:
        ic = QtGui.QIcon(fallback_path)
        if not ic.isNull():
            return ic
    for n in theme_names:
        ic = QtGui.QIcon.fromTheme(n)
        if not ic.isNull():
            return ic
    return QtGui.QIcon()
