"""XDG autostart entry for the tray icon (freedesktop Desktop Application Autostart)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

from .. import APP_ID, APP_NAME
from ..core.fsutil import atomic_write, read_text, xdg_dir

DESKTOP_FILE = f"{APP_ID}-tray.desktop"


def render_entry(exec_cmd: str = "yubikey-linux-tray") -> str:
    """Content of the autostart ``.desktop`` file."""
    return "\n".join([
        "[Desktop Entry]",
        "Type=Application",
        f"Name={APP_NAME} (tray)",
        "Comment=Hardware security key status and configurator shortcut",
        f"Exec={exec_cmd}",
        f"Icon={APP_ID}",
        "Terminal=false",
        "Categories=Utility;Security;",
        "X-GNOME-Autostart-enabled=true",
        "X-GNOME-Autostart-Delay=5",
        "",
    ])


class AutostartManager:
    """Enables or disables the tray icon at login for the current user."""

    def __init__(self, config_home: Optional[Path] = None) -> None:
        self.path = Path(config_home or xdg_dir("config")) / "autostart" / DESKTOP_FILE

    def enabled(self) -> bool:
        """``True`` when the entry exists and is not hidden."""
        text = read_text(self.path)
        return bool(text) and "Hidden=true" not in text and "X-GNOME-Autostart-enabled=false" not in text

    def enable(self, exec_cmd: str = "yubikey-linux-tray") -> Path:
        """Create the entry; return its path."""
        atomic_write(self.path, render_entry(exec_cmd), 0o644)
        return self.path

    def disable(self) -> None:
        """Remove the entry (idempotent)."""
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass
