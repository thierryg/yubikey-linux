"""Persistent user settings (``~/.config/yubikey-linux/settings.json``)."""

from __future__ import annotations

import json
import logging
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any, Dict, Optional

from .. import APP_ID
from .errors import ValidationError
from .fsutil import atomic_write, read_text, xdg_dir

log = logging.getLogger(__name__)


@dataclass
class Settings:
    """User preferences. Unknown keys in the file are ignored (forward compatible)."""

    language: str = ""                 # empty = follow the session locale
    refresh_interval: float = 2.0      # seconds between USB scans
    notifications: bool = True         # desktop notifications on plug/unplug
    autostart_tray: bool = False       # mirrored by the XDG autostart entry
    api_port: int = 8765               # local API port (bound to 127.0.0.1)
    pam_authfile: str = "/etc/Yubico/u2f_keys"
    advanced_mode: bool = False        # show advanced options in wizards
    extra: Dict[str, Any] = field(default_factory=dict)

    def validate(self) -> None:
        """Raise :class:`ValidationError` on out-of-range values."""
        try:
            interval = float(self.refresh_interval)
        except (TypeError, ValueError):
            raise ValidationError("refresh_interval must be a number") from None
        if not 0.5 <= interval <= 60:
            raise ValidationError("refresh_interval must be between 0.5 and 60 seconds")
        try:
            port = int(self.api_port)
        except (TypeError, ValueError):
            raise ValidationError("api_port must be an integer") from None
        if not 1024 <= port <= 65535:
            raise ValidationError("api_port must be between 1024 and 65535")


class SettingsStore:
    """Loads and saves :class:`Settings` atomically."""

    def __init__(self, path: Optional[Path] = None) -> None:
        self.path = Path(path) if path else xdg_dir("config") / APP_ID / "settings.json"

    def load(self) -> Settings:
        """Return stored settings, or defaults when missing or corrupted."""
        text = read_text(self.path)
        if not text:
            return Settings()
        try:
            raw = json.loads(text)
        except json.JSONDecodeError:
            log.warning("settings file %s is corrupted; using defaults", self.path)
            return Settings()
        if not isinstance(raw, dict):
            log.warning("settings file %s is not a JSON object; using defaults", self.path)
            return Settings()
        known = {f.name for f in fields(Settings)}
        s = Settings(**{k: v for k, v in raw.items() if k in known})
        try:
            s.validate()
        except ValidationError as exc:
            log.warning("invalid settings (%s); using defaults", exc)
            return Settings()
        return s

    def save(self, settings: Settings) -> None:
        """Validate and persist ``settings`` (mode 0600)."""
        settings.validate()
        atomic_write(self.path, json.dumps(asdict(settings), indent=2) + "\n", 0o600)
