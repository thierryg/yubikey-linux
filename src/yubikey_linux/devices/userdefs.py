"""User device definitions (``devices.d``).

An operator can declare a key or HSM that the packaged knowledge base does
not know, without editing the installed ``devices.json``:

* ``/etc/yubikey-linux/devices.d/*.json`` -- system-wide (written by an admin);
* ``~/.config/yubikey-linux/devices.d/*.json`` -- per user (written by the GUI
  "Add support for a new device" wizard).

Each file holds one device entry (same schema as an element of
``devices.json["devices"]``) or ``{"devices": [entry, ...]}``. Files are read
in name order; the user directory comes last so it wins. Under ``sudo`` or
``pkexec`` the *invoking* user's directory is used, so a ``udev install`` run
as root still sees the definitions the user created.
"""

from __future__ import annotations

import json
import os
import pwd
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .. import APP_ID
from ..core.fsutil import atomic_write, xdg_dir

SYSTEM_DIR = Path("/etc") / APP_ID / "devices.d"
#: Top-level keys of an exported definition that are not part of the entry.
_EXPORT_META = ("$schema_note",)


def user_dir() -> Path:
    """Per-user ``devices.d`` of the human operator (even when elevated)."""
    from ..system.privileges import invoking_user
    name = invoking_user()
    try:
        me = pwd.getpwuid(os.getuid()).pw_name
    except KeyError:  # pragma: no cover - container without passwd entry
        me = name
    if name != me:
        try:
            return xdg_dir("config", pwd.getpwnam(name).pw_dir) / APP_ID / "devices.d"
        except KeyError:  # pragma: no cover
            pass
    return xdg_dir("config") / APP_ID / "devices.d"


def default_dirs() -> List[Path]:
    """Directories searched for user definitions, lowest priority first."""
    return [SYSTEM_DIR, user_dir()]


def read_definitions(folder: Path) -> Tuple[List[Tuple[Dict[str, Any], Path]], List[str]]:
    """Read every ``*.json`` of ``folder``.

    :returns: ``([(entry, file), ...], ["<file>: <problem>", ...])``. Schema
        validation is left to :func:`~yubikey_linux.devices.knowledge.validate_entry`.
    """
    entries: List[Tuple[Dict[str, Any], Path]] = []
    errors: List[str] = []
    try:
        files = sorted(p for p in Path(folder).glob("*.json") if p.is_file())
    except OSError as exc:
        return [], [f"{folder}: {exc}"]
    for path in files:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError) as exc:
            errors.append(f"{path}: cannot read: {exc}")
            continue
        except json.JSONDecodeError as exc:
            errors.append(f"{path}: invalid JSON: {exc.msg} (line {exc.lineno})")
            continue
        items = data.get("devices") if isinstance(data, dict) and "devices" in data else [data]
        if not isinstance(items, list):
            errors.append(f"{path}: 'devices' must be a list")
            continue
        for item in items:
            if isinstance(item, dict):
                item = {k: v for k, v in item.items() if k not in _EXPORT_META}
            entries.append((item, path))
    return entries, errors


class UserDeviceStore:
    """Read/write access to one ``devices.d`` directory (one file per device)."""

    def __init__(self, folder: Optional[Path] = None) -> None:
        self.folder = Path(folder) if folder else user_dir()

    def path_for(self, device_id: str) -> Path:
        """File of ``device_id``."""
        if "/" in device_id or device_id.startswith("."):
            raise ValueError(f"invalid device id: {device_id!r}")
        return self.folder / f"{device_id}.json"

    def list(self) -> List[Dict[str, Any]]:
        """Entries stored in this directory (invalid files skipped)."""
        return [e for e, _p in read_definitions(self.folder)[0] if isinstance(e, dict)]

    def save(self, entry: Dict[str, Any], categories: Optional[Dict[str, str]] = None) -> Path:
        """Validate and write ``entry`` (mode 0644: a definition is not secret).

        :raises ValueError: with every schema problem when the entry is invalid.
        """
        from .knowledge import validate_entry
        problems = validate_entry(entry, categories)
        if problems:
            raise ValueError("; ".join(problems))
        path = self.path_for(entry["id"])
        atomic_write(path, json.dumps(entry, indent=2, ensure_ascii=False) + "\n", 0o644)
        return path

    def delete(self, device_id: str) -> bool:
        """Remove the definition of ``device_id``; ``True`` when a file was removed."""
        try:
            self.path_for(device_id).unlink()
            return True
        except FileNotFoundError:
            return False


def export_definition(entry: Dict[str, Any]) -> str:
    """JSON text of ``entry`` ready to be contributed to the packaged ``devices.json``."""
    out = {"$schema_note": "yubikey-linux device definition: add this object to the 'devices' list of "
                           "src/yubikey_linux/data/devices.json (or drop the file in devices.d)."}
    out.update(entry)
    return json.dumps(out, indent=2, ensure_ascii=False) + "\n"
