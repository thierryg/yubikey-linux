"""Linux distribution detection from ``/etc/os-release`` (os-release(5))."""

from __future__ import annotations

import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from ..core.fsutil import read_text

#: Distribution families the configurator supports. Each family maps to one
#: package manager and one PAM layout.
FAMILIES = ("debian", "fedora", "rhel", "gentoo")

#: os-release ``ID`` / ``ID_LIKE`` tokens mapped to a family, in priority order.
_ID_TO_FAMILY = [
    ("linuxmint", "debian"), ("ubuntu", "debian"), ("debian", "debian"),
    ("pop", "debian"), ("elementary", "debian"), ("zorin", "debian"),
    ("fedora", "fedora"),
    ("rhel", "rhel"), ("centos", "rhel"), ("rocky", "rhel"), ("almalinux", "rhel"), ("ol", "rhel"),
    ("gentoo", "gentoo"),
]

#: Distributions officially tested (ID values).
SUPPORTED_IDS = ("debian", "ubuntu", "linuxmint", "fedora", "rhel", "rocky", "almalinux",
                 "centos", "gentoo")


@dataclass(frozen=True)
class DistroInfo:
    """Identity of the running distribution."""

    id: str
    name: str
    version_id: str = ""
    id_like: List[str] = field(default_factory=list)
    pretty_name: str = ""
    family: str = "unknown"

    @property
    def supported(self) -> bool:
        """``True`` when the family is one of :data:`FAMILIES`."""
        return self.family in FAMILIES

    @property
    def major_version(self) -> int:
        """Integer major version (0 when unknown, e.g. Gentoo rolling)."""
        try:
            return int(self.version_id.split(".")[0])
        except (ValueError, IndexError):
            return 0

    def to_dict(self) -> Dict[str, object]:
        """JSON representation."""
        return {"id": self.id, "name": self.name, "version_id": self.version_id,
                "id_like": list(self.id_like), "pretty_name": self.pretty_name,
                "family": self.family, "supported": self.supported}


def parse_os_release(text: str) -> Dict[str, str]:
    """Parse os-release content (shell-like ``KEY=value`` lines)."""
    out: Dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        try:
            parts = shlex.split(value)
            out[key.strip()] = parts[0] if parts else ""
        except ValueError:
            out[key.strip()] = value.strip().strip("\"'")
    return out


def family_of(os_id: str, id_like: List[str]) -> str:
    """Map an ``ID`` plus ``ID_LIKE`` list to a supported family."""
    for token in [os_id] + list(id_like):
        for key, fam in _ID_TO_FAMILY:
            if token == key:
                return fam
    return "unknown"


def detect_distro(os_release_path: Optional[str] = None) -> DistroInfo:
    """Detect the distribution.

    Looks at ``os_release_path``, then ``/etc/os-release``, then
    ``/usr/lib/os-release`` as mandated by os-release(5).
    """
    candidates = [os_release_path] if os_release_path else ["/etc/os-release", "/usr/lib/os-release"]
    text = None
    for c in candidates:
        if c and Path(c).exists():
            text = read_text(c)
            break
    data = parse_os_release(text or "")
    os_id = data.get("ID", "linux").lower()
    like = data.get("ID_LIKE", "").lower().split()
    return DistroInfo(id=os_id, name=data.get("NAME", "Linux"),
                      version_id=data.get("VERSION_ID", ""), id_like=like,
                      pretty_name=data.get("PRETTY_NAME", data.get("NAME", "Linux")),
                      family=family_of(os_id, like))
