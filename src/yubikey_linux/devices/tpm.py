"""TPM detection from sysfs (``/sys/class/tpm``)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import List

from ..core.capability import Capability, CapabilitySet, CapabilityState
from .model import SecurityDevice

SYSFS_TPM = "/sys/class/tpm"


def _read(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


class TpmDetector:
    """Detects TPM chips; ``root`` can point to a fake sysfs for tests."""

    def __init__(self, root: str = SYSFS_TPM, dev_root: str = "/dev") -> None:
        self.root = Path(root)
        self.dev_root = Path(dev_root)

    def list(self) -> List[SecurityDevice]:
        """One :class:`SecurityDevice` per ``tpmN`` entry."""
        if not self.root.is_dir():
            return []
        out: List[SecurityDevice] = []
        for name in sorted(os.listdir(self.root)):
            if not name.startswith("tpm") or name.startswith("tpmrm"):
                continue
            base = self.root / name
            major = _read(base / "tpm_version_major")
            desc = _read(base / "device" / "description")
            hid = _read(base / "device" / "hid") or _read(base / "device" / "modalias")
            version = "2.0" if major == "2" else "1.2" if major == "1" else "unknown"
            caps = CapabilitySet()
            caps.set(Capability("tpm2", CapabilityState.AVAILABLE if version == "2.0"
                                else CapabilityState.UNSUPPORTED, "sysfs",
                                f"TPM {version}"))
            rm = self.dev_root / name.replace("tpm", "tpmrm")
            node = rm if rm.exists() else self.dev_root / name
            accessible = node.exists() and os.access(node, os.R_OK | os.W_OK)
            notes = f"device node {node}" + ("" if accessible else " (no access: add user to group 'tss')")
            out.append(SecurityDevice(
                id=f"tpm:{name}", vendor=desc or "TPM", model=f"TPM {version}" + (f" ({hid})" if hid else ""),
                category="trusted_platform", transport="tpm", confidence="sysfs",
                firmware=_read(base / "device" / "firmware_version"), capabilities=caps, notes=notes))
        return out
