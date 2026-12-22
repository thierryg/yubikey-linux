"""Architecture-dependent library directories (Debian multiarch vs. lib64)."""

from __future__ import annotations

import platform
import sysconfig


def multiarch_triplet() -> str:
    """Debian multiarch triplet of this machine (``x86_64-linux-gnu``, ``aarch64-linux-gnu``...)."""
    return sysconfig.get_config_var("MULTIARCH") or f"{platform.machine()}-linux-gnu"


#: ``/usr/lib/<triplet>`` -- where Debian/Ubuntu/Mint install shared libraries.
MULTIARCH_LIB = f"/usr/lib/{multiarch_triplet()}"
