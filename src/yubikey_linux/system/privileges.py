"""Privilege helpers: detect root, build elevated command lines."""

from __future__ import annotations

import os
import shutil
import sys
from typing import List, Optional, Sequence


def is_root() -> bool:
    """``True`` when running with effective UID 0."""
    return os.geteuid() == 0


def invoking_user() -> str:
    """Login name of the human operator, even under ``sudo``/``pkexec``."""
    for var in ("SUDO_USER", "PKEXEC_UID"):
        val = os.environ.get(var)
        if val:
            if var == "PKEXEC_UID":
                import pwd
                try:
                    return pwd.getpwuid(int(val)).pw_name
                except (KeyError, ValueError):
                    continue
            return val
    import pwd
    return pwd.getpwuid(os.getuid()).pw_name


def elevate_argv(argv: Sequence[str], graphical: bool = False) -> Optional[List[str]]:
    """Return ``argv`` prefixed by ``pkexec`` (GUI) or ``sudo`` (terminal).

    Returns ``argv`` unchanged when already root, ``None`` when no elevation
    helper is installed.
    """
    if is_root():
        return list(argv)
    if graphical and shutil.which("pkexec"):
        return ["pkexec"] + list(argv)
    if shutil.which("sudo"):
        return ["sudo"] + list(argv)
    if shutil.which("pkexec"):
        return ["pkexec"] + list(argv)
    return None


def root_command(args: Sequence[str]) -> List[str]:
    """argv re-running this CLI with ``args`` under sudo/pkexec.

    sudo and pkexec reset the environment, so ``PYTHONPATH`` (used by the
    installed launchers) is lost: prefer the installed root launcher declared
    in the polkit policy (``<prefix>/bin/yubikey-linux-root``), else pass the
    package location explicitly through ``env``.
    """
    import os
    from pathlib import Path
    pkg_parent = Path(__file__).resolve().parent.parent.parent        # .../lib (or src)
    launcher = pkg_parent.parent / "bin" / "yubikey-linux-root"
    if launcher.is_file() and os.access(launcher, os.X_OK):
        return [str(launcher)] + list(args)
    return ["env", f"PYTHONPATH={pkg_parent}", "PYTHONDONTWRITEBYTECODE=1",
            sys.executable, "-B", "-m", "yubikey_linux"] + list(args)


def self_command(*args: str) -> List[str]:
    """argv re-invoking this package's CLI with the current interpreter."""
    return [sys.executable, "-m", "yubikey_linux"] + list(args)
