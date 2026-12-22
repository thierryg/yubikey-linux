"""File-system helpers: atomic writes, backups and safe reads.

Configuration files touched by the configurator (PAM stacks, ssh_config,
gpg-agent.conf, udev rules) are always written atomically -- write to a
temporary file in the same directory, ``fsync``, then ``rename`` -- so a crash
can never leave a half-written PAM file behind.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import time
from pathlib import Path
from typing import Optional, Union

PathLike = Union[str, os.PathLike]


def read_text(path: PathLike, default: Optional[str] = None) -> Optional[str]:
    """Read a UTF-8 text file; return ``default`` when it does not exist."""
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return default


def operator_owner(path: PathLike) -> Optional[tuple]:
    """``(uid, gid)`` of the invoking user when running as root under sudo/pkexec
    and ``path`` lies in that user's home; ``None`` otherwise.

    Files the configurator creates in a user's home while elevated (mixed
    root/user plans) must belong to that user, not to root.
    """
    if os.geteuid() != 0:
        return None
    import pwd
    pw = None
    try:
        if os.environ.get("SUDO_USER"):
            pw = pwd.getpwnam(os.environ["SUDO_USER"])
        elif os.environ.get("PKEXEC_UID"):
            pw = pwd.getpwuid(int(os.environ["PKEXEC_UID"]))
    except (KeyError, ValueError):
        return None
    if pw is None or pw.pw_uid == 0:
        return None
    home = os.path.realpath(pw.pw_dir)
    target = os.path.realpath(str(path))
    if target == home or not target.startswith(home.rstrip("/") + "/"):
        return None
    return pw.pw_uid, pw.pw_gid


def _mkdirs(directory: Path, owner: Optional[tuple]) -> None:
    """``mkdir -p`` that gives new directories to ``owner``."""
    missing = []
    d = directory
    while not d.exists():
        missing.append(d)
        d = d.parent
    directory.mkdir(parents=True, exist_ok=True)
    if owner:
        for d in missing:
            os.chown(d, *owner)


def atomic_write(path: PathLike, content: str, mode: Optional[int] = None) -> None:
    """Atomically replace ``path`` with ``content``.

    The permission bits (and ownership when running as root) of an existing
    file are preserved; ``mode`` applies to a new file or overrides them.
    """
    path = Path(path)
    owner = operator_owner(path)
    _mkdirs(path.parent, owner)
    st = None
    try:
        st = path.stat()
    except FileNotFoundError:
        pass
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        if mode is not None:
            os.chmod(tmp, mode)
        elif st is not None:
            os.chmod(tmp, st.st_mode & 0o7777)
        if st is not None and os.geteuid() == 0:
            os.chown(tmp, st.st_uid, st.st_gid)
        elif st is None and owner:
            os.chown(tmp, *owner)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def backup_file(path: PathLike, backup_dir: Optional[PathLike] = None) -> Optional[Path]:
    """Copy ``path`` to a timestamped backup; return the backup path.

    Returns ``None`` when ``path`` does not exist. Backups go next to the file
    (``name.ykl-YYYYmmddHHMMSS.bak``) unless ``backup_dir`` is given.
    """
    src = Path(path)
    if not src.exists():
        return None
    stamp = time.strftime("%Y%m%d%H%M%S")
    target_dir = Path(backup_dir) if backup_dir else src.parent
    target_dir.mkdir(parents=True, exist_ok=True)
    dst = target_dir / f"{src.name}.ykl-{stamp}.bak"
    n = 1
    while dst.exists():
        dst = target_dir / f"{src.name}.ykl-{stamp}-{n}.bak"
        n += 1
    shutil.copy2(src, dst)
    if os.geteuid() == 0:                     # keep the original owner (user files edited while elevated)
        st = src.stat()
        os.chown(dst, st.st_uid, st.st_gid)
    return dst


def is_writable(path: PathLike) -> bool:
    """``True`` when ``path`` (or its nearest existing parent) is writable."""
    p = Path(path)
    while not p.exists():
        if p.parent == p:
            return False
        p = p.parent
    return os.access(p, os.W_OK)


def xdg_dir(kind: str, home: Optional[PathLike] = None) -> Path:
    """Return an XDG base directory (``config``, ``state``, ``data``, ``cache``).

    Honors ``XDG_*_HOME`` and falls back to the specification defaults.
    """
    defaults = {"config": ".config", "state": ".local/state",
                "data": ".local/share", "cache": ".cache"}
    if kind not in defaults:
        raise ValueError(f"unknown XDG directory kind: {kind}")
    env = os.environ.get(f"XDG_{kind.upper()}_HOME")
    if env and home is None:
        return Path(env)
    return Path(home or Path.home()) / defaults[kind]
