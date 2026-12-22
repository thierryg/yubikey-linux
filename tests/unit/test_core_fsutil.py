"""Tests for yubikey_linux.core.fsutil (all I/O inside tmp_path)."""

import os
import re
import stat

import pytest

from yubikey_linux.core import fsutil
from yubikey_linux.core.fsutil import atomic_write, backup_file, is_writable, read_text, xdg_dir


def test_read_text_missing_returns_default(tmp_path):
    assert read_text(tmp_path / "nope") is None
    assert read_text(tmp_path / "nope", "dflt") == "dflt"


def test_read_text_replaces_invalid_utf8(tmp_path):
    p = tmp_path / "f"
    p.write_bytes(b"ok\xff")
    assert read_text(p) == "ok\ufffd"


def test_read_text_directory_raises(tmp_path):
    with pytest.raises(IsADirectoryError):
        read_text(tmp_path)


def test_atomic_write_creates_parents(tmp_path):
    p = tmp_path / "a" / "b" / "c.conf"
    atomic_write(p, "hello\n")
    assert p.read_text() == "hello\n"


@pytest.mark.parametrize("mode", [0o600, 0o644, 0o640, 0o755])
def test_atomic_write_mode_new_file(tmp_path, mode):
    p = tmp_path / "f"
    atomic_write(p, "x", mode)
    assert stat.S_IMODE(p.stat().st_mode) == mode


@pytest.mark.parametrize("mode", [0o600, 0o640, 0o751])
def test_atomic_write_preserves_existing_mode(tmp_path, mode):
    p = tmp_path / "f"
    p.write_text("old")
    os.chmod(p, mode)
    atomic_write(p, "new")
    assert p.read_text() == "new" and stat.S_IMODE(p.stat().st_mode) == mode


def test_atomic_write_mode_overrides_existing(tmp_path):
    p = tmp_path / "f"
    p.write_text("old")
    os.chmod(p, 0o644)
    atomic_write(p, "new", 0o600)
    assert stat.S_IMODE(p.stat().st_mode) == 0o600


def test_atomic_write_replaces_inode_no_temp_left(tmp_path):
    p = tmp_path / "f"
    p.write_text("old")
    ino = p.stat().st_ino
    atomic_write(p, "new")
    assert p.stat().st_ino != ino
    assert [x.name for x in tmp_path.iterdir()] == ["f"]


def test_atomic_write_failure_cleans_temp(tmp_path, monkeypatch):
    p = tmp_path / "f"
    p.write_text("old")

    def boom(src, dst):
        raise OSError("disk full")
    monkeypatch.setattr(fsutil.os, "replace", boom)
    with pytest.raises(OSError):
        atomic_write(p, "new")
    assert p.read_text() == "old"
    assert [x.name for x in tmp_path.iterdir()] == ["f"]


def test_atomic_write_unicode(tmp_path):
    p = tmp_path / "f"
    atomic_write(p, "clé ✓")
    assert p.read_text(encoding="utf-8") == "clé ✓"


def test_backup_missing_returns_none(tmp_path):
    assert backup_file(tmp_path / "nope") is None


def test_backup_next_to_file(tmp_path):
    p = tmp_path / "conf"
    p.write_text("data")
    b = backup_file(p)
    assert b.parent == tmp_path and re.fullmatch(r"conf\.ykl-\d{14}\.bak", b.name)
    assert b.read_text() == "data"


def test_backup_custom_dir_and_collision(tmp_path, monkeypatch):
    monkeypatch.setattr(fsutil.time, "strftime", lambda fmt: "20260101000000")
    p = tmp_path / "conf"
    p.write_text("1")
    bdir = tmp_path / "bk"
    b1 = backup_file(p, bdir)
    b2 = backup_file(p, bdir)
    b3 = backup_file(p, bdir)
    assert b1.name == "conf.ykl-20260101000000.bak"
    assert b2.name == "conf.ykl-20260101000000-1.bak"
    assert b3.name == "conf.ykl-20260101000000-2.bak"


def test_is_writable(tmp_path):
    assert is_writable(tmp_path / "not" / "yet" / "there")
    ro = tmp_path / "ro"
    ro.mkdir()
    os.chmod(ro, 0o500)
    try:
        if os.geteuid() != 0:
            assert not is_writable(ro / "x")
    finally:
        os.chmod(ro, 0o700)


@pytest.mark.parametrize("kind,rel", [("config", ".config"), ("state", ".local/state"),
                                      ("data", ".local/share"), ("cache", ".cache")])
def test_xdg_defaults(tmp_path, monkeypatch, kind, rel):
    monkeypatch.delenv(f"XDG_{kind.upper()}_HOME", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    assert xdg_dir(kind) == tmp_path / rel
    assert xdg_dir(kind, home=tmp_path / "h") == tmp_path / "h" / rel


@pytest.mark.parametrize("kind", ["config", "state", "data", "cache"])
def test_xdg_env_override(tmp_path, monkeypatch, kind):
    monkeypatch.setenv(f"XDG_{kind.upper()}_HOME", str(tmp_path / "x"))
    assert xdg_dir(kind) == tmp_path / "x"
    # explicit home wins over the environment
    assert xdg_dir(kind, home=tmp_path) != tmp_path / "x"


def test_xdg_unknown_kind():
    with pytest.raises(ValueError):
        xdg_dir("runtime")
