"""Tests for yubikey_linux.system.privileges."""

import sys
import types

import pytest

from yubikey_linux.system import privileges as P


@pytest.mark.parametrize("uid,root", [(0, True), (1000, False)])
def test_is_root(monkeypatch, uid, root):
    monkeypatch.setattr(P.os, "geteuid", lambda: uid)
    assert P.is_root() is root


def _which(available):
    return lambda prog: f"/usr/bin/{prog}" if prog in available else None


@pytest.mark.parametrize("graphical,available,expected", [
    (False, {"sudo", "pkexec"}, ["sudo", "x", "y"]),
    (True, {"sudo", "pkexec"}, ["pkexec", "x", "y"]),
    (True, {"sudo"}, ["sudo", "x", "y"]),
    (False, {"pkexec"}, ["pkexec", "x", "y"]),
    (True, {"pkexec"}, ["pkexec", "x", "y"]),
    (False, set(), None),
    (True, set(), None),
])
def test_elevate_argv(monkeypatch, graphical, available, expected):
    monkeypatch.setattr(P.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(P.shutil, "which", _which(available))
    assert P.elevate_argv(("x", "y"), graphical=graphical) == expected


def test_elevate_argv_root_unchanged(monkeypatch):
    monkeypatch.setattr(P.os, "geteuid", lambda: 0)
    monkeypatch.setattr(P.shutil, "which", lambda p: pytest.fail("which must not be called"))
    assert P.elevate_argv(("x",)) == ["x"]


def _pwd(monkeypatch, table, current_uid=1000):
    fake = types.SimpleNamespace(getpwuid=lambda uid: types.SimpleNamespace(pw_name=table[uid]))
    monkeypatch.setitem(sys.modules, "pwd", fake)
    monkeypatch.setattr(P.os, "getuid", lambda: current_uid)


def test_invoking_user_sudo(monkeypatch):
    monkeypatch.setenv("SUDO_USER", "alice")
    monkeypatch.setenv("PKEXEC_UID", "1001")
    assert P.invoking_user() == "alice"


def test_invoking_user_pkexec(monkeypatch):
    monkeypatch.delenv("SUDO_USER", raising=False)
    monkeypatch.setenv("PKEXEC_UID", "1001")
    _pwd(monkeypatch, {1001: "bob", 0: "root"})
    assert P.invoking_user() == "bob"


@pytest.mark.parametrize("val", ["notanumber", "4242"])
def test_invoking_user_bad_pkexec_falls_back(monkeypatch, val):
    monkeypatch.delenv("SUDO_USER", raising=False)
    monkeypatch.setenv("PKEXEC_UID", val)
    _pwd(monkeypatch, {1000: "carol"})
    assert P.invoking_user() == "carol"


def test_invoking_user_plain(monkeypatch):
    monkeypatch.delenv("SUDO_USER", raising=False)
    monkeypatch.delenv("PKEXEC_UID", raising=False)
    _pwd(monkeypatch, {1000: "dave"})
    assert P.invoking_user() == "dave"


def test_self_command():
    assert P.self_command("udev", "install") == [sys.executable, "-m", "yubikey_linux", "udev", "install"]
