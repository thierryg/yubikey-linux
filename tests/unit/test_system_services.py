"""Tests for yubikey_linux.system.services."""

import pytest

from yubikey_linux.core.runner import ScriptedRunner
from yubikey_linux.system import services as S
from yubikey_linux.system.services import ServiceManager, ServiceStatus, init_system


@pytest.mark.parametrize("isdir,which,exists,expected", [
    (True, False, False, "systemd"),
    (True, True, True, "systemd"),
    (False, True, False, "openrc"),
    (False, False, True, "openrc"),
    (False, False, False, "unknown"),
])
def test_init_system(monkeypatch, isdir, which, exists, expected):
    monkeypatch.setattr(S.os.path, "isdir", lambda p: isdir and p == "/run/systemd/system")
    monkeypatch.setattr(S.os.path, "exists", lambda p: exists and p == "/sbin/openrc-run")
    r = ScriptedRunner(programs=["rc-service"] if which else [])
    assert init_system(r) == expected


def test_manager_detects_init_when_not_given(monkeypatch):
    monkeypatch.setattr(S, "init_system", lambda runner: "openrc")
    assert ServiceManager(ScriptedRunner()).init == "openrc"


@pytest.mark.parametrize("active,enabled", [(0, 0), (0, 1), (3, 0), (3, 1)])
def test_systemd_status(active, enabled):
    r = ScriptedRunner().add(["systemctl", "is-active"], returncode=active)
    r.add(["systemctl", "is-enabled"], returncode=enabled)
    st = ServiceManager(r, init="systemd").status("pcscd.socket")
    assert st == ServiceStatus("pcscd.socket", active == 0, enabled == 0, "systemd")
    assert r.commands() == [["systemctl", "is-active", "--quiet", "pcscd.socket"],
                            ["systemctl", "is-enabled", "--quiet", "pcscd.socket"]]


RC_UPDATE = " pcscd | default\n sshd | default\nnetmount | default\n"


@pytest.mark.parametrize("name,show,enabled", [("pcscd", RC_UPDATE, True), ("ccid", RC_UPDATE, False),
                                               ("pcscd", "", False)])
def test_openrc_status(name, show, enabled):
    r = ScriptedRunner().add(["rc-service", name, "status"]).add(["rc-update", "show", "default"], show)
    st = ServiceManager(r, init="openrc").status(f"{name}.socket")
    assert st.name == name and st.active and st.enabled is enabled and st.init == "openrc"


def test_openrc_status_explicit_name_and_failure():
    r = ScriptedRunner().add(["rc-service"], returncode=3).add(["rc-update"], returncode=1)
    st = ServiceManager(r, init="openrc").status("pcscd.socket", openrc_name="pcscd-daemon")
    assert st.name == "pcscd-daemon" and not st.active and not st.enabled


def test_unknown_init_status():
    r = ScriptedRunner()
    st = ServiceManager(r, init="unknown").status("x")
    assert st == ServiceStatus("x", False, False, "unknown") and r.calls == []
    assert st.to_dict() == {"name": "x", "active": False, "enabled": False, "init": "unknown"}


def test_enable_changes_systemd():
    (c,) = ServiceManager(ScriptedRunner(), init="systemd").enable_changes("pcscd.socket")
    assert c.argv == ["systemctl", "enable", "--now", "pcscd.socket"]
    assert c.undo == ["systemctl", "disable", "--now", "pcscd.socket"] and c.requires_root


def test_enable_changes_openrc():
    a, b = ServiceManager(ScriptedRunner(), init="openrc").enable_changes("pcscd.service")
    assert a.argv == ["rc-update", "add", "pcscd", "default"] and a.undo == ["rc-update", "del", "pcscd", "default"]
    assert b.argv == ["rc-service", "pcscd", "start"] and b.undo == ["rc-service", "pcscd", "stop"]


def test_enable_changes_unknown():
    assert ServiceManager(ScriptedRunner(), init="unknown").enable_changes("x") == []


def test_enable_rollback_runs_undo():
    r = ScriptedRunner().add(["systemctl"])
    (c,) = ServiceManager(r, init="systemd").enable_changes("pcscd.socket")
    c.apply(r)
    c.rollback(r)
    assert r.commands()[-1] == ["systemctl", "disable", "--now", "pcscd.socket"]
