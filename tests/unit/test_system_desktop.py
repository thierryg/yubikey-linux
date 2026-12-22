"""Tests for yubikey_linux.system.desktop."""

import pytest

from yubikey_linux.system.desktop import DesktopInfo, detect_desktop


@pytest.mark.parametrize("env,name", [
    ({"XDG_CURRENT_DESKTOP": "GNOME"}, "GNOME"),
    ({"XDG_CURRENT_DESKTOP": "ubuntu:GNOME"}, "GNOME"),
    ({"XDG_CURRENT_DESKTOP": "KDE"}, "KDE Plasma"),
    ({"DESKTOP_SESSION": "plasmawayland"}, "KDE Plasma"),
    ({"XDG_CURRENT_DESKTOP": "XFCE"}, "Xfce"),
    ({"XDG_CURRENT_DESKTOP": "X-Cinnamon"}, "Cinnamon"),
    ({"XDG_CURRENT_DESKTOP": "MATE"}, "MATE"),
    ({"XDG_CURRENT_DESKTOP": "LXQt"}, "LXQt"),
    ({"XDG_CURRENT_DESKTOP": "Budgie:GNOME"}, "Budgie"),
    ({"XDG_CURRENT_DESKTOP": "Pantheon"}, "Pantheon"),
    ({"XDG_CURRENT_DESKTOP": "sway"}, "Sway"),
    ({"XDG_CURRENT_DESKTOP": "Hyprland"}, "Hyprland"),
    ({"XDG_SESSION_DESKTOP": "i3"}, "i3"),
    ({"XDG_CURRENT_DESKTOP": "COSMIC"}, "COSMIC"),
    ({"XDG_CURRENT_DESKTOP": "Unity"}, "Unity"),
    ({"XDG_CURRENT_DESKTOP": "pop:GNOME"}, "GNOME"),
    ({"DESKTOP_SESSION": "/usr/share/xsessions/xfce"}, "Xfce"),
    ({"DESKTOP_SESSION": "gnome-xorg"}, "GNOME"),
    ({"XDG_CURRENT_DESKTOP": "weird"}, "unknown"),
    ({}, "unknown"),
])
def test_detect_name(env, name):
    assert detect_desktop(env).name == name


@pytest.mark.parametrize("env,session,display", [
    ({"XDG_SESSION_TYPE": "wayland", "WAYLAND_DISPLAY": "wayland-0"}, "wayland", True),
    ({"XDG_SESSION_TYPE": "X11", "DISPLAY": ":0"}, "x11", True),
    ({"WAYLAND_DISPLAY": "wayland-0"}, "wayland", True),
    ({"DISPLAY": ":1"}, "x11", True),
    ({}, "tty", False),
    ({"XDG_SESSION_TYPE": "tty"}, "tty", False),
])
def test_session_type(env, session, display):
    d = detect_desktop(env)
    assert d.session_type == session and d.has_display is display


def test_default_env_is_os_environ(monkeypatch):
    for k in ("XDG_CURRENT_DESKTOP", "XDG_SESSION_DESKTOP", "DESKTOP_SESSION", "XDG_SESSION_TYPE",
              "DISPLAY", "WAYLAND_DISPLAY"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("XDG_CURRENT_DESKTOP", "KDE")
    assert detect_desktop().name == "KDE Plasma"


@pytest.mark.parametrize("name,tray", [("KDE Plasma", "yes"), ("Xfce", "yes"), ("Cinnamon", "yes"),
                                       ("COSMIC", "yes"), ("GNOME", "extension"), ("Sway", "unknown"),
                                       ("unknown", "unknown")])
def test_tray_support(name, tray):
    d = DesktopInfo(name, "x11", True)
    assert d.tray_supported == tray
    assert bool(d.tray_hint) is (tray == "extension")
    assert d.to_dict() == {"name": name, "session_type": "x11", "has_display": True, "tray_supported": tray}


def test_gnome_hint_mentions_extension():
    assert "appindicator" in DesktopInfo("GNOME", "wayland", True).tray_hint.lower()
