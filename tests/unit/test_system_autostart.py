"""Tests for yubikey_linux.system.autostart (config home under tmp_path)."""

import stat

import pytest

from yubikey_linux.system.autostart import DESKTOP_FILE, AutostartManager, render_entry


def test_render_entry():
    text = render_entry("/opt/bin/tray --minimized")
    lines = text.splitlines()
    assert lines[0] == "[Desktop Entry]" and "Type=Application" in lines
    assert "Exec=/opt/bin/tray --minimized" in lines and "Icon=yubikey-linux" in lines
    assert "X-GNOME-Autostart-enabled=true" in lines and "Terminal=false" in lines
    assert text.endswith("\n")
    assert "Exec=yubikey-linux-tray" in render_entry()


def test_desktop_file_name():
    assert DESKTOP_FILE == "yubikey-linux-tray.desktop"


def test_default_path_from_xdg(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    assert AutostartManager().path == tmp_path / "autostart" / DESKTOP_FILE


def test_enable_disable_cycle(tmp_path):
    m = AutostartManager(tmp_path)
    assert not m.enabled()
    p = m.enable("cmd")
    assert p == tmp_path / "autostart" / DESKTOP_FILE and p.exists()
    assert stat.S_IMODE(p.stat().st_mode) == 0o644
    assert m.enabled()
    m.disable()
    m.disable()
    assert not p.exists() and not m.enabled()


@pytest.mark.parametrize("extra", ["Hidden=true\n", "X-GNOME-Autostart-enabled=false\n"])
def test_enabled_false_when_hidden(tmp_path, extra):
    m = AutostartManager(tmp_path)
    m.path.parent.mkdir(parents=True)
    m.path.write_text("[Desktop Entry]\n" + extra)
    assert not m.enabled()


def test_enabled_false_when_empty(tmp_path):
    m = AutostartManager(tmp_path)
    m.path.parent.mkdir(parents=True)
    m.path.write_text("")
    assert not m.enabled()
