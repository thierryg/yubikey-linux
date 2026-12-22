"""root_command keeps the package importable after sudo/pkexec reset the environment."""

import sys

from yubikey_linux.core import fsutil
from yubikey_linux.system import privileges


def test_root_command_from_source_tree_passes_pythonpath():
    argv = privileges.root_command(["usage", "apply", "pam"])
    if argv[0].endswith("yubikey-linux-root"):
        assert argv[1:] == ["usage", "apply", "pam"]
    else:
        assert argv[0] == "env" and argv[1].startswith("PYTHONPATH=")
        assert argv[3:] == [sys.executable, "-B", "-m", "yubikey_linux", "usage", "apply", "pam"]


def test_root_command_prefers_installed_launcher(tmp_path, monkeypatch):
    lib = tmp_path / "lib" / "yubikey_linux" / "system"
    lib.mkdir(parents=True)
    fake = lib / "privileges.py"
    fake.write_text("")
    launcher = tmp_path / "bin" / "yubikey-linux-root"
    launcher.parent.mkdir()
    launcher.write_text("#!/bin/sh\n")
    launcher.chmod(0o755)
    monkeypatch.setattr(privileges, "__file__", str(fake))
    assert privileges.root_command(["doctor"]) == [str(launcher), "doctor"]


def test_operator_owner_only_for_root_under_sudo(tmp_path, monkeypatch):
    monkeypatch.setattr(fsutil.os, "geteuid", lambda: 1000)
    assert fsutil.operator_owner(tmp_path / "f") is None


def test_operator_owner_inside_home(tmp_path, monkeypatch):
    import pwd
    home = tmp_path / "home" / "alice"
    home.mkdir(parents=True)
    monkeypatch.setattr(fsutil.os, "geteuid", lambda: 0)
    monkeypatch.setenv("SUDO_USER", "alice")
    monkeypatch.delenv("PKEXEC_UID", raising=False)
    entry = pwd.struct_passwd(("alice", "x", 1234, 1234, "", str(home), "/bin/sh"))
    monkeypatch.setattr(pwd, "getpwnam", lambda n: entry)
    assert fsutil.operator_owner(home / ".ssh" / "config") == (1234, 1234)
    assert fsutil.operator_owner(tmp_path / "etc" / "x") is None
    assert fsutil.operator_owner(home) is None


def test_run_as_wraps_with_runuser_when_root(monkeypatch):
    import pwd
    import subprocess
    from yubikey_linux.core import runner as R
    seen = {}

    class P:
        returncode, stdout, stderr = 0, "ok", ""

    def fake_run(argv, **kw):
        seen["argv"] = argv
        return P()
    monkeypatch.setattr(R.os, "geteuid", lambda: 0)
    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(pwd, "getpwnam", lambda n: pwd.struct_passwd((n, "x", 1000, 1000, "", "/home/" + n, "/bin/sh")))
    r = R.SubprocessRunner()
    monkeypatch.setattr(r, "which", lambda p: "/usr/bin/" + p)
    r.run(R.CommandSpec(["gpg", "--encrypt"], run_as="alice"))
    assert seen["argv"][:4] == ["/usr/bin/runuser", "-u", "alice", "--"]
    assert "HOME=/home/alice" in seen["argv"] and seen["argv"][-2:] == ["/usr/bin/gpg", "--encrypt"]
    r.run(R.CommandSpec(["gpg"], run_as="root"))
    assert seen["argv"] == ["/usr/bin/gpg"]
