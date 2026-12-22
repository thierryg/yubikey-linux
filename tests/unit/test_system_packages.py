"""Tests for yubikey_linux.system.packages."""

import pytest

from yubikey_linux.core.errors import UnsupportedError
from yubikey_linux.core.runner import ScriptedRunner
from yubikey_linux.system import packages as P
from yubikey_linux.system.distro import DistroInfo
from yubikey_linux.system.packages import (AptManager, DnfManager, EmergeManager, PackageManager,
                                           RhelDnfManager, package_manager_for)


def distro(family, version="", os_id="x"):
    return DistroInfo(os_id, os_id, version_id=version, pretty_name=f"{os_id} {version}", family=family)


@pytest.mark.parametrize("family,cls,name", [("debian", AptManager, "apt"), ("fedora", DnfManager, "dnf"),
                                             ("rhel", RhelDnfManager, "dnf"), ("gentoo", EmergeManager, "emerge")])
def test_factory(family, cls, name):
    pm = package_manager_for(distro(family), ScriptedRunner())
    assert type(pm) is cls and pm.family == family and pm.name == name


@pytest.mark.parametrize("family", ["unknown", "arch", ""])
def test_factory_unsupported(family):
    with pytest.raises(UnsupportedError) as ei:
        package_manager_for(distro(family, os_id="arch"), ScriptedRunner())
    assert ei.value.exit_code == 7 and ei.value.hint and "arch" in str(ei.value)


INSTALL = [
    (AptManager, False, ["apt-get", "install", "--no-install-recommends", "a", "b"]),
    (AptManager, True, ["apt-get", "install", "--no-install-recommends", "-y", "a", "b"]),
    (DnfManager, False, ["dnf", "install", "a", "b"]),
    (DnfManager, True, ["dnf", "install", "-y", "a", "b"]),
    (RhelDnfManager, True, ["dnf", "install", "-y", "a", "b"]),
    (EmergeManager, False, ["emerge", "--noreplace", "--ask", "a", "b"]),
    (EmergeManager, True, ["emerge", "--noreplace", "a", "b"]),
]


@pytest.mark.parametrize("cls,yes,argv", INSTALL)
def test_install_command(cls, yes, argv):
    assert cls(ScriptedRunner()).install_command(["a", "b"], assume_yes=yes) == argv


REMOVE = [
    (AptManager, False, ["apt-get", "remove", "a"]),
    (AptManager, True, ["apt-get", "remove", "-y", "a"]),
    (DnfManager, False, ["dnf", "remove", "a"]),
    (DnfManager, True, ["dnf", "remove", "-y", "a"]),
    (EmergeManager, False, ["emerge", "--deselect", "a"]),
    (EmergeManager, True, ["emerge", "--deselect", "a"]),
]


@pytest.mark.parametrize("cls,yes,argv", REMOVE)
def test_remove_command(cls, yes, argv):
    assert cls(ScriptedRunner()).remove_command(["a"], assume_yes=yes) == argv


@pytest.mark.parametrize("cls,argv", [(AptManager, ["apt-get", "update"]), (DnfManager, []),
                                      (RhelDnfManager, []), (EmergeManager, [])])
def test_refresh_command(cls, argv):
    assert cls(ScriptedRunner()).refresh_command() == argv


@pytest.mark.parametrize("version,expected", [
    ("9.4", [["dnf", "config-manager", "--set-enabled", "crb"], ["dnf", "install", "-y", "epel-release"]]),
    ("10.0", [["dnf", "config-manager", "--set-enabled", "crb"], ["dnf", "install", "-y", "epel-release"]]),
    ("8.9", [["dnf", "config-manager", "--set-enabled", "powertools"], ["dnf", "install", "-y", "epel-release"]]),
    ("7", [["dnf", "install", "-y", "epel-release"]]),
    ("", [["dnf", "install", "-y", "epel-release"]]),
])
def test_rhel_repository_commands(version, expected):
    assert RhelDnfManager(ScriptedRunner()).repository_commands(distro("rhel", version, "rocky")) == expected


@pytest.mark.parametrize("spec,alts", [("a", ["a"]), ("a|b", ["a", "b"]), (" a | b |", ["a", "b"]), ("", [])])
def test_alternatives(spec, alts):
    assert PackageManager.alternatives(spec) == alts


# --------------------------------------------------------------- apt queries
def apt_runner(installed=(), available=()):
    r = ScriptedRunner()
    for p in installed:
        r.add(["dpkg-query", "-W", "-f=${Status}", p], "install ok installed")
    for p in available:
        r.add(["apt-cache", "show", "--no-all-versions", p], f"Package: {p}\n")
    return r


def test_apt_is_installed():
    r = apt_runner(installed=["ykman"])
    r.add(["dpkg-query", "-W", "-f=${Status}", "removed"], "deinstall ok config-files")
    pm = AptManager(r)
    assert pm.is_installed("ykman")
    assert not pm.is_installed("removed")
    assert not pm.is_installed("absent")
    assert r.calls[0].timeout == 20


def test_apt_is_available():
    r = apt_runner(available=["pinentry-qt"])
    r.add(["apt-cache", "show", "--no-all-versions", "virtual"], "")
    pm = AptManager(r)
    assert pm.is_available("pinentry-qt") and not pm.is_available("virtual") and not pm.is_available("x")


@pytest.mark.parametrize("installed,available,expected", [
    (["b"], [], "b"),            # installed alternative wins
    ([], ["b"], "b"),            # else first available
    ([], [], "a"),               # else first
    (["a", "b"], ["a"], "a"),
])
def test_resolve(installed, available, expected):
    assert AptManager(apt_runner(installed, available)).resolve("a|b") == expected


def test_missing_dedup_and_skip_installed():
    pm = AptManager(apt_runner(installed=["git"], available=["pinentry-qt"]))
    assert pm.missing(["git", "pinentry-gnome3|pinentry-qt", "pinentry-qt", "ykman"]) == ["pinentry-qt", "ykman"]


def test_missing_none():
    assert AptManager(apt_runner(installed=["a"])).missing(["a"]) == []


# --------------------------------------------------------------- dnf queries
def test_dnf_queries():
    r = ScriptedRunner().add(["rpm", "-q", "--quiet", "pam-u2f"]).add(["rpm", "-q"], returncode=1)
    r.add(["dnf", "-q", "list", "--available", "yubikey-manager"]).add(["dnf", "-q", "list"], returncode=1)
    pm = DnfManager(r)
    assert pm.is_installed("pam-u2f") and not pm.is_installed("other")
    assert pm.is_available("yubikey-manager") and not pm.is_available("other")


def test_base_is_available_default_true():
    class Dummy(PackageManager):
        def is_installed(self, p):
            return False

        def install_command(self, p, assume_yes=False):
            return []

        def remove_command(self, p, assume_yes=False):
            return []
    d = Dummy(ScriptedRunner())
    assert d.is_available("x") and d.refresh_command() == [] and d.resolve("x|y") == "x"


# --------------------------------------------------------------- emerge queries
def test_emerge_with_qlist():
    r = ScriptedRunner().add(["qlist", "-I", "app-crypt/yubikey-manager"], "app-crypt/yubikey-manager\n")
    r.add(["qlist", "-I", "sys-auth/pam_u2f"], "")
    pm = EmergeManager(r)
    assert pm.is_installed("app-crypt/yubikey-manager")
    assert not pm.is_installed("sys-auth/pam_u2f")


def test_emerge_without_qlist_uses_vdb(monkeypatch):
    seen = []

    def fake_glob(pattern):
        seen.append(pattern)
        return ["/var/db/pkg/app-crypt/ccid-1.5.5"] if "ccid" in pattern else []
    import glob as globmod
    monkeypatch.setattr(globmod, "glob", fake_glob)
    pm = EmergeManager(ScriptedRunner())
    assert pm.is_installed("app-crypt/ccid") and not pm.is_installed("app-crypt/other")
    assert seen[0] == "/var/db/pkg/app-crypt/ccid-[0-9]*"


def test_registry_complete():
    assert set(P._REGISTRY) == {"debian", "fedora", "rhel", "gentoo"}
