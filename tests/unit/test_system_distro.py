"""Tests for yubikey_linux.system.distro."""

import pytest

from yubikey_linux.system.distro import (FAMILIES, SUPPORTED_IDS, DistroInfo, detect_distro, family_of,
                                         parse_os_release)

OS_RELEASES = {
    "debian": ('PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nNAME="Debian GNU/Linux"\nVERSION_ID="12"\n'
               'ID=debian\n', "debian", 12),
    "ubuntu": ('NAME="Ubuntu"\nVERSION_ID="24.04"\nID=ubuntu\nID_LIKE=debian\n'
               'PRETTY_NAME="Ubuntu 24.04.1 LTS"\n', "debian", 24),
    "linuxmint": ('NAME="Linux Mint"\nVERSION_ID="22"\nID=linuxmint\nID_LIKE="ubuntu debian"\n', "debian", 22),
    "fedora": ('NAME="Fedora Linux"\nVERSION_ID=41\nID=fedora\nPRETTY_NAME="Fedora Linux 41"\n', "fedora", 41),
    "rhel": ('NAME="Red Hat Enterprise Linux"\nVERSION_ID="9.4"\nID="rhel"\nID_LIKE="fedora"\n', "rhel", 9),
    "rocky": ('NAME="Rocky Linux"\nVERSION_ID="8.9"\nID="rocky"\nID_LIKE="rhel centos fedora"\n', "rhel", 8),
    "almalinux": ('NAME="AlmaLinux"\nVERSION_ID="9.5"\nID="almalinux"\nID_LIKE="rhel centos fedora"\n',
                  "rhel", 9),
    "centos": ('NAME="CentOS Stream"\nVERSION_ID="9"\nID="centos"\nID_LIKE="rhel fedora"\n', "rhel", 9),
    "ol": ('NAME="Oracle Linux Server"\nVERSION_ID="9.3"\nID="ol"\nID_LIKE="fedora"\n', "rhel", 9),
    "gentoo": ('NAME=Gentoo\nID=gentoo\nPRETTY_NAME="Gentoo Linux"\n', "gentoo", 0),
    "pop": ('NAME="Pop!_OS"\nVERSION_ID="22.04"\nID=pop\nID_LIKE="ubuntu debian"\n', "debian", 22),
    "neon": ('NAME="KDE neon"\nVERSION_ID="22.04"\nID=neon\nID_LIKE="ubuntu debian"\n', "debian", 22),
    "arch": ('NAME="Arch Linux"\nID=arch\nBUILD_ID=rolling\n', "unknown", 0),
    "opensuse": ('NAME="openSUSE Tumbleweed"\nID="opensuse-tumbleweed"\nID_LIKE="opensuse suse"\n'
                 'VERSION_ID="20240101"\n', "unknown", 20240101),
}


@pytest.mark.parametrize("name", sorted(OS_RELEASES))
def test_detect_families(tmp_path, name):
    text, family, major = OS_RELEASES[name]
    p = tmp_path / "os-release"
    p.write_text(text)
    d = detect_distro(str(p))
    assert d.family == family
    assert d.major_version == major
    assert d.supported is (family in FAMILIES)
    assert d.to_dict()["family"] == family and d.to_dict()["supported"] is d.supported


def test_parse_os_release_quoting_and_comments():
    text = ("# comment\n\nNAME='Single quoted'\nEMPTY=\nPRETTY_NAME=\"A \\\"B\\\" C\"\n"
            "BROKEN=\"unterminated\nNOEQUALS\n  ID = foo\n")
    d = parse_os_release(text)
    assert d["NAME"] == "Single quoted"
    assert d["EMPTY"] == ""
    assert d["PRETTY_NAME"] == 'A "B" C'
    assert d["BROKEN"] == "unterminated"
    assert d["ID"] == "foo"
    assert "NOEQUALS" not in d


@pytest.mark.parametrize("os_id,like,family", [
    ("linuxmint", [], "debian"), ("ubuntu", [], "debian"), ("debian", [], "debian"),
    ("elementary", [], "debian"), ("zorin", [], "debian"),
    ("fedora", [], "fedora"), ("rhel", [], "rhel"), ("rocky", [], "rhel"), ("almalinux", [], "rhel"),
    ("gentoo", [], "gentoo"), ("custom", ["ubuntu", "debian"], "debian"),
    ("custom", ["rhel", "fedora"], "rhel"), ("custom", ["fedora"], "fedora"),
    ("custom", [], "unknown"), ("", [], "unknown"), ("Ubuntu", [], "unknown"),
])
def test_family_of(os_id, like, family):
    assert family_of(os_id, like) == family


def test_id_takes_precedence_over_id_like():
    assert family_of("fedora", ["rhel"]) == "fedora"


def test_detect_missing_file_defaults(tmp_path):
    d = detect_distro(str(tmp_path / "absent"))
    assert d.id == "linux" and d.name == "Linux" and d.family == "unknown" and not d.supported
    assert d.pretty_name == "Linux" and d.version_id == ""


def test_detect_lowercases_and_splits(tmp_path):
    p = tmp_path / "os"
    p.write_text('ID=Ubuntu\nID_LIKE="Debian"\nNAME=X\n')
    d = detect_distro(str(p))
    assert d.id == "ubuntu" and d.id_like == ["debian"] and d.family == "debian"
    assert d.pretty_name == "X"


@pytest.mark.parametrize("ver,major", [("12", 12), ("9.4", 9), ("", 0), ("rolling", 0), ("2.17", 2)])
def test_major_version(ver, major):
    assert DistroInfo("x", "X", version_id=ver).major_version == major


def test_supported_ids_constant():
    for i in ("debian", "ubuntu", "linuxmint", "fedora", "rhel", "rocky", "almalinux", "gentoo"):
        assert i in SUPPORTED_IDS
        assert family_of(i, []) in FAMILIES
