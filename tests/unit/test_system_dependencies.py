"""Tests for yubikey_linux.system.dependencies (all probes injected)."""

import pytest

from yubikey_linux.core.runner import ScriptedRunner
from yubikey_linux.system.dependencies import (LIB_DIRS, PAM_DIRS, Dependency, DependencyCatalog,
                                               DependencyChecker, DependencyReport, DependencyStatus)

RAW = {"dependencies": [
    {"id": "python3", "kind": "binary", "probe": ["python3"], "description": "py", "required": True,
     "group": "core", "packages": {"debian": ["python3"], "gentoo": ["dev-lang/python"]}},
    {"id": "gpg", "kind": "binary", "probe": ["gpg", "gpg2"], "description": "gnupg", "group": "openpgp",
     "used_by": ["openpgp", "git-signing"], "packages": {"debian": ["gnupg"], "fedora": ["gnupg2"]}},
    {"id": "scd", "kind": "file", "probe": ["/usr/lib/gnupg/scdaemon", "/usr/libexec/scdaemon"],
     "description": "scd", "group": "openpgp", "used_by": ["openpgp"], "packages": {"debian": ["scdaemon"]}},
    {"id": "pam_u2f", "kind": "pam_module", "probe": ["pam_u2f.so"], "description": "pam", "group": "pam",
     "used_by": ["pam"], "packages": {"debian": ["libpam-u2f"]}},
    {"id": "ykcs11", "kind": "library", "probe": ["libykcs11.so", "libykcs11.so.2"], "description": "lib",
     "group": "smartcard", "packages": {"debian": ["ykcs11"]}},
    {"id": "pyqt", "kind": "python_module", "probe": ["PyQt5", "PyQt6"], "description": "qt", "group": "gui",
     "used_by": ["gui"], "packages": {"debian": ["python3-pyqt5|python3-pyqt6", "gnupg"]}},
]}


def checker(programs=(), files=(), globs=None, modules=(), raw=RAW, module_fn=None):
    globs = globs or {}
    return DependencyChecker(ScriptedRunner(programs=programs), DependencyCatalog(raw),
                             glob_fn=lambda p: list(globs.get(p, [])),
                             exists_fn=lambda p: p in files,
                             module_fn=module_fn or (lambda m: m in modules))


def test_catalog_parsing_defaults():
    cat = DependencyCatalog({"dependencies": [{"id": "x", "kind": "binary", "probe": ["x"],
                                               "description": "d", "packages": {}}]})
    d = cat.get("x")
    assert d.required is False and d.group == "core" and d.used_by == () and d.probe == ("x",)
    with pytest.raises(KeyError):
        cat.get("nope")


def test_catalog_groups_and_packages():
    cat = DependencyCatalog(RAW)
    assert cat.groups() == ["core", "openpgp", "pam", "smartcard", "gui"]
    assert cat.all_packages("debian") == ["python3", "gnupg", "scdaemon", "libpam-u2f", "ykcs11",
                                          "python3-pyqt5|python3-pyqt6"]
    # required deps are always included when filtering by group
    assert cat.all_packages("debian", ["pam"]) == ["python3", "libpam-u2f"]
    assert cat.all_packages("gentoo") == ["dev-lang/python"]
    assert cat.all_packages("unknown") == []


def test_packages_for():
    d = DependencyCatalog(RAW).get("gpg")
    assert d.packages_for("fedora") == ["gnupg2"] and d.packages_for("rhel") == []
    d.packages_for("fedora").append("mutated")
    assert d.packages_for("fedora") == ["gnupg2"]


# -------------------------------------------------------------------- per kind
@pytest.mark.parametrize("programs,present,location", [
    (["gpg"], True, "/usr/bin/gpg"), (["gpg2"], True, "/usr/bin/gpg2"),
    (["gpg", "gpg2"], True, "/usr/bin/gpg"), ([], False, ""),
])
def test_binary(programs, present, location):
    s = checker(programs=programs).check_one(DependencyCatalog(RAW).get("gpg"))
    assert (s.present, s.location) == (present, location)


@pytest.mark.parametrize("files,present,location", [
    (["/usr/libexec/scdaemon"], True, "/usr/libexec/scdaemon"),
    (["/usr/lib/gnupg/scdaemon", "/usr/libexec/scdaemon"], True, "/usr/lib/gnupg/scdaemon"),
    ([], False, ""),
])
def test_file(files, present, location):
    s = checker(files=files).check_one(DependencyCatalog(RAW).get("scd"))
    assert (s.present, s.location) == (present, location)


def test_pam_module_multiarch():
    pat = "/lib/*-linux-gnu*/security/pam_u2f.so"
    s = checker(globs={pat: ["/lib/x86_64-linux-gnu/security/pam_u2f.so"]}).check_one(
        DependencyCatalog(RAW).get("pam_u2f"))
    assert s.present and s.location == "/lib/x86_64-linux-gnu/security/pam_u2f.so"


def test_pam_module_first_dir_wins_sorted():
    globs = {"/lib/security/pam_u2f.so": ["/lib/security/pam_u2f.so"],
             "/usr/lib64/security/pam_u2f.so": ["/usr/lib64/security/pam_u2f.so"],
             "/lib/*-linux-gnu*/security/pam_u2f.so": ["/lib/z/pam_u2f.so", "/lib/a/pam_u2f.so"]}
    s = checker(globs=globs).check_one(DependencyCatalog(RAW).get("pam_u2f"))
    assert s.location == "/lib/security/pam_u2f.so"
    globs.pop("/lib/security/pam_u2f.so")
    globs.pop("/usr/lib64/security/pam_u2f.so")
    assert checker(globs=globs).check_one(DependencyCatalog(RAW).get("pam_u2f")).location == "/lib/a/pam_u2f.so"


def test_pam_module_absent():
    assert not checker().check_one(DependencyCatalog(RAW).get("pam_u2f")).present


def test_pam_module_not_searched_in_lib_dirs():
    s = checker(globs={"/usr/lib/pam_u2f.so": ["/usr/lib/pam_u2f.so"]}).check_one(
        DependencyCatalog(RAW).get("pam_u2f"))
    assert not s.present


def test_library_second_name():
    s = checker(globs={"/usr/lib64/libykcs11.so.2": ["/usr/lib64/libykcs11.so.2"]}).check_one(
        DependencyCatalog(RAW).get("ykcs11"))
    assert s.present and s.location == "/usr/lib64/libykcs11.so.2"


def test_library_pkcs11_subdir():
    pat = "/usr/lib/*-linux-gnu*/pkcs11/libykcs11.so"
    s = checker(globs={pat: ["/usr/lib/aarch64-linux-gnu/pkcs11/libykcs11.so"]}).check_one(
        DependencyCatalog(RAW).get("ykcs11"))
    assert s.present


@pytest.mark.parametrize("modules,present,location", [
    (["PyQt6"], True, "PyQt6"), (["PyQt5", "PyQt6"], True, "PyQt5"), ([], False, "")])
def test_python_module(modules, present, location):
    s = checker(modules=modules).check_one(DependencyCatalog(RAW).get("pyqt"))
    assert (s.present, s.location) == (present, location)


@pytest.mark.parametrize("exc", [ImportError, ValueError])
def test_python_module_errors_skipped(exc):
    def fn(m):
        if m == "PyQt5":
            raise exc("broken")
        return True
    s = checker(module_fn=fn).check_one(DependencyCatalog(RAW).get("pyqt"))
    assert s.present and s.location == "PyQt6"


def test_python_module_default_uses_find_spec():
    raw = {"dependencies": [{"id": "j", "kind": "python_module", "probe": ["json"], "description": "",
                             "packages": {}},
                            {"id": "n", "kind": "python_module", "probe": ["surely_not_a_module_xyz"],
                             "description": "", "packages": {}}]}
    rep = DependencyChecker(ScriptedRunner(), DependencyCatalog(raw), glob_fn=lambda p: [],
                            exists_fn=lambda p: False).check()
    assert rep.present("j") and not rep.present("n")


def test_unknown_kind():
    dep = Dependency("x", "weird", ("x",), "", {})
    with pytest.raises(ValueError):
        checker().check_one(dep)


def test_dirs_constants():
    assert "/lib/*-linux-gnu*/security" in PAM_DIRS and "/usr/lib64/security" in PAM_DIRS
    assert "/usr/lib64" in LIB_DIRS and "/usr/lib/pkcs11" in LIB_DIRS


# -------------------------------------------------------------------- report
def test_check_all_and_filter():
    c = checker(programs=["python3"], files=["/usr/libexec/scdaemon"])
    rep = c.check()
    assert [s.dependency.id for s in rep.statuses] == [d["id"] for d in RAW["dependencies"]]
    assert rep.ok
    assert [s.dependency.id for s in rep.missing] == ["gpg", "pam_u2f", "ykcs11", "pyqt"]
    sub = c.check(["gpg", "nope"])
    assert [s.dependency.id for s in sub.statuses] == ["gpg"]


def test_report_required_missing():
    rep = checker().check()
    assert not rep.ok and [s.dependency.id for s in rep.missing_required] == ["python3"]


def test_report_queries():
    rep = checker(programs=["python3"]).check()
    assert rep.present("python3") and not rep.present("gpg") and not rep.present("unknown")
    assert rep.by_id("unknown") is None
    assert [s.dependency.id for s in rep.missing_for("openpgp")] == ["gpg", "scd"]
    assert rep.missing_for("nothing") == []


def test_report_packages_to_install():
    rep = checker().check()
    assert rep.packages_to_install("debian") == ["python3", "gnupg", "scdaemon", "libpam-u2f", "ykcs11",
                                                 "python3-pyqt5|python3-pyqt6"]
    assert rep.packages_to_install("debian", ["pam"]) == ["python3", "libpam-u2f"]
    assert rep.packages_to_install("fedora") == ["gnupg2"]


def test_status_to_dict_and_report_list():
    rep = checker(programs=["gpg"]).check(["gpg"])
    d = rep.to_list()[0]
    assert d == {"id": "gpg", "kind": "binary", "present": True, "location": "/usr/bin/gpg", "required": False,
                 "group": "openpgp", "used_by": ["openpgp", "git-signing"], "description": "gnupg"}


def test_empty_report():
    rep = DependencyReport()
    assert rep.ok and rep.missing == [] and rep.to_list() == []


def test_packaged_catalog_loads():
    cat = DependencyCatalog()
    assert cat.get("python3").required
    assert isinstance(DependencyStatus(cat.get("python3"), True).to_dict(), dict)
