"""Browser usage: NSS profile discovery (normal / snap / flatpak) and modutil plans."""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers_usages import ctx, device, english_translator  # noqa: E402,F401

from yubikey_linux.core.errors import ValidationError  # noqa: E402
from yubikey_linux.core.runner import ScriptedRunner  # noqa: E402
from yubikey_linux.usages import browser  # noqa: E402
from yubikey_linux.usages.base import UsageState  # noqa: E402


def make_profile(home, root, name, db=True):
    d = home / root / name
    d.mkdir(parents=True)
    if db:
        (d / "cert9.db").write_text("")
    return str(d)


@pytest.mark.parametrize("root", browser.FIREFOX_ROOTS)
def test_firefox_profiles_each_location(tmp_path, root):
    p = make_profile(tmp_path, root, "abcd.default-release")
    assert browser.firefox_profiles(tmp_path) == [p]


def test_firefox_profiles_all_locations_ordered(tmp_path):
    a = make_profile(tmp_path, ".mozilla/firefox", "b.second")
    b = make_profile(tmp_path, ".mozilla/firefox", "a.first")
    c = make_profile(tmp_path, "snap/firefox/common/.mozilla/firefox", "s.snap")
    d = make_profile(tmp_path, ".var/app/org.mozilla.firefox/.mozilla/firefox", "f.flat")
    make_profile(tmp_path, ".mozilla/firefox", "no.db", db=False)
    assert browser.firefox_profiles(tmp_path) == [b, a, c, d]


def test_firefox_profiles_none(tmp_path):
    assert browser.firefox_profiles(tmp_path) == []


def test_chrome_nssdb(tmp_path):
    assert browser.chrome_nssdb(tmp_path) == str(tmp_path / ".pki" / "nssdb")


def test_modutil_argv():
    assert browser.modutil_add("/db", "/m.so") == ["modutil", "-force", "-dbdir", "sql:/db", "-add",
                                                   "yubikey-linux", "-libfile", "/m.so"]
    assert browser.modutil_delete("/db") == ["modutil", "-force", "-dbdir", "sql:/db", "-delete", "yubikey-linux"]
    assert browser.modutil_add("/db", "/m.so", "x")[5] == "x"


@pytest.fixture
def module(tmp_path):
    m = tmp_path / "libykcs11.so"
    m.write_text("")
    return str(m)


def test_plan_firefox_and_new_chrome_db(tmp_path, module):
    c = ctx(tmp_path)
    prof = make_profile(c.user.home, ".mozilla/firefox", "x.default")
    plan = browser.BrowserUsage().plan(c, {"module": "custom", "path": module})
    nss = browser.chrome_nssdb(c.user.home)
    argvs = [ch.argv for ch in plan.changes]
    assert argvs == [browser.modutil_add(prof, module), ["mkdir", "-p", nss],
                     ["certutil", "-N", "-d", f"sql:{nss}", "--empty-password"], browser.modutil_add(nss, module)]
    assert plan.changes[0].undo == browser.modutil_delete(prof)
    assert plan.changes[3].undo == browser.modutil_delete(nss)
    assert plan.summary == "load libykcs11.so in firefox, chrome"
    assert any("Close Firefox" in w for w in plan.warnings)


def test_plan_existing_chrome_db_not_reinitialised(tmp_path, module):
    c = ctx(tmp_path)
    nss = c.user.home / ".pki" / "nssdb"
    nss.mkdir(parents=True)
    (nss / "cert9.db").write_text("")
    plan = browser.BrowserUsage().plan(c, {"module": "custom", "path": module, "browsers": "chrome"})
    assert [ch.argv[0] for ch in plan.changes] == ["modutil"]


def test_plan_firefox_only_snap_and_flatpak(tmp_path, module):
    c = ctx(tmp_path)
    s = make_profile(c.user.home, "snap/firefox/common/.mozilla/firefox", "s")
    f = make_profile(c.user.home, ".var/app/org.mozilla.firefox/.mozilla/firefox", "f")
    plan = browser.BrowserUsage().plan(c, {"module": "custom", "path": module, "browsers": "firefox"})
    assert [ch.argv[3] for ch in plan.changes] == [f"sql:{s}", f"sql:{f}"]


def test_validate_no_target(tmp_path, module):
    with pytest.raises(ValidationError, match="no Firefox profile"):
        browser.BrowserUsage().plan(ctx(tmp_path), {"module": "custom", "path": module, "browsers": "firefox"})


def test_validate_missing_module(tmp_path):
    with pytest.raises(ValidationError, match="PKCS#11 module not found"):
        browser.BrowserUsage().plan(ctx(tmp_path), {"module": "custom", "path": str(tmp_path / "x.so")})


def test_validate_bad_browser(tmp_path, module):
    with pytest.raises(ValidationError):
        browser.BrowserUsage().plan(ctx(tmp_path), {"module": "custom", "path": module, "browsers": "edge"})


def test_is_configured(tmp_path):
    c = ctx(tmp_path, runner=ScriptedRunner(programs=["modutil"]))
    prof = make_profile(c.user.home, ".mozilla/firefox", "p")
    u = browser.BrowserUsage()
    assert u.is_configured(c) == []
    with open(os.path.join(prof, "pkcs11.txt"), "w") as fh:
        fh.write("library=/x\nname=yubikey-linux\n")
    assert u.is_configured(c) == [f"NSS module registered in {prof}"]
    assert u.is_configured(ctx(tmp_path)) == []          # modutil absent


def test_tests(tmp_path):
    r = ScriptedRunner().add(["modutil"], "1. NSS Internal\n2. yubikey-linux\n")
    c = ctx(tmp_path, runner=r, devices=[device(["fido2"], hidraw=())])
    res = browser.BrowserUsage().tests(c, {"browsers": ["chrome"]})
    assert res[0].ok and res[0].name.startswith("module listed in")
    assert res[-1].name == "WebAuthn: hidraw accessible" and res[-1].ok


def test_tests_no_fido_device(tmp_path):
    res = browser.BrowserUsage().tests(ctx(tmp_path, runner=ScriptedRunner()), {"browsers": ["chrome"]})
    assert not res[-1].ok


def test_tests_denied_hidraw(tmp_path):
    node = str(tmp_path / "hidraw-missing")
    c = ctx(tmp_path, runner=ScriptedRunner(), devices=[device(["fido2"], hidraw=(node,))])
    res = browser.BrowserUsage().tests(c, {"browsers": ["chrome"]})
    assert not res[-1].ok and node in res[-1].detail


def test_status_requires_modutil(tmp_path):
    assert browser.BrowserUsage().status(ctx(tmp_path)).state is UsageState.MISSING_DEPENDENCY
