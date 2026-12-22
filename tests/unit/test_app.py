"""Application facade, built with injected collaborators so nothing reads or changes the host."""

import json
import os
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers_usages import deps, english_translator, user  # noqa: E402,F401

from yubikey_linux import app as appmod  # noqa: E402
from yubikey_linux import i18n  # noqa: E402
from yubikey_linux.core.errors import TransactionError, ValidationError  # noqa: E402
from yubikey_linux.core.runner import DryRunRunner, ScriptedRunner  # noqa: E402
from yubikey_linux.core.settings import Settings, SettingsStore  # noqa: E402
from yubikey_linux.devices.providers.base import ProviderRegistry  # noqa: E402
from yubikey_linux.system.desktop import DesktopInfo  # noqa: E402
from yubikey_linux.system.udev import UdevStatus  # noqa: E402
from yubikey_linux.usages.base import UsageRegistry, UsageState  # noqa: E402
from yubikey_linux.usages.devsecops import PackageSigningUsage  # noqa: E402
from yubikey_linux.usages.static_password import StaticPasswordUsage  # noqa: E402

OS_RELEASE = 'ID=ubuntu\nID_LIKE=debian\nNAME="Ubuntu"\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04 LTS"\n'


class FakeChecker:
    def __init__(self, report):
        self.report, self.calls = report, 0

    def check(self, ids=None):
        self.calls += 1
        return self.report


@pytest.fixture
def make_app(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setattr(appmod.UserInfo, "current", classmethod(lambda cls, name=None: user(tmp_path)))
    monkeypatch.setattr(appmod.socket, "gethostname", lambda: "box")
    (tmp_path / "os-release").write_text(OS_RELEASE)
    for d in ("usb", "tpm"):
        (tmp_path / "sys" / d).mkdir(parents=True)

    def factory(dry_run=False, runner=None, settings=None, present=("gpg", "ykman")):
        store = SettingsStore(tmp_path / "settings.json")
        if settings is not None:
            store.save(settings)
        a = appmod.Application(runner=runner or ScriptedRunner(), settings_store=store,
                               sysfs_usb=str(tmp_path / "sys" / "usb"), sysfs_tpm=str(tmp_path / "sys" / "tpm"),
                               os_release=str(tmp_path / "os-release"),
                               usages=UsageRegistry([PackageSigningUsage(), StaticPasswordUsage()]),
                               providers=ProviderRegistry(), journal_path=tmp_path / "journal.json", dry_run=dry_run)
        a.checker = FakeChecker(deps(*present))
        return a
    return factory


def test_construction(make_app, tmp_path):
    a = make_app()
    assert a.distro.id == "ubuntu" and a.distro.family == "debian"
    assert a.journal.path == tmp_path / "journal.json"
    assert a.usages.ids() == ["package-signing", "static-password"]
    assert isinstance(a.runner, ScriptedRunner) and a.probe_runner is a.runner
    assert i18n.get_translator() is a.translator


def test_dry_run_wraps_runner(make_app):
    a = make_app(dry_run=True)
    assert isinstance(a.runner, DryRunRunner) and isinstance(a.probe_runner, ScriptedRunner)
    assert a.runner.delegate is a.probe_runner


def test_language_from_settings(make_app):
    a = make_app(settings=Settings(language="fr"))
    assert a.translator.language == "fr"


def test_version(make_app):
    assert make_app().version() == {"name": "yubikey-linux", "version": appmod.__version__}


@pytest.mark.parametrize("root", [True, False])
def test_default_journal_path(monkeypatch, tmp_path, root):
    monkeypatch.setattr(appmod, "is_root", lambda: root)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "st"))
    p = appmod.Application.default_journal_path()
    assert p == (appmod.SYSTEM_STATE_DIR / "journal.json" if root else tmp_path / "st" / "yubikey-linux" / "journal.json")


def test_dependencies_cached(make_app):
    a = make_app()
    r1 = a.dependencies()
    assert a.dependencies() is r1 and a.checker.calls == 1
    a.dependencies(refresh=True)
    assert a.checker.calls == 2


def test_devices_empty_sysfs(make_app):
    a = make_app()
    assert a.devices() == [] and a.device("anything") is None


def test_context(make_app, tmp_path):
    a = make_app()
    c = a.context(devices=[])
    assert c.user.home == tmp_path / "home" and c.hostname == "box"
    assert c.runner is a.probe_runner and c.journal is a.journal and c.settings is a.settings
    assert c.deps.present("gpg") and c.devices == []


def test_usage_lookup(make_app):
    a = make_app()
    assert a.usage("static-password").id == "static-password"
    with pytest.raises(ValidationError):
        a.usage("nope")


def test_plan_apply_revert(make_app, tmp_path):
    a = make_app()
    home = tmp_path / "home"
    events = []
    a.bus.subscribe("transaction.applied", lambda e: events.append(e))
    plan = a.plan("package-signing", {"key": "ABC", "formats": "rpm"}, a.context(devices=[]))
    tx = a.apply(plan)
    assert len(tx) == 12 and "%_gpg_name ABC" in (home / ".rpmmacros").read_text()
    assert events and a.journal.active("package-signing")[0]["id"] == tx
    res = a.revert("package-signing")
    assert res == {tx: []}
    assert not (home / ".rpmmacros").exists()
    assert a.journal.active() == [] and a.journal.load()[0]["reverted"]


def test_plan_uses_fresh_context_by_default(make_app):
    a = make_app()
    plan = a.plan("static-password", {"slot": "1"})
    assert plan.changes[0].argv[-1] == "1"


def test_apply_dry_run(make_app, tmp_path):
    a = make_app(dry_run=True)
    plan = a.plan("static-password", {}, a.context(devices=[]))
    assert a.apply(plan) == "dry-run"
    assert a.runner.recorded == [plan.changes[0].argv]
    assert a.journal.load() == []


def test_apply_failure_raises_transaction_error(make_app):
    a = make_app(runner=ScriptedRunner().add(["ykman"], "", returncode=1))
    rolled = []
    a.bus.subscribe("transaction.rolled_back", lambda e: rolled.append(e))
    with pytest.raises(TransactionError):
        a.apply(a.plan("static-password", {}, a.context(devices=[])))
    assert rolled and a.journal.load() == []


def test_revert_by_tx_id_and_dry_run(make_app, tmp_path):
    a = make_app()
    c = a.context(devices=[])
    t1 = a.apply(a.plan("package-signing", {"key": "A", "formats": "rpm"}, c))
    t2 = a.apply(a.plan("package-signing", {"key": "B", "formats": "deb"}, c))
    assert list(a.revert(tx_id=t1)) == [t1]
    assert [e["id"] for e in a.journal.active()] == [t2]
    d = make_app(dry_run=True)
    assert list(d.revert()) == [t2]
    assert [e["id"] for e in d.journal.active()] == [t2]      # dry-run never marks entries reverted


def test_revert_order_newest_first(make_app):
    a = make_app()
    c = a.context(devices=[])
    ids = [a.apply(a.plan("package-signing", {"key": k, "formats": "rpm"}, c)) for k in ("A", "B")]
    assert list(a.revert()) == ids[::-1]


def test_test_runs_usage_checks(make_app):
    a = make_app()
    assert a.test("static-password", {}, a.context(devices=[])) == []
    with pytest.raises(ValidationError):
        a.test("static-password", {"bogus": 1}, a.context(devices=[]))


def test_status_through_context(make_app):
    a = make_app(present=())
    st = a.usage("package-signing").status(a.context(devices=[]))
    assert st.state is UsageState.MISSING_DEPENDENCY


def _fake_health_parts(a, monkeypatch, udev_ok=True, pcscd=True, active=True, init="systemd"):
    monkeypatch.setattr(appmod, "detect_desktop", lambda: DesktopInfo("GNOME", "wayland", True))
    a.udev = SimpleNamespace(status=lambda db: UdevStatus(udev_ok, udev_ok, generic_fido_rule=udev_ok))
    present = ("pcscd",) if pcscd else ()
    a.checker = FakeChecker(deps(*present))
    calls = []

    def status(*names):
        calls.append(names)
        st = SimpleNamespace(init=init, active=active, enabled=False,
                             to_dict=lambda: {"name": names[0], "active": active, "enabled": False})
        return st
    a.services = SimpleNamespace(status=status)
    return calls


def test_health_ok(make_app, monkeypatch):
    a = make_app()
    calls = _fake_health_parts(a, monkeypatch)
    h = a.health()
    assert h.ok and h.issues == [] and calls == [("pcscd.socket", "pcscd")]
    d = h.to_dict()
    assert d["ok"] is True and d["distro"]["id"] == "ubuntu" and d["services"][0]["name"] == "pcscd.socket"
    json.dumps(d)


def test_health_issues(make_app, monkeypatch, tmp_path):
    a = make_app()
    from helpers_usages import distro
    a.distro = distro("unknown")
    _fake_health_parts(a, monkeypatch, udev_ok=False, active=False)
    from yubikey_linux.system.dependencies import Dependency, DependencyReport, DependencyStatus
    req = DependencyStatus(Dependency("ykman", "binary", ("ykman",), "", {}, required=True), False)
    pcscd = DependencyStatus(Dependency("pcscd", "binary", ("pcscd",), "", {}), True)
    a.checker = FakeChecker(DependencyReport([req, pcscd]))
    h = a.health()
    assert not h.ok
    assert h.issues == ["Plan 9 is not a supported distribution", "required dependency missing: ykman",
                        "udev rules do not grant access to every supported device",
                        "pcscd is not running (smart-card functions unavailable)"]
    assert [s["name"] for s in h.services] == ["pcscd.socket", "pcscd.service"]


def test_health_without_pcscd(make_app, monkeypatch):
    a = make_app()
    calls = _fake_health_parts(a, monkeypatch, pcscd=False)
    assert a.health().services == [] and calls == []


def test_audit_builds_env(make_app, monkeypatch, tmp_path):
    a = make_app()
    seen = {}

    class FakeAuditor:
        def run(self, env, domains):
            seen.update(env=env, domains=domains)
            return "report"
    monkeypatch.setattr(appmod, "Auditor", FakeAuditor)
    assert a.audit(["keys"], devices=[]) == "report"
    env = seen["env"]
    assert env.user_home == str(tmp_path / "home") and env.family == "debian" and env.devices == []
    assert env.runner is a.probe_runner and seen["domains"] == ["keys"]


def test_save_settings(make_app, tmp_path):
    a = make_app()
    a.settings.language = "de"
    a.save_settings()
    assert json.loads((tmp_path / "settings.json").read_text())["language"] == "de"
    assert a.translator.language == "de"
    a.settings.language = ""
    a.save_settings()


def test_save_settings_validates(make_app):
    a = make_app()
    a.settings.api_port = 80
    with pytest.raises(ValidationError):
        a.save_settings()


@pytest.mark.parametrize("env,expected", [({}, False), ({"DISPLAY": ":0"}, True), ({"WAYLAND_DISPLAY": "wayland-0"}, True),
                                          ({"DISPLAY": ""}, False)])
def test_running_in_graphical_session(monkeypatch, env, expected):
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    assert appmod.running_in_graphical_session() is expected


def test_health_report_ok_property():
    from helpers_usages import distro
    from yubikey_linux.system.dependencies import DependencyReport
    h = appmod.HealthReport(distro(), DesktopInfo("x", "tty", False), DependencyReport(), UdevStatus(True, True))
    assert h.ok and h.services == []
    h.issues.append("x")
    assert not h.ok
