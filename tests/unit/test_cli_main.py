"""CLI: argument parser, parse_kv, exit codes of main(), and the Cli commands with a fake application."""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers_usages import (DEBIAN_SUDO, FakeApp, FakeArgs, TEST_USER, device, distro, english_translator,  # noqa: E402,F401
                            stream)

from yubikey_linux import __version__  # noqa: E402
from yubikey_linux.app import HealthReport  # noqa: E402
from yubikey_linux.audit.model import AuditReport, Finding, Severity, Status  # noqa: E402
from yubikey_linux.cli import main as climain  # noqa: E402
from yubikey_linux.i18n import _  # noqa: E402
from yubikey_linux.core import errors as E  # noqa: E402
from yubikey_linux.core.runner import DryRunRunner  # noqa: E402
from yubikey_linux.core.transaction import Journal  # noqa: E402
from yubikey_linux.devices.model import ProviderReport  # noqa: E402
from yubikey_linux.system.dependencies import Dependency, DependencyReport, DependencyStatus  # noqa: E402
from yubikey_linux.system.desktop import DesktopInfo  # noqa: E402
from yubikey_linux.system.udev import UdevStatus  # noqa: E402
from yubikey_linux.usages import hardening  # noqa: E402
from yubikey_linux.usages.base import UsageRegistry  # noqa: E402
from yubikey_linux.usages.devsecops import PackageSigningUsage  # noqa: E402
from yubikey_linux.usages.hardening import SysctlHardeningUsage  # noqa: E402
from yubikey_linux.usages.oath import OathUsage  # noqa: E402
from yubikey_linux.usages.openpgp import OpenPgpUsage  # noqa: E402
from yubikey_linux.usages.pam import PamUsage  # noqa: E402
from yubikey_linux.usages.static_password import StaticPasswordUsage  # noqa: E402


# ================================================================ parse_kv
@pytest.mark.parametrize("items,expected", [
    (None, {}), ([], {}), (["a=1"], {"a": "1"}), (["a=1", "b=x,y"], {"a": "1", "b": "x,y"}),
    (["url=http://h/?q=1"], {"url": "http://h/?q=1"}), ([" k =v "], {"k": "v "}), (["a="], {"a": ""}),
    (["a=1", "a=2"], {"a": "2"}),
])
def test_parse_kv(items, expected):
    assert climain.parse_kv(items) == expected


@pytest.mark.parametrize("item", ["novalue", "", "a:b"])
def test_parse_kv_invalid(item):
    with pytest.raises(E.ValidationError, match="key=value"):
        climain.parse_kv([item])


# ================================================================ parser
P = climain.build_parser()


@pytest.mark.parametrize("argv,attrs", [
    (["doctor"], {"command": "doctor"}),
    (["devices"], {"command": "devices", "all": False, "watch": False, "no_probe": False, "interval": None}),
    (["devices", "--all", "--watch", "--no-probe", "--interval", "0.5"],
     {"all": True, "watch": True, "no_probe": True, "interval": 0.5}),
    (["device", "usb:1050"], {"command": "device", "id": "usb:1050"}),
    (["audit"], {"command": "audit", "domain": None, "failed": False}),
    (["audit", "--domain", "keys", "--domain", "kernel", "--failed"], {"domain": ["keys", "kernel"], "failed": True}),
    (["usages"], {"command": "usages"}),
    (["usage", "plan", "pam", "-o", "mode=key_only", "--opt", "fallback=no", "-y", "--user", "bob"],
     {"command": "usage", "action": "plan", "id": "pam", "opt": ["mode=key_only", "fallback=no"], "yes": True,
      "user": "bob"}),
    (["usage", "revert", "ssh"], {"action": "revert", "opt": None, "yes": False, "user": None}),
    (["wizard"], {"command": "wizard", "id": None, "advanced": False}),
    (["wizard", "pam", "--advanced"], {"id": "pam", "advanced": True}),
    (["deps", "check"], {"command": "deps", "action": "check", "family": None, "group": None, "missing": False}),
    (["deps", "packages", "--family", "fedora", "--group", "core", "--missing", "-y"],
     {"family": "fedora", "group": ["core"], "missing": True, "yes": True}),
    (["udev", "render"], {"command": "udev", "action": "render"}),
    (["udev", "install", "-y"], {"action": "install", "yes": True}),
    (["autostart", "status"], {"command": "autostart", "action": "status"}),
    (["journal", "--all", "--revert-all"], {"command": "journal", "all": True, "revert_all": True}),
    (["language"], {"command": "language", "code": None}),
    (["language", "fr"], {"code": "fr"}),
    (["api", "serve", "--port", "9000"], {"command": "api", "action": "serve", "port": 9000}),
    (["api", "token"], {"action": "token", "port": None}),
    (["gui", "--advanced", "--page", "audit"], {"command": "gui", "advanced": True, "page": "audit"}),
    (["tray"], {"command": "tray"}),
    (["--json", "--dry-run", "-vv", "--lang", "de", "usages"],
     {"json": True, "dry_run": True, "verbose": 2, "lang": "de"}),
    ([], {"command": None, "json": False, "dry_run": False, "verbose": 0, "lang": None}),
])
def test_parser(argv, attrs):
    ns = P.parse_args(argv)
    for k, v in attrs.items():
        assert getattr(ns, k) == v, k


@pytest.mark.parametrize("argv", [["usage", "frobnicate", "pam"], ["usage", "plan"], ["deps", "remove"],
                                  ["udev", "x"], ["autostart"], ["api", "start"], ["bogus"], ["device"],
                                  ["devices", "--interval", "fast"]])
def test_parser_rejects(argv, capsys):
    with pytest.raises(SystemExit) as ei:
        P.parse_args(argv)
    assert ei.value.code == 2


def test_parser_version(capsys):
    with pytest.raises(SystemExit) as ei:
        P.parse_args(["--version"])
    assert ei.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_every_subcommand_has_handler():
    sub = next(a for a in P._actions if a.dest == "command")
    for name in sub.choices:
        assert hasattr(climain.Cli, "cmd_" + name.replace("-", "_")), name


# ================================================================ main() exit codes
@pytest.fixture
def no_logging(monkeypatch):
    monkeypatch.setattr(climain, "setup_logging", lambda v: None)


ERRORS = [(E.YklError("x"), 1), (E.ValidationError("x"), 2), (E.DependencyError("x"), 3),
          (E.CommandError("x"), 4), (E.PermissionDeniedError("x"), 5), (E.DeviceError("x"), 6),
          (E.UnsupportedError("x"), 7), (E.ConfigurationError("x"), 8), (E.TransactionError("x", True), 9),
          (E.SafetyError("x"), 10)]


@pytest.mark.parametrize("exc,code", ERRORS, ids=[type(e).__name__ for e, _ in ERRORS])
def test_main_maps_errors_to_exit_codes(monkeypatch, capsys, no_logging, exc, code):
    exc.message = "something bad"
    exc.hint = "do this"

    class Boom:
        def __init__(self, args):
            pass

        def run(self):
            raise exc
    monkeypatch.setattr(climain, "Cli", Boom)
    assert climain.main(["usages"]) == code
    err = capsys.readouterr().err
    assert "yubikey-linux: something bad" in err and "hint: do this" in err


def test_main_without_hint(monkeypatch, capsys, no_logging):
    class Boom:
        def __init__(self, args):
            pass

        def run(self):
            raise E.DeviceError("unplugged")
    monkeypatch.setattr(climain, "Cli", Boom)
    assert climain.main(["devices"]) == 6
    assert "hint" not in capsys.readouterr().err


def test_main_keyboard_interrupt(monkeypatch, no_logging):
    class Boom:
        def __init__(self, args):
            pass

        def run(self):
            raise KeyboardInterrupt
    monkeypatch.setattr(climain, "Cli", Boom)
    assert climain.main(["devices"]) == 130


def test_main_success_and_args_passed(monkeypatch, no_logging):
    seen = {}

    class Ok:
        def __init__(self, args):
            seen["args"] = args

        def run(self):
            return 0
    monkeypatch.setattr(climain, "Cli", Ok)
    assert climain.main(["--json", "journal"]) == 0
    assert seen["args"].json and seen["args"].command == "journal"


def test_main_unexpected_exception_propagates(monkeypatch, no_logging):
    class Boom:
        def __init__(self, args):
            pass

        def run(self):
            raise RuntimeError("bug")
    monkeypatch.setattr(climain, "Cli", Boom)
    with pytest.raises(RuntimeError):
        climain.main(["usages"])


@pytest.mark.parametrize("fn,cmd", [("gui_main", "gui"), ("tray_main", "tray")])
def test_entry_points(monkeypatch, fn, cmd):
    seen = {}
    monkeypatch.setattr(climain, "main", lambda argv: seen.setdefault("argv", argv) and 0)
    monkeypatch.setattr(sys, "argv", ["prog", "--advanced"])
    getattr(climain, fn)()
    assert seen["argv"] == [cmd, "--advanced"]


# ================================================================ Cli with fake app
@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setattr(hardening, "SYSCTL_DROPIN", str(tmp_path / "sysctl.conf"))
    pamdir = tmp_path / "pam.d"
    pamdir.mkdir()
    (pamdir / "sudo").write_text(DEBIAN_SUDO)
    reg = UsageRegistry([PamUsage(str(pamdir)), PackageSigningUsage(), StaticPasswordUsage(), OpenPgpUsage(),
                         SysctlHardeningUsage(), OathUsage()])
    return FakeApp(tmp_path, usages=reg, devices=[device(["fido2", "openpgp"])])


def run_cli(app, argv, inputs=(), secrets=(), dry=None):
    args = climain.build_parser().parse_args(argv)
    if dry is not None:
        app.dry_run = dry
    out, err = stream(), stream()
    it, sit = iter(inputs), iter(secrets)
    cli = climain.Cli(args, app=app, out=out, err=err, input_fn=lambda p="": next(it),
                      secret_fn=lambda p="": next(sit))
    rc = cli.run()
    return rc, out.getvalue()


def test_cli_lang_option_switches_translator(app):
    run_cli(app, ["--lang", "fr", "language"])
    assert app.translator.language == "fr"
    app.translator.set_language("en")


def test_cli_colors_disabled_on_non_tty(app):
    args = climain.build_parser().parse_args(["usages"])
    assert climain.Cli(args, app=app, out=stream()).colors is False


def test_cmd_usages_json(app):
    rc, out = run_cli(app, ["--json", "usages"])
    data = json.loads(out)
    assert rc == 0 and [d["id"] for d in data] == app.usages.ids()
    assert all("status" in d and "options" in d for d in data)


def test_cmd_usages_table(app):
    rc, out = run_cli(app, ["usages"])
    lines = out.splitlines()
    assert rc == 0 and lines[0].split()[:2] == ["ID", "Usage"]
    assert any(l.startswith("package-signing") for l in lines)


def test_cmd_usage_show_json_and_text(app):
    rc, out = run_cli(app, ["--json", "usage", "show", "openpgp"])
    assert rc == 0 and json.loads(out)["id"] == "openpgp"
    rc, out = run_cli(app, ["usage", "show", "openpgp"])
    assert "admin_pin *" in out and "secret" in out
    assert "missing: gpg" in out


def test_cmd_usage_plan_json(app):
    rc, out = run_cli(app, ["--json", "usage", "plan", "package-signing", "-o", "key=ABC", "-o", "formats=rpm"])
    d = json.loads(out)
    assert rc == 0 and d["usage"] == "package-signing" and len(d["changes"]) == 1
    assert d["options"] == {"key": "ABC", "formats": ["rpm"]}


def test_cmd_usage_plan_text_includes_diff(app):
    rc, out = run_cli(app, ["usage", "plan", "package-signing", "-o", "key=ABC", "-o", "formats=deb"])
    assert "Plan for 'package-signing'" in out and '+DEBSIGN_KEYID="ABC"' in out


def test_cmd_usage_plan_secret_prompted(app, monkeypatch):
    monkeypatch.delenv("YKL_ADMIN_PIN", raising=False)
    rc, out = run_cli(app, ["--json", "usage", "plan", "openpgp", "-o", "generate=no"], secrets=["99999999"])
    assert rc == 0 and "99999999" not in out


def test_cmd_usage_plan_secret_from_env(app, monkeypatch):
    monkeypatch.setenv("YKL_ADMIN_PIN", "77777777")
    monkeypatch.setattr(sys, "stdin", stream())
    rc, out = run_cli(app, ["--json", "usage", "plan", "openpgp"])
    assert rc == 0 and "77777777" not in out


def test_cmd_usage_plan_invalid_option(app):
    with pytest.raises(E.ValidationError):
        run_cli(app, ["usage", "plan", "package-signing", "-o", "nope=1"])
    with pytest.raises(E.ValidationError):
        run_cli(app, ["usage", "plan", "unknown-usage"])


def test_cmd_usage_apply_confirmed(app):
    rc, out = run_cli(app, ["usage", "apply", "static-password"], inputs=["y"])
    assert rc == 0 and len(app.applied) == 1
    assert "tx0001" in out and "usage test static-password" in out


@pytest.mark.parametrize("answer", ["", "n", "no", "nope"])
def test_cmd_usage_apply_declined(app, answer):
    rc, out = run_cli(app, ["usage", "apply", "static-password"], inputs=[answer])
    assert rc == 1 and app.applied == []


@pytest.mark.parametrize("answer", ["y", "YES", "oui", "o", "j", "ja", "s", "si", "sí"])
def test_confirm_accepts_localized_yes(app, answer):
    rc, _ = run_cli(app, ["usage", "apply", "static-password"], inputs=[answer])
    assert rc == 0


def test_cmd_usage_apply_yes_flag(app):
    rc, _ = run_cli(app, ["usage", "apply", "static-password", "-y"])
    assert rc == 0 and len(app.applied) == 1


def test_confirm_refuses_non_tty_without_yes(app, monkeypatch):
    monkeypatch.setattr(sys, "stdin", stream())
    args = climain.build_parser().parse_args(["usage", "apply", "static-password"])
    cli = climain.Cli(args, app=app, out=stream())
    with pytest.raises(E.ValidationError, match="--yes"):
        cli.confirm("ok?")


def test_cmd_usage_apply_dry_run_lists_commands(app):
    app.runner.recorded.append(["ykman", "otp", "static"])
    rc, out = run_cli(app, ["usage", "apply", "static-password", "-y"], dry=True)
    assert rc == 0 and "$ ykman otp static" in out and "dry-run" in out


def test_cmd_usage_apply_root_plan_elevates(app, monkeypatch):
    monkeypatch.setattr(climain, "is_root", lambda: False)
    monkeypatch.setattr(climain, "elevate_argv", lambda argv: ["sudo"] + argv)
    called = {}

    class Exec(Exception):
        pass

    def fake_exec(prog, argv):
        called["argv"] = argv
        raise Exec
    monkeypatch.setattr(climain.os, "execvp", fake_exec)
    with pytest.raises(Exec):
        run_cli(app, ["usage", "apply", "sysctl-hardening", "-y"])
    argv = called["argv"]
    assert argv[0] == "sudo"
    # sudo resets PYTHONPATH: the root command carries the package location (or the root launcher)
    assert argv[1].endswith("yubikey-linux-root") or (
        argv[1] == "env" and argv[2].startswith("PYTHONPATH=") and argv[-len(sys.argv[1:]) - 2:-len(sys.argv[1:])] == ["-m", "yubikey_linux"]
        if sys.argv[1:] else argv[-2:] == ["-m", "yubikey_linux"])
    assert app.applied == []


def test_cmd_usage_apply_root_plan_without_helper(app, monkeypatch):
    monkeypatch.setattr(climain, "is_root", lambda: False)
    monkeypatch.setattr(climain, "elevate_argv", lambda argv: None)
    with pytest.raises(E.PermissionDeniedError):
        run_cli(app, ["usage", "apply", "sysctl-hardening", "-y"])


def test_cmd_usage_apply_root_plan_as_root(app, monkeypatch):
    monkeypatch.setattr(climain, "is_root", lambda: True)
    rc, _ = run_cli(app, ["usage", "apply", "sysctl-hardening", "-y"])
    assert rc == 0 and app.applied


def test_cmd_usage_apply_root_plan_dry_run_no_elevation(app, monkeypatch):
    monkeypatch.setattr(climain, "is_root", lambda: False)
    rc, _ = run_cli(app, ["usage", "apply", "sysctl-hardening", "-y"], dry=True)
    assert rc == 0


def test_apply_empty_plan(app, tmp_path):
    from yubikey_linux.core.transaction import Plan
    args = climain.build_parser().parse_args(["usage", "apply", "pam"])
    out = stream()
    cli = climain.Cli(args, app=app, out=out)
    assert cli._apply(Plan("x", "nothing")) == 0
    assert _("usage.nothing_to_apply") in out.getvalue()
    assert app.applied == []


def test_cmd_usage_test_json(app):
    rc, out = run_cli(app, ["--json", "usage", "test", "pam", "-o", f"user={TEST_USER}"])
    res = json.loads(out)
    assert rc == 1 and res[0]["name"] == "sudo: module configured" and res[0]["ok"] is False


def test_cmd_usage_revert(app):
    rc, out = run_cli(app, ["usage", "revert", "pam", "-y"])
    assert rc == 0 and "tx0001: ok" in out and app.reverted == ["pam"]


def test_cmd_usage_revert_with_errors(app):
    app.usages.register(type("B", (StaticPasswordUsage,), {"id": "broken"})())
    rc, out = run_cli(app, ["--json", "usage", "revert", "broken", "-y"])
    assert rc == 1 and json.loads(out) == {"tx0002": ["block /x: boom"]}


def test_cmd_usage_revert_declined(app):
    rc, _ = run_cli(app, ["usage", "revert", "pam"], inputs=["n"])
    assert rc == 1 and app.reverted == []


# ---------------------------------------------------------------- devices / device
def test_cmd_devices_json_and_table(app):
    rc, out = run_cli(app, ["--json", "devices"])
    assert rc == 0 and json.loads(out)[0]["id"] == "usb:1050:0407:12345678"
    rc, out = run_cli(app, ["devices"])
    assert "001:007" in out and "1050:0407" in out and "fido2,openpgp" in out


def test_cmd_devices_none(tmp_path):
    rc, out = run_cli(FakeApp(tmp_path), ["devices"])
    assert rc == 0 and "No hardware security device" in out


def test_cmd_devices_advisories(tmp_path):
    rep = ProviderReport("ykman", properties={"advisories": [{"id": "YSA-2024-03", "title": "EUCLEAK"}]})
    rc, out = run_cli(FakeApp(tmp_path, devices=[device(reports=[rep])]), ["devices"])
    assert "! YubiKey 5 NFC: YSA-2024-03 -- EUCLEAK" in out


def test_cmd_device(app):
    rc, out = run_cli(app, ["device", "12345678"])
    assert rc == 0 and "Yubico YubiKey 5 NFC" in out and "fido2" in out
    rc, out = run_cli(app, ["--json", "device", "usb:1050:0407:12345678"])
    assert json.loads(out)["serial"] == "12345678"


def test_cmd_device_with_objects_and_errors(tmp_path):
    rep = ProviderReport("gpg-card", objects=[{"type": "openpgp-key", "slot": "signature", "fingerprint": ""}],
                         errors=["card busy"])
    d = device(reports=[rep])
    rc, out = run_cli(FakeApp(tmp_path, devices=[d]), ["device", d.id])
    assert "type=openpgp-key, slot=signature" in out and "[gpg-card] card busy" in out


def test_cmd_device_not_found(app):
    with pytest.raises(E.ValidationError, match="device not found"):
        run_cli(app, ["device", "nope"])


# ---------------------------------------------------------------- audit
def report(statuses):
    return AuditReport([Finding(f"c{i}", f"check {i}", "keys", Severity.HIGH, s, "ev", "fix it", "pam")
                        for i, s in enumerate(statuses)])


@pytest.mark.parametrize("statuses,rc", [([Status.PASS, Status.PASS], 0), ([Status.FAIL, Status.FAIL], 1),
                                         ([Status.PASS, Status.WARN], 0), ([Status.NA], 1)])
def test_cmd_audit_exit_code(tmp_path, statuses, rc):
    app = FakeApp(tmp_path, audit_report=report(statuses))
    assert run_cli(app, ["audit"])[0] == rc
    code, out = run_cli(app, ["--json", "audit", "--domain", "keys"])
    assert code == rc and "score" in json.loads(out)
    assert app.audit_domains == ["keys"]


def test_cmd_audit_text(tmp_path):
    rc, out = run_cli(FakeApp(tmp_path, audit_report=report([Status.PASS, Status.FAIL])), ["audit", "--failed"])
    assert "Security score: 50/100" in out and "Top recommendations" in out
    assert "yubikey-linux wizard pam" in out


# ---------------------------------------------------------------- doctor
def health(ok=True):
    dep = Dependency("ykman", "binary", ("ykman",), "ykman", {"debian": ["yubikey-manager"]}, required=True)
    deps = DependencyReport([DependencyStatus(dep, ok, "/usr/bin/ykman" if ok else "")])
    udev = UdevStatus(ok, ok, generic_fido_rule=ok)
    from helpers_usages import distro
    return HealthReport(distro(), DesktopInfo("GNOME", "wayland", True), deps, udev,
                        [{"name": "pcscd.socket", "active": True, "enabled": True}],
                        [] if ok else ["required dependency missing: ykman"])


def test_cmd_doctor_ok(tmp_path):
    rc, out = run_cli(FakeApp(tmp_path, health_report=health(True)), ["doctor"])
    assert rc == 0 and "Everything needed is installed" in out and "GNOME hides tray icons" in out
    assert "service pcscd.socket: active=True" in out


def test_cmd_doctor_issues(tmp_path):
    rc, out = run_cli(FakeApp(tmp_path, health_report=health(False)), ["doctor"])
    assert rc == 1 and "required dependency missing: ykman" in out and "yubikey-linux deps install" in out


def test_cmd_doctor_json_and_default_command(tmp_path):
    rc, out = run_cli(FakeApp(tmp_path, health_report=health(False)), ["--json"])
    assert rc == 1 and json.loads(out)["ok"] is False


# ---------------------------------------------------------------- journal / language
def test_cmd_journal(app):
    app.journal.append({"id": "t1", "usage": "pam", "time": "2026-01-01T00:00:00", "summary": "s"})
    app.journal.append({"id": "t2", "usage": "ssh", "time": "2026-01-02T00:00:00", "summary": "s2"})
    app.journal.mark_reverted("t2")
    rc, out = run_cli(app, ["--json", "journal"])
    assert [e["id"] for e in json.loads(out)] == ["t1"]
    rc, out = run_cli(app, ["journal", "--all"])
    assert "t1" in out and "t2" in out and "reverted" in out


def test_cmd_journal_revert_all(app):
    rc, out = run_cli(app, ["journal", "--revert-all"])
    assert rc == 0 and "tx0001: reverted" in out and app.reverted == [None]


def test_cmd_language_list_and_set(app):
    rc, out = run_cli(app, ["--json", "language"])
    d = json.loads(out)
    assert d["current"] == "en" and "zh_TW" in d["available"]
    rc, out = run_cli(app, ["language", "de_DE.UTF-8"])
    assert app.settings.language == "de" and app.saved == 1
    assert "* de" in out
    app.translator.set_language("en")


def test_cmd_language_unknown_falls_back(app):
    run_cli(app, ["language", "tlh"])
    assert app.settings.language == "en"


def test_journal_helper_type(app):
    assert isinstance(app.journal, Journal)


# ---------------------------------------------------------------- api token / autostart / udev / deps
def test_cmd_api_token(app, tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    rc, out = run_cli(app, ["api", "token"])
    tok = (tmp_path / "cfg" / "yubikey-linux" / "api-token").read_text().strip()
    assert rc == 0 and out.strip() == tok and len(tok) >= 32
    assert run_cli(app, ["api", "token"])[1].strip() == tok


def test_cmd_autostart(app, tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    entry = tmp_path / "cfg" / "autostart"
    rc, out = run_cli(app, ["--json", "autostart", "enable"])
    d = json.loads(out)
    assert rc == 0 and d["enabled"] is True and d["path"].startswith(str(entry))
    assert app.settings.autostart_tray is True and app.saved == 1
    rc, out = run_cli(app, ["autostart", "status"])
    assert "autostart: True" in out
    run_cli(app, ["autostart", "disable"])
    assert app.settings.autostart_tray is False and not list(entry.iterdir())


def test_cmd_udev_render(app):
    from types import SimpleNamespace
    app.kb = SimpleNamespace(raw=None)
    rc, out = run_cli(app, ["udev", "render"])
    assert rc == 0 and out.startswith("# 70-yubikey-linux.rules")


def test_cmd_udev_status(app):
    from types import SimpleNamespace
    app.kb = SimpleNamespace(raw={})
    app.udev = SimpleNamespace(status=lambda raw: UdevStatus(False, False, covered_vendors=["1050"],
                                                             uncovered_vendors=["20a0"]))
    rc, out = run_cli(app, ["udev", "status"])
    assert rc == 1 and "uncovered: 20a0" in out
    rc, out = run_cli(app, ["--json", "udev", "status"])
    assert json.loads(out)["ok"] is False


def _deps_app(app):
    from types import SimpleNamespace
    present = Dependency("git", "binary", ("git",), "git", {"debian": ["git"]})
    absent = Dependency("ykman", "binary", ("ykman",), "ykman", {"debian": ["yubikey-manager"]}, required=True)
    rep = DependencyReport([DependencyStatus(present, True, "/usr/bin/git"), DependencyStatus(absent, False)])
    app.dependencies = lambda refresh=False: rep
    app.catalog = SimpleNamespace(all_packages=lambda family, groups=None: ["git", "yubikey-manager"])
    return app


def test_cmd_deps_check(app):
    rc, out = run_cli(_deps_app(app), ["deps", "check"])
    assert rc == 1 and "ok  git" in out and "MISSING ykman" in out
    rc, out = run_cli(_deps_app(app), ["--json", "deps", "check"])
    assert [d["id"] for d in json.loads(out)] == ["git", "ykman"]


@pytest.mark.parametrize("argv,expected", [(["deps", "packages"], ["git", "yubikey-manager"]),
                                           (["deps", "packages", "--missing"], ["yubikey-manager"])])
def test_cmd_deps_packages(app, argv, expected):
    rc, out = run_cli(_deps_app(app), argv)
    assert rc == 0 and out.split() == expected
    rc, out = run_cli(_deps_app(app), ["--json"] + argv)
    assert json.loads(out) == expected


# ---------------------------------------------------------------- deps install: on demand
def _on_demand_app(app):
    from types import SimpleNamespace
    def dep(i, group, caution=""):
        return DependencyStatus(Dependency(i, "binary", (i,), i, {"debian": ["pkg-" + i]}, group=group,
                                           caution=caution), False)
    rep = DependencyReport([dep("pyqt", "gui"), dep("pam_u2f", "pam"), dep("pamu2fcfg", "pam"),
                            dep("usbguard", "hardening", "blocks USB")])
    app.dependencies = lambda refresh=False: rep
    app.distro = distro("debian")
    app.dry_run = True
    app.runner = DryRunRunner()
    app.services = SimpleNamespace(status=lambda *a: SimpleNamespace(init="systemd"))
    return app


@pytest.mark.parametrize("args,expected", [
    ([], {"pkg-pyqt"}),
    (["--usage", "pam"], {"pkg-pam_u2f", "pkg-pamu2fcfg"}),
    (["--dep", "usbguard"], {"pkg-usbguard"}),
    (["--group", "hardening"], {"pkg-usbguard"}),
    (["--group", "all"], {"pkg-pyqt", "pkg-pam_u2f", "pkg-pamu2fcfg", "pkg-usbguard"})])
def test_deps_install_is_on_demand(app, args, expected):
    rc, out = run_cli(_on_demand_app(app), ["deps", "install", "-y"] + args)
    line = next(x for x in out.splitlines() if x.startswith("$ "))
    assert rc == 0 and {w for w in line.split() if w.startswith("pkg-")} == expected


def test_deps_install_unknown_dependency(app):
    with pytest.raises(E.ValidationError, match="nope"):
        run_cli(_on_demand_app(app), ["deps", "install", "-y", "--dep", "nope"])
