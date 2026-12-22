"""Qt-free GUI code: view models (MVVM) and terminal emulator discovery."""

import os
import shlex
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers_usages import ctx, device, english_translator  # noqa: E402,F401

from yubikey_linux.audit.model import AuditReport, Finding, Severity, Status  # noqa: E402
from yubikey_linux.core.capability import Capability, CapabilityState  # noqa: E402
from yubikey_linux.devices.model import ProviderReport  # noqa: E402
from yubikey_linux.gui import terminal, viewmodels as vm  # noqa: E402
from yubikey_linux.usages.base import UsageState  # noqa: E402
from yubikey_linux.usages.devsecops import PackageSigningUsage  # noqa: E402
from yubikey_linux.usages.hardening import SysctlHardeningUsage  # noqa: E402
from yubikey_linux.usages.openpgp import OpenPgpUsage  # noqa: E402
from yubikey_linux.usages.pam import PamUsage  # noqa: E402
from yubikey_linux.usages.ssh import SshUsage  # noqa: E402


# ================================================================ helpers
@pytest.mark.parametrize("score,color", [(None, "#757575"), (100, "#2e7d32"), (75, "#2e7d32"), (74, "#ef6c00"),
                                         (50, "#ef6c00"), (49, "#c62828"), (0, "#c62828")])
def test_score_color(score, color):
    assert vm.score_color(score) == color


@pytest.mark.parametrize("state,ok", [(s.value, s is not UsageState.UNSUPPORTED) for s in UsageState])
def test_usage_state_is_actionable(state, ok):
    assert vm.usage_state_is_actionable(state) is ok


def test_state_colors_cover_audit_and_usage_states():
    for s in Status:
        assert s.value in vm.STATE_COLORS
    for s in UsageState:
        assert s.value in vm.STATE_COLORS


# ================================================================ devices
def test_device_rows():
    rep = ProviderReport("ykman", properties={"advisories": [{"id": "YSA-1", "title": "bad"}]}, errors=["timeout"])
    d = device(["fido2", "piv"], unavailable=["openpgp"], reports=[rep])
    tpm = device(["tpm2"], usb=False, serial="t")
    rows = vm.device_rows([d, tpm])
    r = rows[0]
    assert (r.id, r.bus, r.vidpid, r.vendor, r.model, r.firmware, r.serial) == \
        ("usb:1050:0407:12345678", "001:007", "1050:0407", "Yubico", "YubiKey 5 NFC", "5.4.3", "12345678")
    assert r.capabilities == "fido2, piv"
    assert r.warnings == ["YSA-1: bad", "[ykman] timeout"]
    assert rows[1].bus == "tpm" and rows[1].vidpid == "-"


def test_device_details_escapes_html():
    d = device(["fido2"], model="<script>alert(1)</script>", vendor="A&B")
    d.capabilities.set(Capability("piv", CapabilityState.REQUIRES_FIRMWARE, "kb", "needs <5.7>"))
    d.reports.append(ProviderReport("x", objects=[{"label": "<b>key</b>", "empty": ""}]))
    html = vm.device_details(d)
    assert "<script>" not in html and "&lt;script&gt;" in html and "A&amp;B" in html
    assert "needs &lt;5.7&gt;" in html
    assert "label=&lt;b&gt;key&lt;/b&gt;" in html and "empty=" not in html
    assert vm.STATE_COLORS["pass"] in html and vm.STATE_COLORS["warn"] in html
    assert "hidraw: /dev/hidraw0" in html


def test_device_details_without_usb_or_objects():
    d = device(["tpm2"], usb=False)
    html = vm.device_details(d)
    assert "<h4>Objects</h4>" not in html and "lsusb" not in html and "interfaces" not in html


def test_usage_rows(tmp_path):
    c = ctx(tmp_path, present=["visudo"])
    rows = vm.usage_rows([SysctlHardeningUsage(), PackageSigningUsage()], c)
    assert rows[0].id == "sysctl-hardening" and rows[0].state == "ready" and rows[0].detail == ""
    assert rows[1].state == "missing_dependency" and rows[1].detail == "gpg"
    assert rows[1].state_label == "missing dependency"
    assert rows[0].title and rows[0].title != "usage.sysctl.title"


# ================================================================ WizardModel
@pytest.fixture
def pam_model(tmp_path):
    pamdir = tmp_path / "pam.d"
    pamdir.mkdir()
    return lambda advanced: vm.WizardModel(PamUsage(str(pamdir)), ctx(tmp_path), advanced)


def names(specs):
    return [s.name for s in specs]


def test_wizard_visible_basic(pam_model):
    assert names(pam_model(False).visible()) == ["mode", "fallback", "services", "enroll", "user"]


def test_wizard_visible_advanced(pam_model):
    assert names(pam_model(True).visible()) == ["mode", "fallback", "services", "backend", "enroll", "user",
                                                "authfile_scope", "authfile", "require_pin", "origin", "debug",
                                                "force"]


def test_wizard_visibility_follows_values(pam_model):
    m = pam_model(True)
    m.set("backend", "yubico")
    v = names(m.visible())
    assert "enroll" not in v and "origin" not in v and "require_pin" not in v and "authfile_scope" not in v
    m.set("backend", "u2f")
    m.set("authfile_scope", "user")
    assert "authfile" not in names(m.visible()) and "authfile_scope" in names(m.visible())


def test_wizard_initial_values_are_defaults(pam_model, tmp_path):
    m = pam_model(False)
    assert m.values["mode"] == "key_and_password" and m.values["services"] == ["sudo"]
    assert m.values["authfile"] == str(tmp_path / "etc-yubico" / "u2f_keys")


def test_wizard_raw(pam_model):
    m = pam_model(False)
    m.set("services", ["sudo", "su"])
    m.set("user", None)
    raw = m.raw()
    assert raw["services"] == "sudo,su" and "user" not in raw and raw["fallback"] is True


def test_wizard_cli_args_defaults_only_is_empty(pam_model):
    """Untouched values (including the list default ['sudo']) produce no -o argument."""
    assert pam_model(False).cli_args() == []
    assert pam_model(True).cli_args() == []


def test_wizard_cli_args_changes(pam_model):
    m = pam_model(False)
    m.set("mode", "key_only")
    m.set("fallback", False)
    m.set("services", ["sudo", "su"])
    m.set("debug", True)
    assert m.cli_args() == ["-o", "mode=key_only", "-o", "fallback=no", "-o", "services=sudo,su", "-o", "debug=yes"]


def test_wizard_cli_args_list_equal_to_default_excluded(pam_model):
    m = pam_model(False)
    m.set("services", ["sudo"])
    assert m.cli_args() == []


def test_wizard_cli_args_excludes_secrets_and_empty(tmp_path):
    m = vm.WizardModel(OpenPgpUsage(), ctx(tmp_path), True)
    m.set("admin_pin", "12345678")
    m.set("identity", "")
    m.set("algorithm", "curve25519")
    args = m.cli_args()
    assert args == ["-o", "algorithm=curve25519"]
    assert "12345678" not in " ".join(args)
    assert m.raw()["admin_pin"] == "12345678"        # still sent to the plan, never to the command line


def test_wizard_cli_args_roundtrip_through_parser(tmp_path):
    from yubikey_linux.cli.main import build_parser, parse_kv
    pamdir = tmp_path / "pam.d"
    pamdir.mkdir()
    m = vm.WizardModel(PamUsage(str(pamdir)), ctx(tmp_path), True)
    m.set("services", ["sudo", "polkit-1"])
    m.set("require_pin", True)
    ns = build_parser().parse_args(["usage", "plan", "pam"] + m.cli_args())
    parsed = m.usage.parse_options(m.ctx, parse_kv(ns.opt))
    assert parsed["services"] == ["sudo", "polkit-1"] and parsed["require_pin"] is True


def test_wizard_ssh_mode_visibility(tmp_path):
    m = vm.WizardModel(SshUsage(), ctx(tmp_path), False)
    assert "gpg_key" not in names(m.visible()) and "key_type" in names(m.visible())
    m.set("mode", "gpg-agent")
    assert "gpg_key" in names(m.visible()) and "key_type" not in names(m.visible())


# ================================================================ DashboardModel
def test_dashboard_from_report():
    fs = [Finding("a", "A", "keys", Severity.LOW, Status.PASS),
          Finding("b", "B", "keys", Severity.CRITICAL, Status.FAIL, "ev", "fix", "pam"),
          Finding("c", "C", "kernel", Severity.MEDIUM, Status.WARN, usage="sysctl-hardening"),
          Finding("d", "D", "kernel", Severity.HIGH, Status.NA)]
    dm = vm.DashboardModel.from_report(AuditReport(fs))
    rep = AuditReport(fs)
    assert dm.score == rep.score and dm.grade == rep.grade
    assert [d["key"] for d in dm.domains] == ["keys", "kernel"]
    keys = dm.domains[0]
    assert keys["pass"] == 1 and keys["fail"] == 1 and keys["color"] == vm.score_color(keys["score"])
    assert keys["title"] and keys["title"] != "domain.keys"
    assert [t["title"] for t in dm.top] == ["B", "C"]
    assert dm.top[0]["color"] == vm.STATE_COLORS["fail"] and dm.top[0]["usage"] == "pam"


def test_dashboard_top_limit_and_empty():
    fs = [Finding(str(i), str(i), "keys", Severity.LOW, Status.FAIL) for i in range(20)]
    assert len(vm.DashboardModel.from_report(AuditReport(fs), top=5).top) == 5
    empty = vm.DashboardModel.from_report(AuditReport([]))
    assert empty.score is None and empty.grade == "-" and empty.domains == [] and empty.top == []


# ================================================================ terminal
def test_hold_wraps_and_quotes():
    argv = terminal.hold(["gpg", "--card-edit", "it's"])
    assert argv[:2] == ["sh", "-c"]
    assert argv[2].startswith("gpg --card-edit 'it'\"'\"'s'; rc=$?;")
    assert "read _; exit $rc" in argv[2]
    assert shlex.split(argv[2].split(";")[0]) == ["gpg", "--card-edit", "it's"]


@pytest.mark.parametrize("available,expected_prefix", [
    ({"x-terminal-emulator"}, ["/usr/bin/x-terminal-emulator", "-e"]),
    ({"gnome-terminal", "xterm"}, ["/usr/bin/gnome-terminal", "--wait", "--"]),
    ({"konsole"}, ["/usr/bin/konsole", "--nofork", "-e"]),
    ({"xfce4-terminal"}, ["/usr/bin/xfce4-terminal", "--disable-server", "-x"]),
    ({"kitty", "xterm"}, ["/usr/bin/kitty"]),
    ({"foot"}, ["/usr/bin/foot"]),
    ({"xterm"}, ["/usr/bin/xterm", "-e"]),
])
def test_terminal_argv(available, expected_prefix):
    argv = terminal.terminal_argv(["ykman", "info"], which=lambda p: f"/usr/bin/{p}" if p in available else None)
    assert argv[:len(expected_prefix)] == expected_prefix
    assert argv[len(expected_prefix):] == terminal.hold(["ykman", "info"])


def test_terminal_argv_none_found():
    assert terminal.terminal_argv(["x"], which=lambda p: None) is None


def test_terminal_priority_order():
    seen = []
    terminal.terminal_argv(["x"], which=lambda p: seen.append(p))
    assert seen == [t for t, _ in terminal.TERMINALS]
