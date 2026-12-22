"""PIV, PKCS#11, LUKS, FIDO2, static password and Secure Boot usages."""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers_usages import ctx, device, english_translator  # noqa: E402,F401

from yubikey_linux.core.errors import ValidationError  # noqa: E402
from yubikey_linux.core.runner import DryRunRunner, ScriptedRunner  # noqa: E402
from yubikey_linux.core.transaction import FileContentChange, Journal, Transaction, revert_entry  # noqa: E402
from yubikey_linux.devices.model import ProviderReport  # noqa: E402
from yubikey_linux.usages import fido2, luks, pkcs11, piv, secureboot, static_password  # noqa: E402
from yubikey_linux.usages.base import UsageState  # noqa: E402


# ================================================================ PIV
@pytest.mark.parametrize("subject,expected", [
    ("alice", "CN=alice"), ("  Alice Smith ", "CN=Alice Smith"), ("CN=alice", "CN=alice"),
    ("CN=alice,O=Example", "CN=alice,O=Example"), ("CN=alice, O=Example, C=FR", "CN=alice, O=Example, C=FR"),
])
def test_validate_subject_ok(subject, expected):
    assert piv.validate_subject(subject) == expected


@pytest.mark.parametrize("subject", ["CN=", "=alice", "CN=a,,O=b", "CN=a=b", "C N=x", "CN=a,O", "1N=x", "CN=a;O=b,"])
def test_validate_subject_invalid(subject):
    with pytest.raises(ValidationError, match="invalid distinguished name"):
        piv.validate_subject(subject)


@pytest.mark.parametrize("subject", ["", "   "])
def test_validate_subject_empty(subject):
    with pytest.raises(ValidationError, match="required"):
        piv.validate_subject(subject)


def test_piv_self_signed_plan(tmp_path):
    c = ctx(tmp_path)
    plan = piv.PivUsage().plan(c, {"subject": "alice", "slot": "9c", "algorithm": "ECCP384"})
    mk, gen, cert = plan.changes
    pub = str(c.user.home / ".cache/yubikey-linux/piv-9c.pem")
    assert mk.argv == ["mkdir", "-p", str(c.user.home / ".cache/yubikey-linux")]
    assert gen.argv == ["ykman", "piv", "keys", "generate", "--algorithm", "ECCP384", "9c", pub]
    assert cert.argv == ["ykman", "piv", "certificates", "generate", "--subject", "CN=alice", "--valid-days", "365",
                         "9c", pub]
    assert cert.undo == ["ykman", "piv", "certificates", "delete", "9c"]
    assert any("slot 9c is replaced" in w for w in plan.warnings)
    assert plan.options["subject"] == "CN=alice"


def test_piv_csr_plan_with_policies(tmp_path):
    c = ctx(tmp_path)
    plan = piv.PivUsage().plan(c, {"subject": "CN=bob", "output": "csr", "pin_policy": "once",
                                   "touch_policy": "cached", "csr_path": str(tmp_path / "r.csr")})
    gen, req = plan.changes[1:]
    assert gen.argv[6:10] == ["--pin-policy", "ONCE", "--touch-policy", "CACHED"]
    assert req.argv[:4] == ["ykman", "piv", "certificates", "request"]
    assert req.argv[-1] == str(tmp_path / "r.csr")
    assert any("Send" in s for s in plan.manual_steps)


@pytest.mark.parametrize("days,ok", [(0, False), (1, True), (3650, True), (3651, False)])
def test_piv_valid_days_bounds(tmp_path, days, ok):
    if ok:
        assert piv.PivUsage().plan(ctx(tmp_path), {"subject": "a", "valid_days": str(days)})
    else:
        with pytest.raises(ValidationError, match="valid_days"):
            piv.PivUsage().plan(ctx(tmp_path), {"subject": "a", "valid_days": str(days)})


@pytest.mark.parametrize("algorithm", piv.ALGORITHMS)
def test_piv_algorithms_accepted(tmp_path, algorithm):
    plan = piv.PivUsage().plan(ctx(tmp_path), {"subject": "a", "algorithm": algorithm})
    assert algorithm in plan.changes[1].argv


def test_piv_unknown_slot(tmp_path):
    with pytest.raises(ValidationError):
        piv.PivUsage().plan(ctx(tmp_path), {"subject": "a", "slot": "9b"})


def test_piv_tests(tmp_path):
    r = ScriptedRunner().add(["ykman", "piv", "info"], "PIV version: 5.4.3\nSlot 9A:\n  Algorithm: ECCP256\n")
    assert piv.PivUsage().tests(ctx(tmp_path, runner=r), {"slot": "9a"})[0].ok
    assert not piv.PivUsage().tests(ctx(tmp_path, runner=r), {"slot": "9c"})[0].ok


# ================================================================ PKCS#11
def test_module_file():
    assert pkcs11.module_file("/x.so") == "# managed by yubikey-linux\nmodule: /x.so\ncritical: no\n"


def test_openssl_conf():
    text = pkcs11.openssl_conf("/lib/mod.so", "/ossl/pkcs11.so")
    lines = text.splitlines()
    assert "openssl_conf = openssl_init" in lines
    assert "module = /ossl/pkcs11.so" in lines
    assert "pkcs11-module-path = /lib/mod.so" in lines
    assert lines.count("activate = 1") == 2
    assert lines.index("[pkcs11_sect]") < lines.index("pkcs11-module-path = /lib/mod.so")


@pytest.mark.parametrize("name", list(pkcs11.MODULES))
def test_resolve_falls_back_to_first_candidate(monkeypatch, name):
    monkeypatch.setattr(pkcs11.os.path, "exists", lambda p: False)
    assert pkcs11.Pkcs11Usage.resolve(name) == pkcs11.MODULES[name][0]


@pytest.mark.parametrize("name", list(pkcs11.MODULES))
def test_resolve_picks_existing_candidate(monkeypatch, name):
    target = pkcs11.MODULES[name][-1]
    monkeypatch.setattr(pkcs11.os.path, "exists", lambda p: p == target)
    assert pkcs11.Pkcs11Usage.resolve(name) == target


def test_resolve_custom():
    assert pkcs11.Pkcs11Usage.resolve("custom", "/opt/my.so") == "/opt/my.so"


def test_module_candidates_are_absolute():
    for paths in pkcs11.MODULES.values():
        assert paths and all(p.startswith("/") and p.endswith((".so", ".so.2")) for p in paths)


def test_pkcs11_plan_custom_with_openssl(tmp_path):
    c = ctx(tmp_path)
    mod = tmp_path / "libfoo.so.1"
    mod.write_text("")
    plan = pkcs11.Pkcs11Usage().plan(c, {"module": "custom", "path": str(mod), "openssl": "yes"})
    modfile, cnf = plan.changes
    assert modfile.path == str(c.user.home / ".config/pkcs11/modules/yubikey-linux-libfoo.module")
    assert modfile.content == pkcs11.module_file(str(mod)) and modfile.mode == 0o644
    assert cnf.path == str(c.user.home / ".config/yubikey-linux/openssl-pkcs11.cnf")
    assert f"pkcs11-module-path = {mod}" in cnf.content
    assert any("OPENSSL_CONF" in s for s in plan.manual_steps)


def test_pkcs11_missing_module(tmp_path):
    with pytest.raises(ValidationError, match="not found"):
        pkcs11.Pkcs11Usage().plan(ctx(tmp_path), {"module": "custom", "path": str(tmp_path / "none.so")})


def test_pkcs11_custom_requires_path(tmp_path):
    with pytest.raises(ValidationError, match="'path' is required"):
        pkcs11.Pkcs11Usage().plan(ctx(tmp_path), {"module": "custom"})


def test_pkcs11_apply_rollback_restores(tmp_path):
    c = ctx(tmp_path)
    mod = tmp_path / "libbar.so"
    mod.write_text("")
    target = c.user.home / ".config/pkcs11/modules/yubikey-linux-libbar.module"
    target.parent.mkdir(parents=True)
    target.write_text("old content\n")
    j = Journal(tmp_path / "j.json")
    Transaction(pkcs11.Pkcs11Usage().plan(c, {"module": "custom", "path": str(mod)}), DryRunRunner(), j).execute()
    assert target.read_text() == pkcs11.module_file(str(mod))
    assert revert_entry(j.active()[0], DryRunRunner()) == []
    assert target.read_text() == "old content\n"


def test_pkcs11_tests(tmp_path):
    r = ScriptedRunner().add(["p11-kit", "list-modules"], "module: yubikey-linux-custom\n")
    assert pkcs11.Pkcs11Usage().tests(ctx(tmp_path, runner=r), {"module": "custom", "path": "/x/libz.so"})[0].ok


def test_pkcs11_no_device_needed(tmp_path):
    assert pkcs11.Pkcs11Usage().status(ctx(tmp_path, present=["p11-kit"])).state is UsageState.READY


# ================================================================ LUKS
@pytest.mark.parametrize("text,version", [("systemd 255 (255.4-1ubuntu8)\n+PAM +AUDIT", 255),
                                          ("systemd 247 (247.3-7)", 247), ("garbage", 0), ("", 0)])
def test_systemd_version(text, version):
    assert luks.systemd_version(text) == version


def luks_runner(version="systemd 252 (252.22)", is_luks=True):
    return ScriptedRunner().add(["systemctl", "--version"], version) \
        .add(["cryptsetup", "isLuks"], "", 0 if is_luks else 1)


def test_luks_plan(tmp_path):
    plan = luks.LuksUsage().plan(ctx(tmp_path, runner=luks_runner()), {"device": "/dev/nvme0n1p3"})
    ch = plan.changes[0]
    assert ch.argv == ["systemd-cryptenroll", "--fido2-device=auto", "--fido2-with-client-pin=yes",
                       "--fido2-with-user-presence=yes", "--fido2-with-user-verification=no", "/dev/nvme0n1p3"]
    assert ch.undo == ["systemd-cryptenroll", "--wipe-slot=fido2", "/dev/nvme0n1p3"]
    assert ch.requires_root and ch.interactive
    assert any("initramfs-tools" in s for s in plan.manual_steps)


def test_luks_flags_and_family(tmp_path):
    plan = luks.LuksUsage().plan(ctx(tmp_path, runner=luks_runner(), family="fedora"),
                                 {"device": "/dev/sda2", "client_pin": "no", "user_presence": "no",
                                  "user_verification": "yes"})
    assert plan.changes[0].argv[2:5] == ["--fido2-with-client-pin=no", "--fido2-with-user-presence=no",
                                         "--fido2-with-user-verification=yes"]
    assert any("dracut -f" in s for s in plan.manual_steps)


@pytest.mark.parametrize("version,ok", [("systemd 247", False), ("systemd 248", True), ("systemd 256", True)])
def test_luks_version_gating(tmp_path, version, ok):
    c = ctx(tmp_path, runner=luks_runner(version))
    if ok:
        assert luks.LuksUsage().plan(c, {"device": "/dev/sda2"})
    else:
        with pytest.raises(ValidationError, match="248"):
            luks.LuksUsage().plan(c, {"device": "/dev/sda2"})


def test_luks_version_unknown_when_systemctl_fails(tmp_path):
    r = ScriptedRunner().add(["systemctl"], "", 1).add(["cryptsetup", "isLuks"])
    assert luks.LuksUsage().plan(ctx(tmp_path, runner=r), {"device": "/dev/sda2"})


def test_luks_not_luks2(tmp_path):
    with pytest.raises(ValidationError, match="not a LUKS2 volume"):
        luks.LuksUsage().plan(ctx(tmp_path, runner=luks_runner(is_luks=False)), {"device": "/dev/sda2"})


@pytest.mark.parametrize("dev", ["sda2", "/dev/", "/dev/sda2; rm -rf /", "/tmp/x", "/dev/sd a"])
def test_luks_device_path_validation(tmp_path, dev):
    with pytest.raises(ValidationError):
        luks.LuksUsage().plan(ctx(tmp_path, runner=luks_runner()), {"device": dev})


def test_luks_device_required(tmp_path):
    with pytest.raises(ValidationError, match="required"):
        luks.LuksUsage().plan(ctx(tmp_path, runner=luks_runner()), {})


def test_luks_tests(tmp_path):
    r = ScriptedRunner().add(["cryptsetup", "luksDump"], "Tokens:\n  0: systemd-fido2\n")
    assert luks.LuksUsage().tests(ctx(tmp_path, runner=r), {"device": "/dev/sda2"})[0].ok


# ================================================================ FIDO2
def fido_dev(pin="set", node="/dev/hidraw3"):
    rep = ProviderReport("fido2", properties={"fido": {"pin": pin, "device": node}})
    return device(["fido2"], reports=[rep], hidraw=("/dev/hidraw9",))


def test_fido2_options_depend_on_pin_state(tmp_path):
    o = {x.name: x for x in fido2.Fido2Usage().options(ctx(tmp_path, devices=[fido_dev("set")]))}
    assert o["action"].default == "change" and o["device"].default == "/dev/hidraw3"
    o = {x.name: x for x in fido2.Fido2Usage().options(ctx(tmp_path, devices=[fido_dev("not set")]))}
    assert o["action"].default == "set"
    assert {x.name: x for x in fido2.Fido2Usage().options(None)}["action"].default == "set"


def test_fido2_node_falls_back_to_hidraw(tmp_path):
    d = device(["fido2"], hidraw=("/dev/hidraw5",))
    assert fido2.Fido2Usage()._node(ctx(tmp_path, devices=[d])) == "/dev/hidraw5"
    assert fido2.Fido2Usage()._node(ctx(tmp_path)) == ""


@pytest.mark.parametrize("action,flag", [("set", "-S"), ("change", "-C")])
def test_fido2_plan(tmp_path, action, flag):
    plan = fido2.Fido2Usage().plan(ctx(tmp_path, devices=[fido_dev()]), {"action": action})
    assert plan.changes[0].argv == ["fido2-token", flag, "/dev/hidraw3"]
    assert plan.changes[0].interactive
    assert plan.summary == f"{action} the FIDO2 PIN"


def test_fido2_status_and_tests(tmp_path):
    c = ctx(tmp_path, devices=[fido_dev("set")], present=["fido2-token"])
    assert fido2.Fido2Usage().status(c).state is UsageState.CONFIGURED
    assert fido2.Fido2Usage().tests(c, {})[0].ok
    assert not fido2.Fido2Usage().tests(ctx(tmp_path), {})[0].ok


# ================================================================ static password
@pytest.mark.parametrize("length,ok", [(0, False), (1, True), (38, True), (39, False)])
def test_static_length_bounds(tmp_path, length, ok):
    u = static_password.StaticPasswordUsage()
    if ok:
        assert u.plan(ctx(tmp_path), {"length": str(length)})
    else:
        with pytest.raises(ValidationError, match="length"):
            u.plan(ctx(tmp_path), {"length": str(length)})


@pytest.mark.parametrize("slot", ["1", "2"])
def test_static_plan(tmp_path, slot):
    plan = static_password.StaticPasswordUsage().plan(ctx(tmp_path), {"slot": slot, "keyboard_layout": "FR"})
    ch = plan.changes[0]
    assert ch.argv == ["ykman", "otp", "static", "--generate", "--length", "38", "--keyboard-layout", "FR", slot]
    assert ch.undo == ["ykman", "otp", "delete", "--force", slot]
    assert any(f"slot {slot} is overwritten" in w for w in plan.warnings)


# ================================================================ Secure Boot
def test_sbsign_argv():
    assert secureboot.sbsign_argv("/c.pem", "/boot/vmlinuz") == [
        "sbsign", "--engine", "pkcs11", "--key", "pkcs11:id=%02;type=private", "--cert", "/c.pem",
        "--output", "/boot/vmlinuz.signed", "/boot/vmlinuz"]
    assert secureboot.sbsign_argv("/c", "/e", "pkcs11:x")[4] == "pkcs11:x"


def test_secureboot_full_plan(tmp_path):
    out = str(tmp_path / "sb")
    plan = secureboot.SecureBootUsage().plan(ctx(tmp_path), {"out_dir": out})
    argvs = [c.argv for c in plan.changes]
    assert argvs[0] == ["mkdir", "-p", out]
    assert argvs[1][:6] == ["ykman", "piv", "keys", "generate", "--algorithm", "RSA2048"]
    assert "ALWAYS" in argvs[1] and argvs[1][-2] == "9c"
    assert argvs[3] == ["ykman", "piv", "certificates", "export", "--format", "PEM", "9c", f"{out}/MOK.pem"]
    assert argvs[4][-1] == f"{out}/MOK.der" and "DER" in argvs[4]
    mok = plan.changes[-1]
    assert mok.argv == ["mokutil", "--import", f"{out}/MOK.der"] and mok.requires_root
    assert mok.undo == ["mokutil", "--delete", f"{out}/MOK.der"]
    assert any("sbsign --engine pkcs11" in s for s in plan.manual_steps)


def test_secureboot_reuse_no_enroll(tmp_path):
    plan = secureboot.SecureBootUsage().plan(ctx(tmp_path), {"out_dir": str(tmp_path), "generate": "no",
                                                             "enroll": "no"})
    assert len(plan.changes) == 3 and not plan.requires_root
    assert not any("overwritten" in w for w in plan.warnings)


def test_secureboot_tests(tmp_path):
    (tmp_path / "MOK.der").write_bytes(b"x")
    r = ScriptedRunner().add(["mokutil", "--sb-state"], "SecureBoot enabled\n") \
        .add(["mokutil", "--test-key"], "is already enrolled\n")
    res = secureboot.SecureBootUsage().tests(ctx(tmp_path, runner=r), {"out_dir": str(tmp_path)})
    assert [x.ok for x in res] == [True, True, True]
    r2 = ScriptedRunner().add(["mokutil", "--sb-state"], "x").add(["mokutil", "--test-key"], "MOK.der is not enrolled")
    assert not secureboot.SecureBootUsage().tests(ctx(tmp_path, runner=r2), {"out_dir": str(tmp_path)})[2].ok


