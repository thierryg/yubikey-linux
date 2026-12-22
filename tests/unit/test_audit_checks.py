"""Tests for yubikey_linux.audit.checks (file system and commands fully faked)."""

import json
import types

import pytest

from helpers_core import CCID_IF, FIDO_IF, OTP_IF, FakeFS, security_device, usb
from yubikey_linux.audit import checks as C
from yubikey_linux.audit.model import AuditEnv, Severity, Status
from yubikey_linux.core.runner import ScriptedRunner
from yubikey_linux.devices.model import ProviderReport, SecurityDevice

P, W, F, NA = Status.PASS, Status.WARN, Status.FAIL, Status.NA


@pytest.fixture
def make_env(monkeypatch):
    """Factory building an AuditEnv over a FakeFS; ``glob`` in checks is redirected to it."""

    def factory(files=None, runner=None, devices=(), unreadable=(), dirs=(), home="/home/u", user="u",
                family="debian"):
        fs = FakeFS(files, unreadable, dirs)
        monkeypatch.setattr(C, "glob", types.SimpleNamespace(glob=fs.glob))
        return AuditEnv(runner or ScriptedRunner(), read=fs.read, exists=fs.exists, devices=list(devices),
                        user_home=home, user_name=user, family=family)
    return factory


def run(check, env):
    return check.run(env)


# ================================================================== helpers
def test_active_lines():
    assert C.active_lines("# c\n\n  a b  \n\t# x\nc\n") == ["a b", "c"]


def test_read_many_literal_and_glob(make_env):
    env = make_env({"/etc/a": "A", "/etc/d/1.conf": "1", "/etc/d/2.conf": "2"}, unreadable=["/etc/d/3.conf"])
    assert C.read_many(env, ["/etc/a", "/etc/missing", "/etc/d/*.conf"]) == [
        ("/etc/a", "A"), ("/etc/d/1.conf", "1"), ("/etc/d/2.conf", "2")]
    assert env.unreadable == ["/etc/d/3.conf"]


# ================================================================== sysctl
@pytest.mark.parametrize("key,accepted,minimum,value,status", [
    ("kernel.randomize_va_space", ("2",), None, "2", P),
    ("kernel.randomize_va_space", ("2",), None, "1", F),
    ("kernel.randomize_va_space", ("2",), None, None, NA),
    ("kernel.kptr_restrict", (), 1, "1", P),
    ("kernel.kptr_restrict", (), 1, "2", P),
    ("kernel.kptr_restrict", (), 1, "0", F),
    ("kernel.perf_event_paranoid", (), 2, "-1", F),
    ("kernel.perf_event_paranoid", (), 2, "3", P),
    ("kernel.perf_event_paranoid", (), 2, "abc", F),
    ("kernel.sysrq", ("0", "176"), None, "176", P),
    ("kernel.sysrq", ("0", "176"), None, "16", F),
    ("kernel.printk", (), 4, "4\t4\t1\t7", P),
    ("net.ipv4.conf.all.rp_filter", ("1", "2"), None, "2", P),
    ("x.y", ("1",), 5, "1", P),
    ("x.y", ("1",), 5, "7", P),
])
def test_sysctl_check(make_env, key, accepted, minimum, value, status):
    files = {"/proc/sys/" + key.replace(".", "/"): f"{value}\n"} if value is not None else {}
    fd = run(C.SysctlCheck(key, accepted, minimum), make_env(files))
    assert fd.status is status
    if value is not None:
        assert fd.evidence == f"{key} = {value}"


def test_sysctl_check_metadata():
    c = C.SysctlCheck("kernel.kptr_restrict", minimum=1, severity=Severity.HIGH, title="T")
    assert c.id == "sysctl.kernel.kptr_restrict" and c.domain == "kernel" and c.title == "T"
    assert c.severity is Severity.HIGH and ">= 1" in c.remediation and c.usage == "sysctl-hardening"
    c2 = C.SysctlCheck("kernel.sysrq", ("0", "176"))
    assert "0 or 176" in c2.remediation and c2.title == "sysctl kernel.sysrq"


def test_sysctl_unreadable_is_na(make_env):
    env = make_env(unreadable=["/proc/sys/kernel/kptr_restrict"])
    assert run(C.SysctlCheck("kernel.kptr_restrict", minimum=1), env).status is NA


def test_default_sysctl_checks_all_pass_on_hardened_host(make_env):
    values = {"kernel.randomize_va_space": "2", "kernel.kptr_restrict": "2", "kernel.dmesg_restrict": "1",
              "kernel.unprivileged_bpf_disabled": "2", "kernel.yama.ptrace_scope": "1",
              "kernel.perf_event_paranoid": "3", "kernel.sysrq": "0", "fs.protected_symlinks": "1",
              "fs.protected_hardlinks": "1", "fs.protected_fifos": "2", "fs.protected_regular": "2",
              "fs.suid_dumpable": "0", "dev.tty.ldisc_autoload": "0", "net.ipv4.tcp_syncookies": "1",
              "net.ipv4.conf.all.rp_filter": "1", "net.ipv4.conf.all.accept_redirects": "0",
              "net.ipv4.conf.all.send_redirects": "0", "net.ipv4.conf.all.accept_source_route": "0"}
    env = make_env({"/proc/sys/" + k.replace(".", "/"): v for k, v in values.items()})
    sysctls = [c for c in C.default_checks() if isinstance(c, C.SysctlCheck)]
    assert {c.key for c in sysctls} == set(values)
    assert all(run(c, env).status is P for c in sysctls)


# ================================================================== services
def svc_runner(active=(), systemd=True, programs=()):
    r = ScriptedRunner(programs=programs)
    if systemd:
        r.add(["systemctl", "--version"], "systemd 255")
        r.add(["systemctl", "is-active"], returncode=3)
        for u in active:
            r.add(["systemctl", "is-active", "--quiet", u])
    return r


def test_service_check(make_env):
    c = C.ServiceCheck("s", "T", ["pcscd.socket", "pcscd.service"], "keys", Severity.LOW, "fix", binary="pcscd")
    assert run(c, make_env(runner=svc_runner(["pcscd.service"]))).evidence == "pcscd.service active"
    fd = run(c, make_env(runner=svc_runner()))
    assert fd.status is F and fd.evidence == "pcscd not installed"
    fd = run(c, make_env(runner=svc_runner(programs=["pcscd"])))
    assert fd.status is F and fd.evidence == "inactive: pcscd.socket, pcscd.service"
    assert run(c, make_env(runner=svc_runner(systemd=False))).status is NA


def test_service_check_without_binary(make_env):
    c = C.ServiceCheck("s", "T", ["auditd"], "control", Severity.MEDIUM, "fix")
    assert run(c, make_env(runner=svc_runner())).evidence == "inactive: auditd"


# ================================================================== keys
def fido_report(pin):
    return ProviderReport("fido2", {"fido": {"pin": pin}})


def yk(reports=(), interfaces=(OTP_IF, FIDO_IF, CCID_IF), model="YubiKey 5", vid="1050"):
    d = security_device(usb(vid=vid, interfaces=interfaces), model=model)
    d.reports = list(reports)
    return d


def test_key_present(make_env):
    tpm = SecurityDevice("tpm:tpm0", "TPM", "TPM 2.0", "trusted_platform", "tpm")
    unknown = yk(model="Mouse")
    unknown.category = "unknown"
    assert run(C.KeyPresentCheck(), make_env(devices=[tpm, unknown])).status is W
    fd = run(C.KeyPresentCheck(), make_env(devices=[yk(), yk(model="NK3")]))
    assert fd.status is P and fd.evidence == "YubiKey 5, NK3"


@pytest.mark.parametrize("pins,status", [([], NA), (["set"], P), (["set", "set"], P), (["not-set"], F),
                                         (["set", "unsupported"], F)])
def test_fido_pin(make_env, pins, status):
    devs = [yk([fido_report(p)]) for p in pins] + [yk([ProviderReport("ykman", {"firmware": "5"})])]
    assert run(C.FidoPinCheck(), make_env(devices=devs)).status is status


@pytest.mark.parametrize("advisories,status", [(None, NA), ([], P), ([{"id": "YSA-2024-03"}], F)])
def test_firmware_advisories(make_env, advisories, status):
    props = {} if advisories is None else {"advisories": advisories}
    fd = run(C.FirmwareAdvisoryCheck(), make_env(devices=[yk([ProviderReport("ykman", props)])]))
    assert fd.status is status
    if status is F:
        assert fd.evidence == "YubiKey 5: YSA-2024-03"


def test_firmware_advisories_objects_without_reports(make_env):
    assert run(C.FirmwareAdvisoryCheck(), make_env(devices=[object()])).status is NA


@pytest.mark.parametrize("content,status,count", [
    ("u:kh1,pk1,es256,+presence\n", W, 1),
    ("u:kh1,pk1,es256,+presence:kh2,pk2,es256,+presence\n", P, 2),
    ("# u:a:b\nother:a:b\n", NA, None),
    ("u:\n", W, 0),
])
def test_backup_key_system_file(make_env, content, status, count):
    fd = run(C.BackupKeyCheck(), make_env({"/etc/Yubico/u2f_keys": content}))
    assert fd.status is status
    if count is not None:
        assert fd.evidence == f"{count} credential(s) in /etc/Yubico/u2f_keys"


def test_backup_key_user_file(make_env):
    fd = run(C.BackupKeyCheck(), make_env({"/home/u/.config/Yubico/u2f_keys": "u:a:b"}))
    assert fd.status is P and "/home/u/.config/Yubico/u2f_keys" in fd.evidence


def test_backup_key_unreadable_na(make_env):
    env = make_env(unreadable=["/etc/Yubico/u2f_keys"])
    assert run(C.BackupKeyCheck(), env).status is NA and env.unreadable == ["/etc/Yubico/u2f_keys"]


@pytest.mark.parametrize("files,status", [
    ({"/usr/lib/udev/rules.d/70-u2f.rules": 'ENV{ID_SECURITY_TOKEN}=="1", TAG+="uaccess"'}, P),
    ({"/etc/udev/rules.d/70-yubikey-linux.rules": "anything"}, P),
    ({"/lib/udev/rules.d/60-x.rules": "ID_SECURITY_TOKEN only"}, F),
    ({}, F),
])
def test_udev_access(make_env, files, status):
    assert run(C.UdevAccessCheck(), make_env(files)).status is status


@pytest.mark.parametrize("devices,status", [
    ([], NA), ([yk(vid="20a0")], NA), ([yk()], W), ([yk(interfaces=(FIDO_IF, CCID_IF))], P),
])
def test_otp_exposure(make_env, devices, status):
    assert run(C.OtpExposureCheck(), make_env(devices=devices)).status is status


# ================================================================== authentication
def test_pam_has(make_env):
    env = make_env({"/etc/pam.d/sudo": "#auth sufficient pam_u2f.so\n@include common-auth\n",
                    "/etc/pam.d/su": "auth required pam_yubico.so\n"})
    assert C.pam_has(env, ["sudo", "su", "login"], ["pam_u2f.so", "pam_yubico.so"]) == ["su"]


@pytest.mark.parametrize("module", ["pam_u2f.so", "pam_yubico.so", "pam_pkcs11.so", "pam_sss.so"])
def test_pam_key_check_pass(make_env, module):
    c = C.PamKeyCheck("auth.pam_sudo", "T", ["sudo"], Severity.HIGH)
    fd = run(c, make_env({"/etc/pam.d/sudo": f"auth sufficient {module} cue\n"}))
    assert fd.status is P and fd.evidence == "key on sudo"


def test_pam_key_check_fail_and_na(make_env):
    c = C.PamKeyCheck("auth.pam_login", "T", ["gdm-password", "login"], Severity.MEDIUM)
    assert run(c, make_env()).status is NA
    fd = run(c, make_env({"/etc/pam.d/login": "auth include system-auth\n"}))
    assert fd.status is F and fd.evidence == "password only" and "gdm-password, login" in fd.remediation


def test_pam_key_check_commented_only(make_env):
    c = C.PamKeyCheck("x", "T", ["sudo"], Severity.HIGH)
    assert run(c, make_env({"/etc/pam.d/sudo": "# auth sufficient pam_u2f.so\n"})).status is F


@pytest.mark.parametrize("files,status", [
    ({"/etc/pam.d/common-auth": "auth [success=1 default=ignore] pam_unix.so nullok\n"}, F),
    ({"/etc/pam.d/system-auth": "auth sufficient pam_unix.so try_first_pass\n"}, P),
    ({"/etc/pam.d/password-auth": "# auth pam_unix.so nullok\n"}, P),
    ({"/etc/pam.d/system-auth": "auth required pam_deny.so nullok\n"}, P),
    ({}, P),
])
def test_nullok(make_env, files, status):
    assert run(C.NullokCheck(), make_env(files)).status is status


@pytest.mark.parametrize("files,status", [
    ({"/etc/pam.d/system-auth": "auth required pam_faillock.so preauth\n"}, P),
    ({"/etc/pam.d/common-account": "account required pam_tally2.so\n"}, P),
    ({"/etc/pam.d/common-auth": "auth required pam_unix.so\n"}, W),
])
def test_faillock(make_env, files, status):
    assert run(C.FaillockCheck(), make_env(files)).status is status


def test_sudo_defaults_collects_dropins(make_env):
    env = make_env({"/etc/sudoers": "Defaults env_reset\nroot ALL=(ALL) ALL\n# Defaults x\n",
                    "/etc/sudoers.d/10-ykl": "Defaults timestamp_timeout=0\n"})
    assert C.sudo_defaults(env) == "Defaults env_reset\nDefaults timestamp_timeout=0"


@pytest.mark.parametrize("dropin,status,evidence", [
    ("Defaults timestamp_timeout=0", P, "timestamp_timeout=0"),
    ("Defaults timestamp_timeout = 1", P, "timestamp_timeout=1"),
    ("Defaults timestamp_timeout=5", W, "timestamp_timeout=5"),
    ("Defaults timestamp_timeout=15", F, "timestamp_timeout=15"),
    ("Defaults timestamp_timeout=-1", F, "timestamp_timeout=-1"),   # never expires: worst case
    ("Defaults timestamp_timeout=0\nDefaults timestamp_timeout=30", F, "timestamp_timeout=30"),
    ("Defaults env_reset", W, "default cache (5 or 15 min)"),
])
def test_sudo_timeout(make_env, dropin, status, evidence):
    fd = run(C.SudoTimeoutCheck(), make_env({"/etc/sudoers": "root ALL=(ALL) ALL\n",
                                             "/etc/sudoers.d/x": dropin}))
    assert (fd.status, fd.evidence) == (status, evidence)


@pytest.mark.parametrize("check", [C.SudoTimeoutCheck(), C.SudoPtyCheck()])
def test_sudo_unreadable_na(make_env, check):
    env = make_env(unreadable=["/etc/sudoers"])
    fd = run(check, env)
    assert fd.status is NA and "run the audit as root" in fd.evidence and "/etc/sudoers" in env.unreadable


@pytest.mark.parametrize("sudoers,status", [("Defaults use_pty\n", P), ("Defaults env_reset\n", W),
                                            ("# Defaults use_pty\n", W)])
def test_sudo_pty(make_env, sudoers, status):
    assert run(C.SudoPtyCheck(), make_env({"/etc/sudoers": sudoers})).status is status


@pytest.mark.parametrize("rule,status", [
    ('ACTION=="remove", ENV{ID_VENDOR_ID}=="1050", RUN+="/usr/bin/loginctl lock-sessions"', P),
    ('ACTION=="add", RUN+="/usr/bin/loginctl lock-sessions"', F),
])
def test_lock_on_removal(make_env, rule, status):
    assert run(C.LockOnRemovalCheck(), make_env({"/etc/udev/rules.d/85-lock.rules": rule})).status is status


@pytest.mark.parametrize("defs,status", [("ENCRYPT_METHOD YESCRYPT\n", P), ("ENCRYPT_METHOD sha512\n", P),
                                         ("ENCRYPT_METHOD MD5\n", F), ("# ENCRYPT_METHOD DES\n", NA),
                                         (None, NA)])
def test_password_hash(make_env, defs, status):
    files = {"/etc/login.defs": defs} if defs is not None else {}
    assert run(C.PasswordHashCheck(), make_env(files)).status is status


# ================================================================== sshd
def test_sshd_effective_first_wins_and_include(make_env):
    env = make_env({
        "/etc/ssh/sshd_config": ("Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\n"
                                 "PermitRootLogin yes\nUsePAM yes\n"),
        "/etc/ssh/sshd_config.d/50-cloud.conf": "PasswordAuthentication no\n",
        "/etc/ssh/sshd_config.d/10-first.conf": "permitrootlogin \"no\"\n",
    })
    opts = C.sshd_effective(env)
    assert opts["passwordauthentication"] == "no"
    assert opts["permitrootlogin"] == "no"
    assert opts["usepam"] == "yes"


def test_sshd_effective_relative_include(make_env):
    env = make_env({"/etc/ssh/sshd_config": "Include extra.conf\n", "/etc/ssh/extra.conf": "X11Forwarding no\n"})
    assert C.sshd_effective(env) == {"x11forwarding": "no"}


def test_sshd_effective_match_stops(make_env):
    env = make_env({"/etc/ssh/sshd_config": "PermitRootLogin no\nMatch User bob\n  PasswordAuthentication yes\n"})
    assert C.sshd_effective(env) == {"permitrootlogin": "no"}


def test_sshd_effective_whitespace_and_equals(make_env):
    env = make_env({"/etc/ssh/sshd_config": "PasswordAuthentication\tno\nPermitRootLogin=no\n"
                                            "KbdInteractiveAuthentication = no\n"})
    assert C.sshd_effective(env) == {"passwordauthentication": "no", "permitrootlogin": "no",
                                     "kbdinteractiveauthentication": "no"}


def test_sshd_effective_include_depth_limited(make_env):
    env = make_env({"/etc/ssh/sshd_config": "Include /etc/ssh/loop.conf\n",
                    "/etc/ssh/loop.conf": "Include /etc/ssh/loop.conf\nCiphers aes256-gcm@openssh.com\n"})
    assert C.sshd_effective(env) == {"ciphers": "aes256-gcm@openssh.com"}


def test_sshd_effective_missing(make_env):
    assert C.sshd_effective(make_env()) == {}


SSHD = {c.id: c for c in C.default_checks() if isinstance(c, C.SshdOptionCheck)}


@pytest.mark.parametrize("cid,config,status", [
    ("remote.sshd_password", "", F),                                  # default yes
    ("remote.sshd_password", "PasswordAuthentication no", P),
    ("remote.sshd_password", "PasswordAuthentication NO", P),
    ("remote.sshd_root", "", P),                                      # default prohibit-password
    ("remote.sshd_root", "PermitRootLogin yes", F),
    ("remote.sshd_root", "PermitRootLogin without-password", P),
    ("remote.sshd_kbd", "KbdInteractiveAuthentication no", P),
    ("remote.sshd_kbd", "", F),
    ("remote.sshd_verify", "PubkeyAuthOptions verify-required", P),
    ("remote.sshd_verify", "", F),
])
def test_sshd_option_checks(make_env, cid, config, status):
    fd = run(SSHD[cid], make_env({"/etc/ssh/sshd_config": config + "\n"}))
    assert fd.status is status


def test_sshd_option_not_installed(make_env):
    assert run(SSHD["remote.sshd_password"], make_env()).status is NA


def test_sshd_option_unreadable_uses_default(make_env):
    env = make_env(unreadable=["/etc/ssh/sshd_config"])
    fd = run(SSHD["remote.sshd_root"], env)
    assert fd.status is P and fd.evidence == "permitrootlogin prohibit-password"
    assert "/etc/ssh/sshd_config" in env.unreadable


# ================================================================== remote
def test_ssh_user_key_hardware(make_env):
    env = make_env({"/home/u/.ssh/id_ed25519_sk.pub": "sk-ssh-ed25519@openssh.com AAAA",
                    "/home/u/.ssh/id_rsa": "x", "/home/u/.ssh/id_rsa.pub": "ssh-rsa AAAA"})
    fd = run(C.SshUserKeyCheck(), env)
    assert fd.status is P and fd.evidence == "id_ed25519_sk.pub"


def test_ssh_user_key_yubikey_name(make_env):
    assert run(C.SshUserKeyCheck(), make_env({"/home/u/.ssh/yubikey.pub": "ssh-rsa A"})).status is P


def test_ssh_user_key_software_and_none(make_env):
    fd = run(C.SshUserKeyCheck(), make_env({"/home/u/.ssh/id_rsa": "x", "/home/u/.ssh/id_rsa.pub": "ssh-rsa A"}))
    assert fd.status is F and fd.evidence == "software keys: id_rsa"
    assert run(C.SshUserKeyCheck(), make_env()).status is W


@pytest.mark.parametrize("config,status", [
    ("Host *\n  ForwardAgent yes\n", F),
    ("host *\n    forwardagent YES\n", F),
    ("Host bastion\n  ForwardAgent yes\nHost *\n  ServerAliveInterval 30\n", P),
    ("Host *\n  User me\nHost trusted\n  ForwardAgent yes\n", P),
    ("", P),
])
def test_agent_forward(make_env, config, status):
    assert run(C.AgentForwardCheck(), make_env({"/home/u/.ssh/config": config})).status is status


@pytest.mark.parametrize("programs,stdout,rc,status", [
    ([], "", 0, NA), (["git"], "true\n", 0, P), (["git"], "false\n", 0, W), (["git"], "", 1, W),
])
def test_git_signing(make_env, programs, stdout, rc, status):
    r = ScriptedRunner(programs=programs)
    if programs:
        r.add(["git", "config", "--global", "--get", "commit.gpgsign"], stdout, returncode=rc)
    assert run(C.GitSigningCheck(), make_env(runner=r)).status is status


# ================================================================== platform
@pytest.mark.parametrize("out,status", [("SecureBoot enabled\n", P), ("SecureBoot disabled\n", F)])
def test_secure_boot_mokutil(make_env, out, status):
    r = ScriptedRunner().add(["mokutil", "--sb-state"], out)
    assert run(C.SecureBootCheck(), make_env({"/sys/firmware/efi/x": ""}, runner=r)).status is status


def test_secure_boot_legacy_bios(make_env):
    fd = run(C.SecureBootCheck(), make_env())
    assert fd.status is F and fd.evidence == "legacy BIOS boot"


@pytest.mark.parametrize("data,status", [(b"\x06\x00\x00\x00\x01", P), (b"\x06\x00\x00\x00\x00", F)])
def test_secure_boot_efivars(make_env, monkeypatch, tmp_path, data, status):
    var = tmp_path / "SecureBoot-8be4df61"
    var.write_bytes(data)
    env = make_env({"/sys/firmware/efi/x": ""})
    monkeypatch.setattr(C, "glob", types.SimpleNamespace(glob=lambda p: [str(var)] if "SecureBoot" in p else []))
    fd = run(C.SecureBootCheck(), env)
    assert fd.status is status and fd.evidence == "efivars"


def test_secure_boot_unknown(make_env):
    assert run(C.SecureBootCheck(), make_env({"/sys/firmware/efi/x": ""})).status is NA


def test_secure_boot_efivar_unreadable(make_env, monkeypatch, tmp_path):
    env = make_env({"/sys/firmware/efi/x": ""})
    monkeypatch.setattr(C, "glob", types.SimpleNamespace(glob=lambda p: [str(tmp_path / "absent")]))
    assert run(C.SecureBootCheck(), env).status is NA


@pytest.mark.parametrize("files,status", [({"/sys/class/tpm/tpm0/tpm_version_major": "2\n"}, P),
                                          ({"/sys/class/tpm/tpm0/tpm_version_major": "1\n"}, W), ({}, F)])
def test_tpm(make_env, files, status):
    assert run(C.TpmCheck(), make_env(files)).status is status


def lsblk(devs):
    return json.dumps({"blockdevices": devs})


@pytest.mark.parametrize("tree,status", [
    ([{"name": "root", "type": "crypt", "mountpoint": "/", "children": [{"name": "sda3", "type": "part"}]}], P),
    ([{"name": "vg-root", "type": "lvm", "mountpoint": "/",
       "children": [{"name": "luks", "type": "crypt", "children": [{"name": "nvme0n1p3", "type": "part"}]}]}], P),
    ([{"name": "sda2", "type": "part", "mountpoint": "/", "children": [{"name": "sda", "type": "disk"}]}], F),
    ([{"name": "sda2", "type": "part", "mountpoints": ["/", "/home"]}], F),
    ([{"name": "outer", "type": "crypt", "mountpoint": None,
       "children": [{"name": "inner", "type": "lvm", "mountpoint": "/"}]}], P),
    ([{"name": "sdb1", "type": "part", "mountpoint": "/data"}], NA),
])
def test_root_encrypted(make_env, tree, status):
    r = ScriptedRunner().add(["lsblk"], lsblk(tree))
    assert run(C.RootEncryptedCheck(), make_env(runner=r)).status is status


def test_root_encrypted_no_lsblk(make_env):
    assert run(C.RootEncryptedCheck(), make_env()).status is NA


def test_root_encrypted_bad_json_is_error(make_env):
    r = ScriptedRunner().add(["lsblk"], "{not json")
    assert run(C.RootEncryptedCheck(), make_env(runner=r)).status is Status.ERROR


@pytest.mark.parametrize("content,status,mode", [
    ("none [integrity] confidentiality\n", P, "integrity"),
    ("none integrity [confidentiality]\n", P, "confidentiality"),
    ("[none] integrity confidentiality\n", W, "none"),
    ("weird\n", W, "weird"),
    (None, NA, None),
])
def test_lockdown(make_env, content, status, mode):
    files = {"/sys/kernel/security/lockdown": content} if content is not None else {}
    fd = run(C.LockdownCheck(), make_env(files))
    assert fd.status is status
    if mode:
        assert fd.evidence == mode


# ================================================================== control
@pytest.mark.parametrize("files,status,evidence", [
    ({"/sys/fs/selinux/enforce": "1"}, P, "SELinux enforce=1"),
    ({"/sys/fs/selinux/enforce": "0", "/sys/module/apparmor/parameters/enabled": "Y"}, F, "SELinux enforce=0"),
    ({"/sys/module/apparmor/parameters/enabled": "Y\n"}, P, "AppArmor enabled=Y"),
    ({"/sys/module/apparmor/parameters/enabled": "N"}, F, "AppArmor enabled=N"),
    ({}, F, "no SELinux/AppArmor"),
])
def test_mac(make_env, files, status, evidence):
    fd = run(C.MacCheck(), make_env(files))
    assert (fd.status, fd.evidence) == (status, evidence)


@pytest.mark.parametrize("active,ufw,status,evidence", [
    (["firewalld"], None, P, "firewalld"), (["nftables"], None, P, "nftables"),
    ([], "Status: active\n", P, "ufw"), ([], "Status: inactive\n", F, "no active firewall service"),
    ([], None, F, "no active firewall service"),
])
def test_firewall(make_env, active, ufw, status, evidence):
    r = svc_runner(active)
    if ufw is not None:
        r.add(["ufw", "status"], ufw)
    fd = run(C.FirewallCheck(), make_env(runner=r))
    assert (fd.status, fd.evidence) == (status, evidence)


@pytest.mark.parametrize("files,status", [
    ({"/etc/audit/rules.d/ykl.rules": "-w /etc/pam.d -p wa -k pam\n"}, P),
    ({"/etc/audit/rules.d/other.rules": "-w /etc/passwd -p wa\n"}, W), ({}, W),
])
def test_audit_rules(make_env, files, status):
    assert run(C.AuditRulesCheck(), make_env(files)).status is status


# ================================================================== maintenance
@pytest.mark.parametrize("apt,active,family,status", [
    ('APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n', [], "debian", P),
    ('APT::Periodic::Unattended-Upgrade "0";\n', [], "debian", F),
    (None, ["dnf-automatic.timer"], "fedora", P),
    (None, ["dnf5-automatic.timer"], "fedora", P),
    (None, [], "gentoo", NA),
    (None, [], "rhel", F),
])
def test_auto_updates(make_env, apt, active, family, status):
    files = {"/etc/apt/apt.conf.d/20auto-upgrades": apt} if apt is not None else {}
    assert run(C.AutoUpdatesCheck(), make_env(files, runner=svc_runner(active), family=family)).status is status


def test_reboot_required(make_env):
    assert run(C.RebootRequiredCheck(), make_env()).status is P
    fd = run(C.RebootRequiredCheck(), make_env({"/var/run/reboot-required": "*** reboot",
                                                "/var/run/reboot-required.pkgs": "linux-image\nlibc6\n"}))
    assert fd.status is W and fd.evidence == "linux-image libc6 "
    fd = run(C.RebootRequiredCheck(), make_env({"/var/run/reboot-required": "", "/var/run/reboot-required.pkgs":
                                                "x" * 500}))
    assert len(fd.evidence) == 120


@pytest.mark.parametrize("out,rc,status", [("yes\n", 0, P), ("no\n", 0, F), ("", 1, NA)])
def test_time_sync(make_env, out, rc, status):
    r = ScriptedRunner().add(["timedatectl"], out, returncode=rc)
    assert run(C.TimeSyncCheck(), make_env(runner=r)).status is status


def test_time_sync_not_installed(make_env):
    assert run(C.TimeSyncCheck(), make_env()).status is NA
