"""Built-in audit checks.

Simple rules are declared with generic classes (:class:`SysctlCheck`,
:class:`ServiceCheck`, :class:`FileRegexCheck`); the others are small
subclasses. Every check only *reads* the system.
"""

from __future__ import annotations

import glob
import json
import os
import re
from typing import Iterable, List, Optional, Sequence, Tuple

from .model import AuditEnv, Check, Severity, Status

Result = Tuple[Status, str]


# ============================================================== generic checks
class SysctlCheck(Check):
    """Passes when a sysctl has one of the accepted values (or >= a minimum)."""

    domain = "kernel"

    def __init__(self, key: str, accepted: Sequence[str] = (), minimum: Optional[int] = None,
                 severity: Severity = Severity.MEDIUM, title: str = "") -> None:
        self.key, self.accepted, self.minimum = key, tuple(accepted), minimum
        self.id = f"sysctl.{key}"
        self.title = title or f"sysctl {key}"
        self.severity = severity
        want = f">= {minimum}" if minimum is not None else " or ".join(accepted)
        self.remediation = f"set {key} = {want} (/etc/sysctl.d/)"
        self.usage = "sysctl-hardening"

    def evaluate(self, env: AuditEnv) -> Result:
        v = env.sysctl(self.key)
        if v is None:
            return Status.NA, "not present on this kernel"
        ok = v in self.accepted if self.accepted else False
        if self.minimum is not None:
            try:
                ok = ok or int(v.split()[0]) >= self.minimum
            except ValueError:
                pass
        return (Status.PASS if ok else Status.FAIL), f"{self.key} = {v}"


class ServiceCheck(Check):
    """Passes when one of the systemd units is active."""

    def __init__(self, check_id: str, title: str, units: Sequence[str], domain: str, severity: Severity,
                 remediation: str, usage: Optional[str] = None, binary: Optional[str] = None) -> None:
        self.id, self.title, self.units, self.domain = check_id, title, tuple(units), domain
        self.severity, self.remediation, self.usage, self.binary = severity, remediation, usage, binary

    def evaluate(self, env: AuditEnv) -> Result:
        if env.cmd_status("systemctl", "--version") is None:
            return Status.NA, "systemd not available"
        for u in self.units:
            if env.cmd_status("systemctl", "is-active", "--quiet", u) == 0:
                return Status.PASS, f"{u} active"
        if self.binary and not env.runner.which(self.binary):
            return Status.FAIL, f"{self.binary} not installed"
        return Status.FAIL, "inactive: " + ", ".join(self.units)


def read_many(env: AuditEnv, patterns: Iterable[str]) -> List[Tuple[str, str]]:
    """``(path, content)`` of every readable file matching ``patterns``."""
    out = []
    for p in patterns:
        for path in sorted(glob.glob(p)) if any(c in p for c in "*?[") else [p]:
            text = env.read(path)
            if text is not None:
                out.append((path, text))
    return out


def active_lines(text: str) -> List[str]:
    """Non-comment, non-empty lines."""
    return [l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith("#")]


# ============================================================== keys
class KeyPresentCheck(Check):
    id, title, domain, severity = "keys.present", "A hardware security device is plugged", "keys", Severity.LOW
    remediation = "plug your security key to audit its configuration"

    def evaluate(self, env):
        devs = [d for d in env.devices if getattr(d, "is_security_device", False) and d.transport == "usb"]
        return (Status.PASS, ", ".join(d.model for d in devs)) if devs else (Status.WARN, "no key plugged")


class FidoPinCheck(Check):
    id, title, domain, severity = "keys.fido_pin", "FIDO2 PIN is set", "keys", Severity.HIGH
    remediation, usage = "set a FIDO2 PIN (protects passkeys and resident SSH keys)", "fido2"

    def evaluate(self, env):
        states = [r.properties["fido"].get("pin") for d in env.devices for r in getattr(d, "reports", [])
                  if "fido" in r.properties]
        if not states:
            return Status.NA, "no FIDO2 device probed"
        return (Status.PASS, "PIN set") if all(s == "set" for s in states) else (Status.FAIL, "PIN not set")


class FirmwareAdvisoryCheck(Check):
    id, title, domain, severity = "keys.advisories", "No known firmware vulnerability", "keys", Severity.HIGH
    remediation = "firmware cannot be updated: replace the key, or avoid the affected algorithms (e.g. ECDSA)"

    def evaluate(self, env):
        hits = [f"{d.model}: {a['id']}" for d in env.devices for r in getattr(d, "reports", [])
                for a in r.properties.get("advisories", [])]
        probed = any("advisories" in r.properties for d in env.devices for r in getattr(d, "reports", []))
        if not probed:
            return Status.NA, "no YubiKey probed"
        return (Status.FAIL, "; ".join(hits)) if hits else (Status.PASS, "no advisory applies")


class BackupKeyCheck(Check):
    id, title, domain, severity = "keys.backup", "A backup key is enrolled for PAM", "keys", Severity.MEDIUM
    remediation, usage = "enroll a second key (run the pam usage with the backup key plugged)", "pam"

    def evaluate(self, env):
        files = ["/etc/Yubico/u2f_keys", os.path.join(env.user_home, ".config/Yubico/u2f_keys")]
        for path, text in read_many(env, files):
            for line in active_lines(text):
                user, _, rest = line.partition(":")
                if user == env.user_name:
                    n = len([c for c in rest.split(":") if c])
                    return (Status.PASS if n >= 2 else Status.WARN), f"{n} credential(s) in {path}"
        return Status.NA, "no pam_u2f enrollment"


class UdevAccessCheck(Check):
    id, title, domain, severity = "keys.udev", "udev grants user access to FIDO devices", "keys", Severity.MEDIUM
    remediation, usage = "install the udev rules: 'yubikey-linux udev install'", None

    def evaluate(self, env):
        for path, text in read_many(env, ["/etc/udev/rules.d/*.rules", "/usr/lib/udev/rules.d/*.rules",
                                          "/lib/udev/rules.d/*.rules"]):
            if "ID_SECURITY_TOKEN" in text and "uaccess" in text:
                return Status.PASS, path
            if "yubikey-linux" in os.path.basename(path):
                return Status.PASS, path
        return Status.FAIL, "no rule tags security tokens with uaccess"


class OtpExposureCheck(Check):
    id, title, domain, severity = "keys.otp_exposure", "Unused OTP keyboard interface disabled", "keys", Severity.LOW
    remediation, usage = "disable OTP over USB if you do not use Yubico OTP/static passwords", "device-hardening"

    def evaluate(self, env):
        ys = [d for d in env.devices if getattr(d, "usb", None) and d.usb.vid == "1050"]
        if not ys:
            return Status.NA, "no YubiKey"
        exposed = [d.model for d in ys if "otp" in d.usb.interface_kinds]
        return (Status.WARN, "OTP enabled on " + ", ".join(exposed)) if exposed else (Status.PASS, "OTP disabled")


# ============================================================== authentication
def pam_has(env: AuditEnv, services: Sequence[str], modules: Sequence[str]) -> List[str]:
    """Services whose PAM file loads one of ``modules``."""
    found = []
    for s in services:
        text = env.read(f"/etc/pam.d/{s}") or ""
        if any(m in l for l in active_lines(text) for m in modules):
            found.append(s)
    return found


class PamKeyCheck(Check):
    domain, usage = "authentication", "pam"

    def __init__(self, check_id: str, title: str, services: Sequence[str], severity: Severity) -> None:
        self.id, self.title, self.services, self.severity = check_id, title, tuple(services), severity
        self.remediation = "require the key with the pam usage on: " + ", ".join(services)

    def evaluate(self, env):
        present = [s for s in self.services if env.exists(f"/etc/pam.d/{s}")]
        if not present:
            return Status.NA, "service not installed"
        hit = pam_has(env, present, ("pam_u2f.so", "pam_yubico.so", "pam_pkcs11.so", "pam_sss.so"))
        return (Status.PASS, "key on " + ", ".join(hit)) if hit else (Status.FAIL, "password only")


class NullokCheck(Check):
    id, title, domain, severity = "auth.nullok", "Empty passwords are refused (no nullok)", "authentication", Severity.HIGH
    remediation = "remove 'nullok' from pam_unix in common-auth/system-auth (pam-auth-update / authselect)"

    def evaluate(self, env):
        hits = [p for p, t in read_many(env, ["/etc/pam.d/common-auth", "/etc/pam.d/system-auth",
                                              "/etc/pam.d/password-auth"])
                if any("pam_unix.so" in l and "nullok" in l for l in active_lines(t))]
        return (Status.FAIL, ", ".join(hits)) if hits else (Status.PASS, "no nullok")


class FaillockCheck(Check):
    id, title, domain, severity = "auth.faillock", "Brute-force lockout (pam_faillock)", "authentication", Severity.MEDIUM
    remediation = "enable pam_faillock (authselect enable-feature with-faillock / pam-auth-update)"

    def evaluate(self, env):
        hits = [p for p, t in read_many(env, ["/etc/pam.d/common-auth", "/etc/pam.d/system-auth",
                                              "/etc/pam.d/common-account", "/etc/pam.d/password-auth"])
                if any(m in t for m in ("pam_faillock.so", "pam_tally2.so"))]
        return (Status.PASS, ", ".join(hits)) if hits else (Status.WARN, "no lockout module")


def sudo_defaults(env: AuditEnv) -> str:
    """Concatenated active Defaults lines of sudoers and its drop-ins."""
    return "\n".join(l for _, t in read_many(env, ["/etc/sudoers", "/etc/sudoers.d/*"])
                     for l in active_lines(t) if l.startswith("Defaults"))


class SudoTimeoutCheck(Check):
    id, title, domain, severity = "auth.sudo_timeout", "sudo asks again at each elevation", "authentication", Severity.MEDIUM
    remediation, usage = "set Defaults timestamp_timeout=0", "sudo-hardening"

    def evaluate(self, env):
        if env.read("/etc/sudoers") is None:
            return Status.NA, "/etc/sudoers unreadable: run the audit as root"
        m = re.findall(r"timestamp_timeout\s*=\s*(-?\d+)", sudo_defaults(env))
        if not m:
            return Status.WARN, "default cache (5 or 15 min)"
        v = int(m[-1])
        # A negative value means the credentials never expire: the worst case.
        return (Status.PASS if 0 <= v <= 1 else Status.WARN if 0 <= v <= 5 else Status.FAIL), \
            f"timestamp_timeout={v}"


class SudoPtyCheck(Check):
    id, title, domain, severity = "auth.sudo_pty", "sudo runs commands in a pty (use_pty)", "authentication", Severity.LOW
    remediation, usage = "Defaults use_pty", "sudo-hardening"

    def evaluate(self, env):
        if env.read("/etc/sudoers") is None:
            return Status.NA, "/etc/sudoers unreadable: run the audit as root"
        return (Status.PASS, "use_pty") if "use_pty" in sudo_defaults(env) else (Status.WARN, "not set")


class LockOnRemovalCheck(Check):
    id, title, domain, severity = "auth.lock_on_removal", "Session locks when the key is removed", "authentication", Severity.MEDIUM
    remediation, usage = "install the lock-on-removal rule", "lock-on-removal"

    def evaluate(self, env):
        for p, t in read_many(env, ["/etc/udev/rules.d/*.rules"]):
            if 'ACTION=="remove"' in t and "lock-sessions" in t:
                return Status.PASS, p
        return Status.FAIL, "no rule"


class PasswordHashCheck(Check):
    id, title, domain, severity = "auth.hash", "Strong password hashing (yescrypt/SHA-512)", "authentication", Severity.LOW
    remediation = "ENCRYPT_METHOD YESCRYPT (or SHA512) in /etc/login.defs"

    def evaluate(self, env):
        m = re.search(r"^\s*ENCRYPT_METHOD\s+(\S+)", env.read("/etc/login.defs") or "", re.MULTILINE)
        if not m:
            return Status.NA, "not configured in login.defs"
        return (Status.PASS if m.group(1).upper() in ("YESCRYPT", "SHA512") else Status.FAIL), m.group(1)


# ============================================================== remote access
def sshd_effective(env: AuditEnv) -> dict:
    """First-occurrence-wins sshd options from sshd_config with Include expansion."""
    opts: dict = {}

    def walk(path: str, depth: int = 0) -> None:
        if depth > 4:
            return
        for line in active_lines(env.read(path) or ""):
            if line.lower().startswith("match "):
                return                       # options after Match are conditional
            # Keywords and values are separated by whitespace and/or one '='.
            key, val = (re.split(r"\s*=\s*|\s+", line, maxsplit=1) + [""])[:2]
            key = key.lower()
            if key == "include":
                for pat in val.split():
                    pat = pat if pat.startswith("/") else "/etc/ssh/" + pat
                    for inc in sorted(glob.glob(pat)):
                        walk(inc, depth + 1)
                continue
            opts.setdefault(key, val.strip().strip('"'))
    walk("/etc/ssh/sshd_config")
    return opts


class SshdOptionCheck(Check):
    domain, usage = "remote", "sshd-hardening"

    def __init__(self, check_id: str, title: str, key: str, good: Sequence[str], default: str,
                 severity: Severity, remediation: str) -> None:
        self.id, self.title, self.key, self.good, self.default = check_id, title, key.lower(), good, default
        self.severity, self.remediation = severity, remediation

    def evaluate(self, env):
        if not env.exists("/etc/ssh/sshd_config"):
            return Status.NA, "OpenSSH server not installed"
        v = sshd_effective(env).get(self.key, self.default)
        return (Status.PASS if v.lower() in self.good else Status.FAIL), f"{self.key} {v}"


class SshUserKeyCheck(Check):
    id, title, domain, severity = "remote.user_hw_key", "Your SSH key is hardware-backed", "remote", Severity.MEDIUM
    remediation, usage = "create an ed25519-sk key or use the card through gpg-agent", "ssh"

    def evaluate(self, env):
        d = os.path.join(env.user_home, ".ssh")
        pubs = glob.glob(os.path.join(d, "*.pub"))
        hw = [p for p in pubs if "sk-" in (env.read(p) or "") or "yubikey" in os.path.basename(p)]
        if hw:
            return Status.PASS, ", ".join(os.path.basename(p) for p in hw)
        soft = [p for p in glob.glob(os.path.join(d, "id_*")) if not p.endswith(".pub")]
        return (Status.FAIL, "software keys: " + ", ".join(os.path.basename(p) for p in soft)) if soft \
            else (Status.WARN, "no SSH key")


class AgentForwardCheck(Check):
    id, title, domain, severity = "remote.forward_agent", "Agent forwarding not enabled globally", "remote", Severity.LOW
    remediation = "remove 'ForwardAgent yes' under 'Host *' (use ProxyJump instead)"

    def evaluate(self, env):
        text = env.read(os.path.join(env.user_home, ".ssh/config")) or ""
        bad = re.search(r"^Host\s+\*\s*$(?:(?!^Host\s).)*?^\s*ForwardAgent\s+yes", text, re.MULTILINE | re.DOTALL | re.IGNORECASE)
        return (Status.FAIL, "ForwardAgent yes for every host") if bad else (Status.PASS, "")


class GitSigningCheck(Check):
    id, title, domain, severity = "remote.git_signing", "Git commits are signed", "remote", Severity.LOW
    remediation, usage = "configure git signing with the key", "git-signing"

    def evaluate(self, env):
        out = env.cmd("git", "config", "--global", "--get", "commit.gpgsign")
        if out is None and not env.runner.which("git"):
            return Status.NA, "git not installed"
        return (Status.PASS, "commit.gpgsign=true") if out and out.strip() == "true" else (Status.WARN, "unsigned")


# ============================================================== platform
class SecureBootCheck(Check):
    id, title, domain, severity = "platform.secure_boot", "UEFI Secure Boot enabled", "platform", Severity.HIGH
    remediation, usage = "enable Secure Boot in the firmware; enroll your MOK for custom modules", "secureboot"

    def evaluate(self, env):
        if not env.exists("/sys/firmware/efi"):
            return Status.FAIL, "legacy BIOS boot"
        out = env.cmd("mokutil", "--sb-state")
        if out is not None:
            return (Status.PASS if "enabled" in out.lower() else Status.FAIL), out.strip()
        for p in glob.glob("/sys/firmware/efi/efivars/SecureBoot-*"):
            try:
                data = open(p, "rb").read()
                return (Status.PASS if data[-1:] == b"\x01" else Status.FAIL), "efivars"
            except OSError:
                break
        return Status.NA, "cannot read the Secure Boot state"


class TpmCheck(Check):
    id, title, domain, severity = "platform.tpm", "TPM 2.0 available", "platform", Severity.MEDIUM
    remediation = "enable the TPM (fTPM/PTT) in the firmware setup"

    def evaluate(self, env):
        v = env.read("/sys/class/tpm/tpm0/tpm_version_major")
        if v is None:
            return Status.FAIL, "no TPM"
        return (Status.PASS if v.strip() == "2" else Status.WARN), f"TPM {v.strip()}.x"


class RootEncryptedCheck(Check):
    id, title, domain, severity = "platform.disk_encryption", "Root file system is encrypted", "platform", Severity.HIGH
    remediation, usage = "reinstall with LUKS2, then add a FIDO2/TPM2 unlock", "luks"

    def evaluate(self, env):
        out = env.cmd("lsblk", "-J", "-s", "-o", "NAME,TYPE,MOUNTPOINT")
        if not out:
            return Status.NA, "lsblk unavailable"
        def walk(nodes, inside=False):
            for n in nodes:
                mps = n.get("mountpoints") or [n.get("mountpoint")]
                is_crypt = inside or n.get("type") == "crypt"
                if "/" in mps:
                    # -s lists the device stack bottom-up: children are the parents
                    return is_crypt or any(c.get("type") == "crypt" for c in flatten(n.get("children", [])))
                r = walk(n.get("children", []), is_crypt)
                if r is not None:
                    return r
            return None
        def flatten(nodes):
            for n in nodes:
                yield n
                yield from flatten(n.get("children", []))
        res = walk(json.loads(out).get("blockdevices", []))
        if res is None:
            return Status.NA, "root device not found"
        return (Status.PASS, "dm-crypt") if res else (Status.FAIL, "not encrypted")


class LockdownCheck(Check):
    id, title, domain, severity = "platform.lockdown", "Kernel lockdown active", "platform", Severity.MEDIUM
    remediation = "boot with lockdown=integrity (automatic with Secure Boot on many distributions)"

    def evaluate(self, env):
        v = env.read("/sys/kernel/security/lockdown")
        if v is None:
            return Status.NA, "lockdown LSM not available"
        m = re.search(r"\[(\w+)\]", v)
        mode = m.group(1) if m else v.strip()
        return (Status.PASS if mode in ("integrity", "confidentiality") else Status.WARN), mode


# ============================================================== access control
class MacCheck(Check):
    id, title, domain, severity = "control.mac", "Mandatory access control enforcing", "control", Severity.HIGH
    remediation = "enable SELinux (enforcing) or AppArmor"

    def evaluate(self, env):
        se = env.read("/sys/fs/selinux/enforce")
        if se is not None:
            return (Status.PASS if se.strip() == "1" else Status.FAIL), f"SELinux enforce={se.strip()}"
        aa = env.read("/sys/module/apparmor/parameters/enabled")
        if aa is not None:
            return (Status.PASS if aa.strip() == "Y" else Status.FAIL), f"AppArmor enabled={aa.strip()}"
        return Status.FAIL, "no SELinux/AppArmor"


class FirewallCheck(Check):
    id, title, domain, severity = "control.firewall", "Host firewall active", "control", Severity.HIGH
    remediation = "enable ufw / firewalld / an nftables ruleset"

    def evaluate(self, env):
        for unit in ("firewalld", "ufw", "nftables"):
            if env.cmd_status("systemctl", "is-active", "--quiet", unit) == 0:
                return Status.PASS, unit
        out = env.cmd("ufw", "status")
        if out and "Status: active" in out:
            return Status.PASS, "ufw"
        return Status.FAIL, "no active firewall service"


class AuditRulesCheck(Check):
    id, title, domain, severity = "control.audit_rules", "Authentication files are audited", "control", Severity.LOW
    remediation, usage = "install audit rules watching PAM/sudo/ssh files", "audit-rules"

    def evaluate(self, env):
        hits = [p for p, t in read_many(env, ["/etc/audit/rules.d/*.rules"]) if "/etc/pam.d" in t]
        return (Status.PASS, ", ".join(hits)) if hits else (Status.WARN, "no rule watches /etc/pam.d")


# ============================================================== maintenance
class AutoUpdatesCheck(Check):
    id, title, domain, severity = "maintenance.auto_updates", "Automatic security updates", "maintenance", Severity.MEDIUM
    remediation = "Debian/Ubuntu: unattended-upgrades; Fedora/RHEL: dnf-automatic.timer"

    def evaluate(self, env):
        t = env.read("/etc/apt/apt.conf.d/20auto-upgrades")
        if t is not None:
            ok = re.search(r'Unattended-Upgrade\s+"1"', t) is not None
            return (Status.PASS if ok else Status.FAIL), "unattended-upgrades"
        for unit in ("dnf-automatic-install.timer", "dnf-automatic.timer", "dnf5-automatic.timer"):
            if env.cmd_status("systemctl", "is-active", "--quiet", unit) == 0:
                return Status.PASS, unit
        if env.family == "gentoo":
            return Status.NA, "manual on Gentoo"
        return Status.FAIL, "not configured"


class RebootRequiredCheck(Check):
    id, title, domain, severity = "maintenance.reboot", "No pending reboot for updates", "maintenance", Severity.LOW
    remediation = "reboot to run the patched kernel/libraries"

    def evaluate(self, env):
        if env.exists("/var/run/reboot-required"):
            return Status.WARN, (env.read("/var/run/reboot-required.pkgs") or "").replace("\n", " ")[:120]
        return Status.PASS, ""


class TimeSyncCheck(Check):
    id, title, domain, severity = "maintenance.time_sync", "Clock synchronised (TOTP, certificates)", "maintenance", Severity.MEDIUM
    remediation = "enable systemd-timesyncd or chrony"

    def evaluate(self, env):
        out = env.cmd("timedatectl", "show", "-p", "NTPSynchronized", "--value")
        if out is None:
            return Status.NA, "timedatectl unavailable"
        return (Status.PASS if out.strip() == "yes" else Status.FAIL), f"NTPSynchronized={out.strip()}"


def default_checks() -> List[Check]:
    """Every built-in check, in dashboard order."""
    H, M, L = Severity.HIGH, Severity.MEDIUM, Severity.LOW
    return [
        KeyPresentCheck(), FidoPinCheck(), FirmwareAdvisoryCheck(), BackupKeyCheck(), UdevAccessCheck(),
        OtpExposureCheck(),
        ServiceCheck("keys.pcscd", "Smart-card service available (pcscd)", ["pcscd.socket", "pcscd.service"],
                     "keys", L, "systemctl enable --now pcscd.socket", binary="pcscd"),
        PamKeyCheck("auth.pam_sudo", "sudo requires the hardware key", ["sudo"], H),
        PamKeyCheck("auth.pam_su", "su requires the hardware key", ["su"], M),
        PamKeyCheck("auth.pam_login", "Graphical/console login requires the key",
                    ["gdm-password", "lightdm", "sddm", "login"], M),
        PamKeyCheck("auth.pam_polkit", "polkit prompts require the key", ["polkit-1"], L),
        NullokCheck(), FaillockCheck(), SudoTimeoutCheck(), SudoPtyCheck(), LockOnRemovalCheck(),
        PasswordHashCheck(),
        SshdOptionCheck("remote.sshd_password", "sshd: password authentication disabled",
                        "PasswordAuthentication", ("no",), "yes", H, "PasswordAuthentication no"),
        SshdOptionCheck("remote.sshd_root", "sshd: no root password login", "PermitRootLogin",
                        ("no", "prohibit-password", "without-password"), "prohibit-password", H,
                        "PermitRootLogin no"),
        SshdOptionCheck("remote.sshd_kbd", "sshd: keyboard-interactive disabled", "KbdInteractiveAuthentication",
                        ("no",), "yes", M, "KbdInteractiveAuthentication no"),
        SshdOptionCheck("remote.sshd_verify", "sshd: FIDO keys need the PIN", "PubkeyAuthOptions",
                        ("verify-required",), "none", L, "PubkeyAuthOptions verify-required"),
        SshUserKeyCheck(), AgentForwardCheck(), GitSigningCheck(),
        SecureBootCheck(), TpmCheck(), RootEncryptedCheck(), LockdownCheck(),
        SysctlCheck("kernel.randomize_va_space", ("2",), severity=H, title="ASLR fully enabled"),
        SysctlCheck("kernel.kptr_restrict", minimum=1, title="Kernel pointers hidden"),
        SysctlCheck("kernel.dmesg_restrict", ("1",), title="dmesg restricted to root"),
        SysctlCheck("kernel.unprivileged_bpf_disabled", minimum=1, severity=H, title="Unprivileged eBPF disabled"),
        SysctlCheck("kernel.yama.ptrace_scope", minimum=1, title="ptrace restricted (Yama)"),
        SysctlCheck("kernel.perf_event_paranoid", minimum=2, severity=Severity.LOW, title="perf events restricted"),
        SysctlCheck("kernel.sysrq", ("0", "176"), severity=Severity.LOW, title="Magic SysRq restricted"),
        SysctlCheck("fs.protected_symlinks", ("1",), title="Protected symlinks"),
        SysctlCheck("fs.protected_hardlinks", ("1",), title="Protected hardlinks"),
        SysctlCheck("fs.protected_fifos", minimum=1, severity=Severity.LOW, title="Protected FIFOs"),
        SysctlCheck("fs.protected_regular", minimum=1, severity=Severity.LOW, title="Protected regular files"),
        SysctlCheck("fs.suid_dumpable", ("0",), title="No core dumps of setuid programs"),
        SysctlCheck("dev.tty.ldisc_autoload", ("0",), severity=Severity.LOW, title="No TTY line-discipline autoload"),
        SysctlCheck("net.ipv4.tcp_syncookies", ("1",), title="TCP SYN cookies"),
        SysctlCheck("net.ipv4.conf.all.rp_filter", ("1", "2"), severity=Severity.LOW, title="Reverse-path filtering"),
        SysctlCheck("net.ipv4.conf.all.accept_redirects", ("0",), severity=Severity.LOW, title="ICMP redirects ignored"),
        SysctlCheck("net.ipv4.conf.all.send_redirects", ("0",), severity=Severity.LOW, title="No ICMP redirects sent"),
        SysctlCheck("net.ipv4.conf.all.accept_source_route", ("0",), title="Source routing refused"),
        MacCheck(), FirewallCheck(),
        ServiceCheck("control.auditd", "Audit daemon running", ["auditd"], "control", M,
                     "install and enable auditd", "audit-rules", binary="auditd"),
        AuditRulesCheck(),
        ServiceCheck("control.usbguard", "USB device authorization (USBGuard)", ["usbguard"], "control", M,
                     "allow-list USB devices with USBGuard", "usbguard", binary="usbguard"),
        AutoUpdatesCheck(), RebootRequiredCheck(), TimeSyncCheck(),
    ]
