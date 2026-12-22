# Security Audit

The audit is the engineer's dashboard: a set of read-only checks grouped by
domain, each returning a status, a severity, evidence and, whenever the
configurator can fix the problem, the id of the usage that remediates it.
The `Auditor` aggregates the findings into a weighted score per domain and
overall, rendered by the CLI (`yubikey-linux audit`), the API
(`GET /v1/audit`) and the GUI dashboard tab.

![Audit model](diagrams/07-audit-model.svg)

## Model

### Status

| `Status` | Meaning | Counts in the score |
|---|---|---|
| `pass` | The recommended state is in place | full weight earned |
| `warn` | Partially in place, or acceptable with a caveat | half weight earned |
| `fail` | Not in place | weight lost |
| `n/a` | Not applicable on this host (component absent, no device probed) | excluded |
| `error` | The check itself raised an exception | excluded |

### Severity and weights

| `Severity` | Weight |
|---|---|
| `low` | 1 |
| `medium` | 2 |
| `high` | 4 |
| `critical` | 8 |

No built-in check uses `critical` in 1.0.0 (12 high, 23 medium, 19 low);
the level exists for extensions.

### Scoring formula

For a set of findings F, excluding `n/a` and `error`:

```text
total  = sum(weight(f) for f in F)
earned = sum(weight(f) * (1 if pass, 0.5 if warn, 0 if fail) for f in F)
score  = round(100 * earned / total)        # None when total == 0
```

The same function computes the overall score (all findings) and each domain
score (findings of that domain). The grade is derived from the overall
score:

| Score | Grade |
|---|---|
| 90 to 100 | A |
| 75 to 89 | B |
| 60 to 74 | C |
| 40 to 59 | D |
| 0 to 39 | F |
| no applicable finding | `-` |

`AuditReport.failed()` returns failed and warned findings sorted by
severity (critical first) then with failures before warnings; the CLI shows
the first eight as "top actions" with the command
`yubikey-linux wizard USAGE` when a usage remediates them. The CLI and the
API's consumers can use the exit status of `yubikey-linux audit`: 0 when the
score is at least 60 (grade C or better), 1 otherwise.

### Domains

| Key | Title | Checks |
|---|---|---|
| `keys` | Hardware keys | 7 |
| `authentication` | Authentication (PAM, sudo, session) | 10 |
| `remote` | Remote access (SSH) | 7 |
| `platform` | Platform integrity (Secure Boot, TPM, disk) | 4 |
| `kernel` | Kernel hardening | 18 |
| `control` | Access control, audit and devices | 5 |
| `maintenance` | Updates and maintenance | 3 |

`--domain` (repeatable) on the CLI and the `domain` query parameter
(repeatable) on the API restrict the run to some domains.

## AuditEnv: safe, injectable reads

Checks never touch the host directly; they receive an `AuditEnv`:

| Member | Behavior |
|---|---|
| `runner` | The probe runner (real even in dry run) |
| `read(path)` | `read_text` wrapped so that `PermissionError` and `IsADirectoryError` return `None` and record the path in `unreadable` |
| `exists(path)` | `os.path.exists` by default |
| `devices` | The probed devices (provider reports included) |
| `user_home`, `user_name` | The target account (`--user`, else the invoking user) |
| `family` | Distribution family |
| `sysctl(key)` | Value of `/proc/sys/KEY` with dots turned into slashes, stripped; `None` when absent |
| `cmd(*argv)` | Standard output when the program is installed and exits 0, else `None` (empty standard input, 15 s timeout) |
| `cmd_status(*argv)` | Exit status, or `None` when the program is not installed |

The run is unprivileged by default. Checks that need root to read their
input (for example `/etc/sudoers`) return `n/a` with "run the audit as
root" instead of a false failure.

> **Limitation.** A few checks still consult the real file system outside
> `AuditEnv`: file *listing* through `glob` (`read_many`,
> `SshUserKeyCheck`, the `Include` expansion of `sshd_effective`) and the
> raw read of `/sys/firmware/efi/efivars/SecureBoot-*` in
> `SecureBootCheck`. File *contents* always go through `env.read`. Unit
> tests of these checks therefore use temporary directories or patch
> `glob`.

![Audit run](diagrams/07-audit-run.svg)

## Check catalogue

The table is generated from `default_checks()` (dashboard order). The
remediation text is attached to a finding only when its status is `fail` or
`warn`; the usage column is the remediating usage the GUI opens on a double
click.

| Id | Domain | Severity | Title | Remediation | Usage |
|---|---|---|---|---|---|
| `keys.present` | keys | low | A hardware security device is plugged | plug your security key to audit its configuration | - |
| `keys.fido_pin` | keys | high | FIDO2 PIN is set | set a FIDO2 PIN (protects passkeys and resident SSH keys) | `fido2` |
| `keys.advisories` | keys | high | No known firmware vulnerability | firmware cannot be updated: replace the key, or avoid the affected algorithms (e.g. ECDSA) | - |
| `keys.backup` | keys | medium | A backup key is enrolled for PAM | enroll a second key (run the pam usage with the backup key plugged) | `pam` |
| `keys.udev` | keys | medium | udev grants user access to FIDO devices | install the udev rules: 'yubikey-linux udev install' | - |
| `keys.otp_exposure` | keys | low | Unused OTP keyboard interface disabled | disable OTP over USB if you do not use Yubico OTP/static passwords | `device-hardening` |
| `keys.pcscd` | keys | low | Smart-card service available (pcscd) | systemctl enable --now pcscd.socket | - |
| `auth.pam_sudo` | authentication | high | sudo requires the hardware key | require the key with the pam usage on: sudo | `pam` |
| `auth.pam_su` | authentication | medium | su requires the hardware key | require the key with the pam usage on: su | `pam` |
| `auth.pam_login` | authentication | medium | Graphical/console login requires the key | require the key with the pam usage on: gdm-password, lightdm, sddm, login | `pam` |
| `auth.pam_polkit` | authentication | low | polkit prompts require the key | require the key with the pam usage on: polkit-1 | `pam` |
| `auth.nullok` | authentication | high | Empty passwords are refused (no nullok) | remove 'nullok' from pam_unix in common-auth/system-auth (pam-auth-update / authselect) | - |
| `auth.faillock` | authentication | medium | Brute-force lockout (pam_faillock) | enable pam_faillock (authselect enable-feature with-faillock / pam-auth-update) | - |
| `auth.sudo_timeout` | authentication | medium | sudo asks again at each elevation | set Defaults timestamp_timeout=0 | `sudo-hardening` |
| `auth.sudo_pty` | authentication | low | sudo runs commands in a pty (use_pty) | Defaults use_pty | `sudo-hardening` |
| `auth.lock_on_removal` | authentication | medium | Session locks when the key is removed | install the lock-on-removal rule | `lock-on-removal` |
| `auth.hash` | authentication | low | Strong password hashing (yescrypt/SHA-512) | ENCRYPT_METHOD YESCRYPT (or SHA512) in /etc/login.defs | - |
| `remote.sshd_password` | remote | high | sshd: password authentication disabled | PasswordAuthentication no | `sshd-hardening` |
| `remote.sshd_root` | remote | high | sshd: no root password login | PermitRootLogin no | `sshd-hardening` |
| `remote.sshd_kbd` | remote | medium | sshd: keyboard-interactive disabled | KbdInteractiveAuthentication no | `sshd-hardening` |
| `remote.sshd_verify` | remote | low | sshd: FIDO keys need the PIN | PubkeyAuthOptions verify-required | `sshd-hardening` |
| `remote.user_hw_key` | remote | medium | Your SSH key is hardware-backed | create an ed25519-sk key or use the card through gpg-agent | `ssh` |
| `remote.forward_agent` | remote | low | Agent forwarding not enabled globally | remove 'ForwardAgent yes' under 'Host *' (use ProxyJump instead) | - |
| `remote.git_signing` | remote | low | Git commits are signed | configure git signing with the key | `git-signing` |
| `platform.secure_boot` | platform | high | UEFI Secure Boot enabled | enable Secure Boot in the firmware; enroll your MOK for custom modules | `secureboot` |
| `platform.tpm` | platform | medium | TPM 2.0 available | enable the TPM (fTPM/PTT) in the firmware setup | - |
| `platform.disk_encryption` | platform | high | Root file system is encrypted | reinstall with LUKS2, then add a FIDO2/TPM2 unlock | `luks` |
| `platform.lockdown` | platform | medium | Kernel lockdown active | boot with lockdown=integrity (automatic with Secure Boot on many distributions) | - |
| `sysctl.kernel.randomize_va_space` | kernel | high | ASLR fully enabled | set kernel.randomize_va_space = 2 (/etc/sysctl.d/) | `sysctl-hardening` |
| `sysctl.kernel.kptr_restrict` | kernel | medium | Kernel pointers hidden | set kernel.kptr_restrict = >= 1 (/etc/sysctl.d/) | `sysctl-hardening` |
| `sysctl.kernel.dmesg_restrict` | kernel | medium | dmesg restricted to root | set kernel.dmesg_restrict = 1 (/etc/sysctl.d/) | `sysctl-hardening` |
| `sysctl.kernel.unprivileged_bpf_disabled` | kernel | high | Unprivileged eBPF disabled | set kernel.unprivileged_bpf_disabled = >= 1 (/etc/sysctl.d/) | `sysctl-hardening` |
| `sysctl.kernel.yama.ptrace_scope` | kernel | medium | ptrace restricted (Yama) | set kernel.yama.ptrace_scope = >= 1 (/etc/sysctl.d/) | `sysctl-hardening` |
| `sysctl.kernel.perf_event_paranoid` | kernel | low | perf events restricted | set kernel.perf_event_paranoid = >= 2 (/etc/sysctl.d/) | `sysctl-hardening` |
| `sysctl.kernel.sysrq` | kernel | low | Magic SysRq restricted | set kernel.sysrq = 0 or 176 (/etc/sysctl.d/) | `sysctl-hardening` |
| `sysctl.fs.protected_symlinks` | kernel | medium | Protected symlinks | set fs.protected_symlinks = 1 (/etc/sysctl.d/) | `sysctl-hardening` |
| `sysctl.fs.protected_hardlinks` | kernel | medium | Protected hardlinks | set fs.protected_hardlinks = 1 (/etc/sysctl.d/) | `sysctl-hardening` |
| `sysctl.fs.protected_fifos` | kernel | low | Protected FIFOs | set fs.protected_fifos = >= 1 (/etc/sysctl.d/) | `sysctl-hardening` |
| `sysctl.fs.protected_regular` | kernel | low | Protected regular files | set fs.protected_regular = >= 1 (/etc/sysctl.d/) | `sysctl-hardening` |
| `sysctl.fs.suid_dumpable` | kernel | medium | No core dumps of setuid programs | set fs.suid_dumpable = 0 (/etc/sysctl.d/) | `sysctl-hardening` |
| `sysctl.dev.tty.ldisc_autoload` | kernel | low | No TTY line-discipline autoload | set dev.tty.ldisc_autoload = 0 (/etc/sysctl.d/) | `sysctl-hardening` |
| `sysctl.net.ipv4.tcp_syncookies` | kernel | medium | TCP SYN cookies | set net.ipv4.tcp_syncookies = 1 (/etc/sysctl.d/) | `sysctl-hardening` |
| `sysctl.net.ipv4.conf.all.rp_filter` | kernel | low | Reverse-path filtering | set net.ipv4.conf.all.rp_filter = 1 or 2 (/etc/sysctl.d/) | `sysctl-hardening` |
| `sysctl.net.ipv4.conf.all.accept_redirects` | kernel | low | ICMP redirects ignored | set net.ipv4.conf.all.accept_redirects = 0 (/etc/sysctl.d/) | `sysctl-hardening` |
| `sysctl.net.ipv4.conf.all.send_redirects` | kernel | low | No ICMP redirects sent | set net.ipv4.conf.all.send_redirects = 0 (/etc/sysctl.d/) | `sysctl-hardening` |
| `sysctl.net.ipv4.conf.all.accept_source_route` | kernel | medium | Source routing refused | set net.ipv4.conf.all.accept_source_route = 0 (/etc/sysctl.d/) | `sysctl-hardening` |
| `control.mac` | control | high | Mandatory access control enforcing | enable SELinux (enforcing) or AppArmor | - |
| `control.firewall` | control | high | Host firewall active | enable ufw / firewalld / an nftables ruleset | - |
| `control.auditd` | control | medium | Audit daemon running | install and enable auditd | `audit-rules` |
| `control.audit_rules` | control | low | Authentication files are audited | install audit rules watching PAM/sudo/ssh files | `audit-rules` |
| `control.usbguard` | control | medium | USB device authorization (USBGuard) | allow-list USB devices with USBGuard | `usbguard` |
| `maintenance.auto_updates` | maintenance | medium | Automatic security updates | Debian/Ubuntu: unattended-upgrades; Fedora/RHEL: dnf-automatic.timer | - |
| `maintenance.reboot` | maintenance | low | No pending reboot for updates | reboot to run the patched kernel/libraries | - |
| `maintenance.time_sync` | maintenance | medium | Clock synchronised (TOTP, certificates) | enable systemd-timesyncd or chrony | - |

## How the main checks decide

| Check | Pass | Warn | Fail | Not applicable |
|---|---|---|---|---|
| `keys.present` | a USB security device is present | no key plugged | | |
| `keys.fido_pin` | every probed FIDO2 device has `clientPin` set | | a probed device has no PIN | no FIDO2 device probed |
| `keys.advisories` | no advisory for the probed firmware | | an advisory applies (lists device and advisory id) | no YubiKey probed by `ykman` |
| `keys.backup` | the user has two or more credentials in a pam_u2f mapping file | only one credential | | no pam_u2f enrollment |
| `keys.udev` | a rule tags `ID_SECURITY_TOKEN` with `uaccess`, or a `yubikey-linux` rules file exists | | no such rule | |
| `keys.otp_exposure` | no YubiKey exposes the OTP keyboard interface | OTP interface present | | no YubiKey |
| `auth.pam_*` | the service's PAM file loads `pam_u2f`, `pam_yubico`, `pam_pkcs11` or `pam_sss` | | password only | service not installed |
| `auth.nullok` | no `nullok` on `pam_unix` in the shared stacks | | `nullok` found | |
| `auth.faillock` | `pam_faillock` or `pam_tally2` in the shared stacks | no lockout module | | |
| `auth.sudo_timeout` | `timestamp_timeout` 0 or 1 | default (not set) or 2 to 5 | above 5, or negative (never expires) | `/etc/sudoers` unreadable |
| `auth.lock_on_removal` | a udev rule with `ACTION=="remove"` runs `lock-sessions` | | no rule | |
| `remote.sshd_*` | effective option (first occurrence wins, keyword and value separated by whitespace or `=`, `Include` expanded up to depth 4, parsing stops at the first `Match`) is in the good set | | otherwise (OpenSSH default used when absent) | no `sshd_config` |
| `remote.user_hw_key` | a `~/.ssh/*.pub` contains `sk-` or its name contains `yubikey` | no SSH key at all | software keys only | |
| `remote.forward_agent` | no `ForwardAgent yes` under `Host *` | | found | |
| `platform.secure_boot` | `mokutil --sb-state` says enabled, or the `SecureBoot` EFI variable ends with `01` | | legacy BIOS boot or disabled | state unreadable |
| `platform.disk_encryption` | the device stack under `/` (from `lsblk -J -s`) contains a `crypt` device | | not encrypted | `lsblk` unavailable or root not found |
| `platform.lockdown` | `integrity` or `confidentiality` | `none` | | lockdown LSM absent |
| `control.mac` | SELinux enforcing, or AppArmor enabled | | permissive, disabled, or none | |
| `control.firewall` | `firewalld`, `ufw` or `nftables` unit active, or `ufw status` active | | none | |
| `maintenance.auto_updates` | `Unattended-Upgrade "1"`, or an active `dnf-automatic` timer | | not configured | Gentoo |
| `maintenance.time_sync` | `timedatectl show -p NTPSynchronized` is `yes` | | `no` | `timedatectl` unavailable |

`ServiceCheck` (`keys.pcscd`, `control.auditd`, `control.usbguard`) passes
when one of its systemd units is active, fails with "not installed" when its
binary is missing, and is `n/a` without systemd. `SysctlCheck` accepts a set
of values or a minimum, and is `n/a` when the key does not exist on the
running kernel.

## Rendering

* **CLI** (`yubikey-linux audit [--domain D] [--failed] [--json]`): score
  and grade, a domain table (score, pass, warn, fail), the findings table
  (status, severity, title, evidence, `usage ID` hint), then the top eight
  actions.
* **GUI** dashboard tab: a large colored score (green from 75, orange from
  50, red below), the grade, the domain table, and every finding (failed and
  warned first); double-clicking a failed or warned finding with a usage
  opens that usage's wizard, then refreshes everything.
* **API** `GET /v1/audit[?domain=D]`: `AuditReport.to_dict()`:

```json
{
  "score": 64, "grade": "C",
  "domains": [{"domain": "keys", "title": "Hardware keys", "score": 71,
               "pass": 4, "warn": 1, "fail": 1}],
  "findings": [{"id": "keys.fido_pin", "title": "FIDO2 PIN is set", "domain": "keys",
                "severity": "high", "status": "fail", "evidence": "PIN not set",
                "remediation": "set a FIDO2 PIN (protects passkeys and resident SSH keys)",
                "usage": "fido2"}]
}
```

## Adding a check

1. Subclass `Check` (or instantiate a generic class such as `SysctlCheck`,
   `ServiceCheck`, `PamKeyCheck`, `SshdOptionCheck`).
2. Give it a unique dotted `id` (`DOMAIN.name`), a `title`, a `domain` from
   `DOMAINS`, a `severity`, a `remediation` text and, when a usage fixes it,
   the `usage` id.
3. Implement `evaluate(env)` returning `(Status, evidence)` using only
   `env.read`, `env.exists`, `env.sysctl`, `env.cmd`, `env.cmd_status` and
   `env.devices`; return `n/a` when the component is absent and when the
   input is unreadable without root.
4. Append it to `default_checks()` at the place where it should appear in
   the dashboard; `Auditor` rejects duplicated ids.
5. Add a unit test with a fake `AuditEnv` (scripted runner, dictionary-based
   `read` and `exists`) covering pass, fail and not-applicable paths.

Translations are not needed for check titles: in 1.0.0 titles, evidence and
remediation texts are English strings; only domain names are translated
(`domain.KEY` keys).
