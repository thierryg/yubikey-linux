# Hardening a Linux Workstation and Server around Hardware Keys

A hardware key protects a private key, not a computer. Once the key has
signed a challenge, the session it unlocked runs on an ordinary Linux kernel,
with ordinary processes, an ordinary `sudo` and an ordinary SSH daemon. If any
of those layers can be bypassed with a password, a stolen cookie or a kernel
bug, the attacker simply walks around the token. This chapter assembles the
controls that make the hardware key the *only* practical path to privilege:
PAM and `sudo` policy, session lock on key removal, a key-only SSH server, an
SSH certificate authority in PIV, a kernel `sysctl` baseline, USB device
authorization, audit rules, platform integrity, mandatory access control,
firewalling, updates and time synchronization. It ends with the security
posture dashboard of the configurator that accompanies this book, which turns
those controls into weighted checks and a letter grade.

Prerequisites: PAM and `pam_u2f` (Chapter 16), SSH with FIDO and PIV keys
(Chapter 17), LUKS2 unlocking (Chapter 19), TPM 2.0 (Chapter 22). The
configurator commands quoted in this chapter come from the `hardening.py`
usages and the `audit` package of `yubikey_linux`.

## Threat model

The controls below target the following adversaries, from the most to the
least frequent on a typical administrator workstation or server.

| Adversary | Typical capability | What the hardware key alone gives | What hardening adds |
|---|---|---|---|
| Remote password guesser | Network access to sshd | Nothing if passwords are still accepted | Key-only sshd, no keyboard-interactive |
| Phisher / credential thief | Knows the user's password | Defeated where the key is required | Removal of every password-only path (su, polkit, console) |
| Malware running as the user | Same UID as the victim, no root | Cannot extract the key; can ask it to sign while it is plugged | Touch policy, no `sudo` cache, ptrace restriction, session lock |
| Local privilege escalation | Exploits a kernel or setuid bug | Nothing | sysctl baseline, MAC, updates, lockdown |
| Opportunistic physical attacker | Unlocked or unattended laptop | Nothing once the session is open | Lock on key removal, short sudo cache |
| Evil-maid / USB attacker | Plugs a malicious USB device, boots another OS | Nothing | USBGuard, Secure Boot, disk encryption, TPM |
| Insider modifying auth config | Root for a moment | Nothing | auditd watches on PAM, sudoers, sshd, udev |

Two observations drive the design:

* **The key is an oracle while it is plugged.** Malware with the user's UID
  can call `libfido2`, `scdaemon` or a PKCS#11 module exactly as the
  legitimate program does. User presence (touch) and PIN caching policy
  decide how many operations that malware can obtain. Hardening therefore
  reduces *who can talk to the key* (ptrace, `sudo` caching, sessions left
  open) rather than relying on the key's tamper resistance.
* **Every fallback path is a bypass.** A single PAM service still accepting a
  password alone (`su`, a display manager, a polkit agent), or an sshd still
  accepting `PasswordAuthentication`, turns the hardware factor into an
  option. The audit checks of the last section look for exactly those paths.

![Defense layers around a hardware key](diagrams/23-defense-layers.svg)

## Layer 1: authentication policy

### PAM

PAM decides which services require the key. Chapter 16 covers the stacks,
control flags and the three reference policies (key only, key and password,
key or password). For hardening purposes the rules are:

* Require the key on **every** privilege boundary: `sudo`, `su`, the display
  manager login and unlock services, and `polkit-1`. The dashboard checks
  each of these separately because attackers use whichever one is left.
* Remove `nullok` from `pam_unix.so` in `common-auth` (Debian) or
  `system-auth`/`password-auth` (Fedora/RHEL); with `nullok`, an account
  with an empty password field authenticates with an empty password.
* Enable a lockout module (`pam_faillock`) so that password guessing on any
  remaining password path is rate-limited. Use `authselect enable-feature
  with-faillock` on Fedora/RHEL, or a `pam-auth-update` profile on Debian.
* Enroll **two** keys per user (primary and backup) before enforcing.
* Prefer yescrypt (or SHA-512 crypt) password hashes (`ENCRYPT_METHOD` in
  `/etc/login.defs`): passwords that remain as a second factor must resist
  offline cracking of `/etc/shadow`.

### sudo

`sudo` caches successful authentication in a time stamp record, by default
per terminal, for 5 minutes on most distributions (15 on some). During that
window any process running in the same terminal session can elevate without
touching the key. The configurator's `sudo-hardening` usage writes a sudoers
drop-in and validates it with `visudo -c` before it is considered applied:

```text
# /etc/sudoers.d/50-yubikey-linux  (mode 0440)
# Managed by yubikey-linux (validated with visudo -c)
Defaults timestamp_timeout=0
Defaults use_pty
Defaults logfile="/var/log/sudo.log"
```

| Setting | Effect | Why it matters with a hardware key |
|---|---|---|
| `timestamp_timeout=0` | Credentials are never cached: every `sudo` authenticates | Each elevation costs one touch, so malware cannot piggy-back on a cached elevation |
| `timestamp_timeout` negative | Credentials never expire until `sudo -k` | Worst case; the dashboard grades it as a failure |
| `use_pty` | The command runs in a new pseudo-terminal | Prevents a backgrounded root process from injecting keystrokes into the user's terminal after `sudo` returns (TIOCSTI-style attacks) |
| `logfile=...` | Writes an additional log file besides syslog | A local record of who ran what, independent of journald rotation |

The configurator accepts a timeout between 0 and 60 minutes. The audit check
`auth.sudo_timeout` passes at 0 or 1 minute, warns up to 5 minutes or when
the distribution default is in force, and fails above 5 minutes or when the
value is negative.

> **Note.** Recent `sudo` releases enable `use_pty` by default (check the
> sudoers(5) man page of your version). Setting it explicitly costs nothing
> and keeps older releases aligned.

> **Warning.** Validate any sudoers change with `visudo -c` (or `visudo -c -f
> FILE`) and keep a root shell open while testing. A syntax error in a file
> under `/etc/sudoers.d/` disables `sudo` entirely.

Further options worth considering, depending on policy: `log_input` and
`log_output` (session recording through the sudo I/O log), `requiretty` (rarely
useful today), and restricting who may use `sudo` at all through group
membership rather than broad `ALL` rules.

### Session lock on key removal

A key left in the laptop when the user walks away is the most common way a
hardware factor is defeated. The opposite habit, pulling the key whenever
leaving the desk, becomes a security control if the session locks when the key
disappears. The configurator's `lock-on-removal` usage generates a udev rule
from the keys that are plugged when it runs:

```text
# /etc/udev/rules.d/80-yubikey-linux-lock.rules
# Generated by yubikey-linux: lock sessions when the security key is removed.
ACTION=="remove", SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_device", ENV{PRODUCT}=="1050/407/*", RUN+="/usr/bin/loginctl lock-sessions"
```

Implementation details that matter:

* On `remove`, the sysfs attributes (`ATTRS{idVendor}`) no longer exist, so
  the rule matches the `PRODUCT` uevent variable. Its format is
  `vid/pid/bcdDevice` in lowercase hexadecimal **without leading zeros**
  (`1050/407/...` for a YubiKey 5 with OTP+FIDO+CCID). The `match=vendor`
  option replaces the product ID with `*`, so any key of the vendor triggers
  the lock.
* `ENV{DEVTYPE}=="usb_device"` restricts the rule to the device itself, not
  to each of its interfaces; otherwise the action would run once per USB
  interface.
* `loginctl lock-sessions` asks systemd-logind to emit the `Lock` signal to
  every session. GNOME and KDE Plasma react to it; minimal window managers
  need a listener such as `xss-lock` or a Wayland idle daemon configured to
  lock on the logind signal. Test it on your desktop.
* The advanced `action=suspend` variant runs `systemctl suspend`, which also
  protects memory-resident secrets better when combined with disk
  encryption. It is disruptive on servers and docking stations.
* After writing the file the usage runs `udevadm control --reload-rules`. The
  only test that counts is manual: unplug the key and check that the session
  locks immediately.

![Session lock on key removal](diagrams/23-lock-on-removal.svg)

> **Warning.** Changing the enabled USB applications (see "Reducing the
> attack surface of the key itself") changes the product ID of a YubiKey.
> Regenerate the lock rule, and the USBGuard policy, after any
> `ykman config usb` change.

Chapter 16 shows an equivalent rule written by hand, based on
`ID_VENDOR_ID`; both approaches work as long as they match properties present
in the removal event.

## Layer 2: remote access

### A key-only OpenSSH server

The `sshd-hardening` usage writes a drop-in in `/etc/ssh/sshd_config.d/`,
validates the complete configuration with `sshd -t`, then reloads the
service (`ssh.service` on Debian-family systems, `sshd.service` elsewhere):

```text
# /etc/ssh/sshd_config.d/10-yubikey-linux.conf
# Managed by yubikey-linux -- validated with 'sshd -t' before reload.
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
PubkeyAcceptedAlgorithms sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com,sk-ecdsa-sha2-nistp256-cert-v01@openssh.com
PubkeyAuthOptions verify-required
TrustedUserCAKeys /etc/ssh/trusted_user_ca
```

The last three lines depend on options:

| Option | Directive | Effect |
|---|---|---|
| `require_sk` (default on) | `PubkeyAcceptedAlgorithms` limited to the four `sk-` algorithms | Software keys, PIV keys through PKCS#11 and gpg-agent keys are refused; only FIDO security keys and certificates on them authenticate |
| `verify_required` (default off) | `PubkeyAuthOptions verify-required` | Each signature must carry the *user verified* flag: the FIDO2 PIN (or on-key biometrics) is mandatory, not just a touch |
| `ca_file` | `TrustedUserCAKeys` | Accepts user certificates signed by the CA (next section) |
| `allow_password` (default off) | `PasswordAuthentication yes` | A temporary fallback during a roll-out |

Rationale and side effects:

* `KbdInteractiveAuthentication no` matters as much as
  `PasswordAuthentication no`: with PAM enabled, keyboard-interactive is
  another way to ask for a password. (The directive was named
  `ChallengeResponseAuthentication` before OpenSSH 8.7.)
* `PermitRootLogin prohibit-password` still allows root with a key. Use `no`
  where administrators log in as themselves and elevate with `sudo`; the
  audit check accepts both.
* Restricting algorithms to `sk-` types excludes PIV and OpenPGP card keys,
  which also live in hardware. Disable `require_sk` if your fleet uses those
  (Chapter 17 compares the paths).
* `verify-required` needs keys created with `ssh-keygen -O verify-required`
  or keys whose authenticator always performs user verification; older U2F
  keys without a PIN cannot satisfy it.

> **Warning.** OpenSSH uses the **first** value it reads for most directives.
> Drop-ins are included near the top of the main `sshd_config` on current
> Debian, Ubuntu and Fedora, in lexical order. A distribution or cloud-init
> file that sorts before the drop-in wins; this is why the configurator names
> it `10-yubikey-linux.conf`, ahead of the usual `50-cloud-init.conf` (which
> may set `PasswordAuthentication yes`) and `50-redhat.conf`. On
> Fedora/RHEL, `50-redhat.conf` includes the crypto-policies back-end, which
> may also set accepted algorithms. Always check the effective configuration
> with `sudo sshd -T | grep -Ei 'password|pubkey|kbd'`.

Lock-out precautions are built into the usage:

* If `require_sk` is set, passwords are disabled, and the invoking user's
  `~/.ssh/authorized_keys` holds no `sk-` key, the plan is refused with a
  safety error ("remote access would be lost") unless `force` is given.
* The usage refuses to run when `/etc/ssh/sshd_config.d` does not exist
  (OpenSSH layouts older than 8.2), unless forced.
* The plan warns to keep the current SSH session open and to test a new
  connection before closing it. A reload does not terminate existing
  sessions, so the open session is the recovery path.
* On remote servers, also keep out-of-band access (serial console, IPMI,
  hypervisor console) and a second enrolled key.

### An SSH certificate authority in PIV

Distributing `authorized_keys` files does not scale and makes revocation hard.
An SSH user CA signs short-lived user certificates; servers trust only the CA
public key (`TrustedUserCAKeys`). Chapter 17 explains the certificate format;
the `ssh-ca` usage puts the CA private key in **PIV slot 9c** (Digital
Signature) of a YubiKey:

```bash
# init: generate the CA key on the device (PIN and touch for every signature)
ykman piv keys generate --algorithm ECCP384 --pin-policy ALWAYS \
    --touch-policy ALWAYS 9c ~/.cache/yubikey-linux/ca.pem
ykman piv certificates generate --subject "CN=SSH CA (yubikey-linux)" \
    9c ~/.cache/yubikey-linux/ca.pem
ssh-keygen -D /usr/lib/x86_64-linux-gnu/libykcs11.so.2 > ~/.ssh/yubikey_ca.pub
# keep only the slot 9c line in yubikey_ca.pub

# sign: certify a user key for principals alice and deploy, valid 52 weeks
ssh-keygen -s ~/.ssh/yubikey_ca.pub -D /usr/lib/x86_64-linux-gnu/libykcs11.so.2 \
    -I yubikey-linux-alice -n alice,deploy -V +52w ~/.ssh/id_ed25519_sk.pub
```

Points to note:

* A self-signed certificate is generated in slot 9c only because `ykcs11`
  exposes PIV keys as PKCS#11 objects when a certificate is present.
* `ssh-keygen -D` lists every PIV key that has a certificate; the
  configurator reminds the operator to keep only the slot 9c line.
* With `-s` and `-D` together, `-s` names the CA *public* key, which
  `ssh-keygen` uses to select the matching private key in the token.
* PIN policy `ALWAYS` and touch policy `ALWAYS` make each issuance a
  deliberate act. Choose the validity (`-V`) to match your revocation
  capability: short validity (hours to days) when certificates are issued by
  a service, longer when issued manually.
* The CA key cannot be backed up once generated on-device. Plan a second CA
  key on a backup token and list both CA public keys in `TrustedUserCAKeys`
  (one per line), or accept re-issuing every certificate after a loss.
* Revoke individual certificates or keys with a `RevokedKeys` file (a key
  revocation list built with `ssh-keygen -k`).

## Layer 3: kernel hardening with sysctl

The kernel exposes tunables through `/proc/sys` and `sysctl`. The
`sysctl-hardening` usage writes `/etc/sysctl.d/90-yubikey-linux-hardening.conf`
and loads it with `sysctl --system`. Its baseline follows the recommendations
commonly found in the Kernel Self-Protection Project, CIS benchmarks and the
ANSSI Linux configuration guide; it is aligned with the audit checks.

### The baseline

| Key | Value | Why | Side effects |
|---|---|---|---|
| `kernel.randomize_va_space` | 2 | Full ASLR: stack, mmap, VDSO and heap (brk) randomized | None in practice; the default on all major distributions |
| `kernel.kptr_restrict` | 2 | Kernel pointers printed with `%pK` are replaced by zeros for everyone, even with `CAP_SYSLOG`; defeats KASLR leaks through `/proc/kallsyms` and friends | `perf` and some tracing tools lose symbol addresses; use 1 on development machines |
| `kernel.dmesg_restrict` | 1 | Reading the kernel log needs `CAP_SYSLOG` | Users must run `sudo dmesg` (or use `journalctl -k` with suitable group membership) |
| `kernel.unprivileged_bpf_disabled` | 1 | Unprivileged users cannot call `bpf()`; removes a large, historically bug-prone attack surface | Value 1 cannot be changed back until reboot; value 2 also disables it but lets root re-enable it. Many distributions now default to 2, which the audit also accepts |
| `net.core.bpf_jit_harden` | 2 | Constant blinding in the BPF JIT for all users, against JIT spraying | Small JIT performance cost; 1 hardens only unprivileged programs |
| `kernel.yama.ptrace_scope` | 1 | A process may only ptrace its descendants (or processes that allowed it with `PR_SET_PTRACER`) | `gdb -p PID` and `strace -p PID` on non-children need root or `CAP_SYS_PTRACE`; 2 restricts ptrace to admins, 3 disables it until reboot |
| `kernel.perf_event_paranoid` | 3 | Disallows unprivileged `perf_event_open` | Value 3 is a Debian/Android patch; upstream kernels document values up to 2 and treat higher values like 2 (verify your kernel) |
| `kernel.sysrq` | 0 | Disables the magic SysRq key | Loses emergency sync/remount/reboot; 176 (sync, remount read-only, reboot) is a common compromise and is accepted by the audit |
| `fs.protected_symlinks` | 1 | Symlinks in sticky world-writable directories are followed only if owned by the follower or the directory owner | Blocks classic `/tmp` symlink races; no legitimate impact |
| `fs.protected_hardlinks` | 1 | Users cannot hard-link files they do not own or cannot read/write | Blocks hard-link based privilege escalation |
| `fs.protected_fifos` | 2 | Restricts `O_CREAT` opens of FIFOs not owned by the user in sticky world- and group-writable directories | Rare breakage of software sharing FIFOs in `/tmp` |
| `fs.protected_regular` | 2 | Same restriction for regular files | Rare breakage of software sharing files in `/tmp` |
| `fs.suid_dumpable` | 0 | No core dumps of setuid or otherwise privileged processes | Debugging privileged crashes needs an explicit change |
| `dev.tty.ldisc_autoload` | 0 | Only `CAP_SYS_MODULE` can trigger automatic loading of TTY line discipline modules; past exploits loaded obscure line disciplines on purpose | Serial tools that rely on autoloading (for example `slcan`) need the module loaded at boot |
| `net.ipv4.tcp_syncookies` | 1 | SYN flood resistance | None |
| `net.ipv4.conf.{all,default}.rp_filter` | 1 | Strict reverse-path filtering drops spoofed source addresses | Breaks asymmetric routing and multi-homed setups; the `router` option sets 2 (loose) |
| `net.ipv4.conf.{all,default}.accept_redirects`, `net.ipv6.conf.all.accept_redirects` | 0 | Ignore ICMP redirects that could reroute traffic | None on end hosts |
| `net.ipv4.conf.all.send_redirects` | 0 | A non-router must not send redirects | Must stay enabled on real routers |
| `net.ipv4.conf.all.accept_source_route`, `net.ipv6.conf.all.accept_source_route` | 0 | Refuse source-routed packets | None |
| `net.ipv4.conf.all.log_martians` | 1 | Log packets with impossible source addresses | Log volume on noisy networks |

> **Note.** For `rp_filter`, the kernel applies the *maximum* of the `all`
> value and the per-interface value. Setting `all` to 1 therefore enforces
> strict mode on every interface, regardless of the per-interface setting.

Why these settings matter in a book about hardware keys: the key protects
secrets only while the kernel enforces process isolation. `ptrace_scope`
prevents same-UID malware from attaching to `gpg-agent`, `ssh-agent` or a
browser and reading decrypted session material or driving them directly.
`kptr_restrict`, `dmesg_restrict`, the BPF settings and `ldisc_autoload`
reduce the kernel attack surface that local privilege escalation exploits
use. `suid_dumpable` keeps privileged memory (which may contain PAM
conversation data) out of core files.

### Opt-in settings

Some settings break common workloads, so the usage only applies them when the
operator selects them explicitly:

| Key | Value | Effect | Caveat |
|---|---|---|---|
| `kernel.kexec_load_disabled` | 1 | Disables `kexec_load` and `kexec_file_load` until reboot | One-way switch. Breaks kdump if the crash kernel has not been loaded before the setting is applied, and live kernel switching. With lockdown active, kexec is already limited to signed images |
| `kernel.unprivileged_userns_clone` | 0 | Forbids unprivileged user namespaces | Debian/Ubuntu-specific patch, absent from upstream kernels. Breaks rootless containers (Podman, Docker rootless), Flatpak and browser sandboxes that use user namespaces |
| `user.max_user_namespaces` | 0 | Upstream way to forbid creating user namespaces | Same breakage, for every user including root-launched sandboxes |
| `kernel.modules_disabled` | 1 | No module can be loaded or unloaded until reboot | One-way. Plugging a device whose driver is not loaded yet fails, including a security key whose HID or CCID driver is a module |

User namespaces deserve a nuanced decision. They expose kernel code paths
(network stack, file systems) to unprivileged users, and many local
privilege escalations of the last decade needed them. They are also the basis
of rootless containers and of browser sandboxes, which *reduce* risk. Ubuntu
takes a middle road with an AppArmor restriction on unprivileged user
namespaces (`kernel.apparmor_restrict_unprivileged_userns`), where only
profiled applications may create them. Choose per host role: disable on
servers that run no containers, keep on developer workstations.

### Applying and verifying

```bash
sudo sysctl --system                          # reload every sysctl.d file
sysctl kernel.yama.ptrace_scope kernel.kptr_restrict
systemd-analyze cat-config sysctl.d | less    # which file sets what, in order
```

Files in `/etc/sysctl.d/` are applied in lexical order across
`/usr/lib/sysctl.d`, `/run/sysctl.d` and `/etc/sysctl.d`, and a later file
overrides an earlier one. The `90-` prefix places the baseline after most
distribution defaults. Some keys only exist when the corresponding feature is
built in (Yama, BPF); the audit marks missing keys as not applicable instead of
failing them.

## Layer 4: USB device authorization with USBGuard

USB is the physical attack surface of a workstation: a "BadUSB" device that
enumerates as a keyboard can type commands into an unlocked session, a
network adapter can redirect traffic, a mass-storage device can deliver
malware. USBGuard implements an allow-list on top of the kernel's USB
authorization interface (`/sys/bus/usb/devices/*/authorized`): devices that
do not match a rule are left unauthorized and their drivers never bind.

### Policy generation

The `usbguard` usage builds the policy from the devices that are present:

```bash
sudo sh -c 'usbguard generate-policy > /etc/usbguard/rules.conf'
sudo chmod 600 /etc/usbguard/rules.conf
```

It then appends a managed block to `/etc/usbguard/usbguard-daemon.conf` and
enables the service:

```ini
# managed block in /etc/usbguard/usbguard-daemon.conf
ImplicitPolicyTarget=block
PresentDevicePolicy=apply-policy
IPCAllowedUsers=root alice
```

| Setting | Values offered | Meaning |
|---|---|---|
| `ImplicitPolicyTarget` | `block` (default), `reject` | What happens to a device that matches no rule. `block` leaves it unauthorized; `reject` also removes it from the system |
| `PresentDevicePolicy` | `apply-policy` (default), `allow`, `keep` | How to treat devices already connected when the daemon starts |
| `IPCAllowedUsers` | `root` plus the invoking user | Who may list and allow devices through the IPC interface |

A generated rule looks like this (shortened):

```text
allow id 1050:0407 serial "" name "YubiKey OTP+FIDO+CCID" hash "..." parent-hash "..." with-interface { 03:01:01 03:00:00 0b:00:00 } with-connect-type "hotplug"
```

### Why allow-list the security key itself

It may seem odd to treat the security key like any other device, but the rule
has a purpose: the key is the one device you *expect* to be plugged and
unplugged constantly, so it must be allowed explicitly, with its exact
interface set. The `with-interface` clause also means that a device that
claims the YubiKey's vendor and product IDs but exposes, say, a mass-storage
interface does not match. Allow-listing does not authenticate the device,
though: USB descriptors, including vendor ID, product ID and serial string,
can be cloned by a programmable microcontroller. USBGuard raises the cost of
an attack; it does not replace physical control of ports.

### Avoiding lock-outs

USBGuard blocks every input device that is not in the policy. The usage warns
before applying:

* Plug the keyboard, mouse, docking station, **and the backup security key**
  before generating the policy. Anything absent is blocked afterwards.
* Docking stations and hubs re-enumerate differently on each port; test every
  port you use.
* Changing the applications enabled on a YubiKey changes its product ID and
  interface list: regenerate the policy afterwards.
* The distribution's `usbguard-daemon.conf` may already define the same keys.
  The managed block is appended; remove duplicate distribution defaults so
  that the intended values apply.
* Keep a way to recover: an SSH session, or a laptop's internal keyboard
  (internal devices are usually on a different connect type, but verify).

To allow a new device later:

```bash
usbguard list-devices -b          # blocked devices with their IDs
sudo usbguard allow-device -p 12  # -p makes the decision permanent (writes a rule)
```

## Layer 5: an audit trail of authentication configuration

If an attacker gains root briefly, the cheapest persistence is to weaken
authentication: add `nullok`, insert `pam_permit.so`, add a key to
`authorized_keys`, relax sudoers, or delete the USBGuard policy. The
`audit-rules` usage writes `/etc/audit/rules.d/50-yubikey-linux.rules` and
loads it with `augenrules --load`:

```text
## Managed by yubikey-linux: changes to authentication configuration
-w /etc/pam.d/ -p wa -k ykl_pam
-w /etc/Yubico/ -p wa -k ykl_u2f_keys
-w /etc/sudoers -p wa -k ykl_sudoers
-w /etc/sudoers.d/ -p wa -k ykl_sudoers
-w /etc/ssh/sshd_config -p wa -k ykl_sshd
-w /etc/ssh/sshd_config.d/ -p wa -k ykl_sshd
-w /etc/udev/rules.d/ -p wa -k ykl_udev
-w /etc/usbguard/ -p wa -k ykl_usbguard
-w /etc/crypttab -p wa -k ykl_crypttab
-w /etc/pkcs11/ -p wa -k ykl_pkcs11
-a always,exit -F path=/usr/bin/pamu2fcfg -F perm=x -k ykl_enroll
-a always,exit -F path=/usr/bin/ykman -F perm=x -k ykl_ykman
```

* `-w PATH -p wa` records writes and attribute changes; on a directory the
  watch covers the files below it.
* The two `-a always,exit` rules record every execution of the enrollment
  and management tools, which makes unexpected key enrollment visible.
* Review with `sudo ausearch -k ykl_pam -i` and summarize with
  `sudo aureport -k`.
* Ship the audit log off the host (audisp plugin, syslog forwarding, or a log
  agent). A local log is only evidence until the attacker who just became
  root deletes it.
* To prevent rule changes until reboot, a final `-e 2` makes the audit
  configuration immutable; this also prevents legitimate updates without a
  reboot, so decide per host.

Per-user enrollment files (`~/.config/Yubico/u2f_keys`, `~/.ssh/authorized_keys`)
are not watched by these rules. Add watches for the accounts that matter, or
prefer a central mapping file under `/etc/Yubico/` (Chapter 16).

## Layer 6: platform integrity

Software controls assume the kernel that enforces them is the one you
installed. Platform integrity provides that assumption:

* **UEFI Secure Boot** verifies the boot loader and kernel signatures. Custom
  kernel modules (DKMS) need a Machine Owner Key enrolled with `mokutil`; the
  configurator's `secureboot` usage prepares a MOK.
* **Kernel lockdown** prevents even root from modifying the running kernel:
  no unsigned modules, no writes to `/dev/mem` or `/dev/kmem`, no unsigned
  kexec, and in `confidentiality` mode no reading of kernel memory through
  interfaces such as `/proc/kcore` or some tracing features. Many
  distributions enable `integrity` mode automatically when Secure Boot is on;
  otherwise boot with `lockdown=integrity`. Read the active mode in
  `/sys/kernel/security/lockdown` (the bracketed word). Lockdown is what makes
  "root" different from "kernel": without it, root can load a module that
  disables every other control in this chapter.
* **Disk encryption** (LUKS2, Chapter 19) protects data at rest and, with a
  FIDO2 or PKCS#11 token, binds unlocking to the hardware key.
* **TPM 2.0** (Chapter 22) measures the boot chain and can seal the disk key
  to it, so that a modified boot loader or kernel command line cannot unlock
  the disk silently. Combining TPM measurement with a FIDO2 token or a PIN
  gives both platform and user binding.

## Layer 7: mandatory access control, firewall and updates

**Mandatory access control.** SELinux (Fedora, RHEL and derivatives) or
AppArmor (Debian, Ubuntu, SUSE) confines services so that a compromised
daemon cannot read `/etc/shadow`, user keys or agent sockets. Keep SELinux in
`enforcing` mode (`getenforce`) and AppArmor enabled (`aa-status`). Middleware
used with hardware keys interacts with MAC: `pcscd` must be reachable by the
processes that use the card, and confined services that call PKCS#11 modules
(OpenVPN, strongSwan) may need policy adjustments. Diagnose with `ausearch -m
avc` (SELinux) or `journalctl -k | grep apparmor` before switching anything to
permissive.

**Firewall.** A host firewall (firewalld, ufw or a native nftables ruleset)
enforces "deny inbound by default". On a workstation, nothing should listen on
external interfaces except what you need; on a server, restrict SSH to
management networks or a VPN. The configurator's local API listens only on
`127.0.0.1`.

**Updates.** Hardware keys do not protect against unpatched kernels and
libraries. Enable automatic security updates (`unattended-upgrades` on
Debian/Ubuntu, `dnf-automatic` timers on Fedora/RHEL), and reboot when the
system reports that a reboot is required: a patched kernel on disk does not
protect a running unpatched kernel.

**Key firmware.** Security key firmware usually cannot be updated. When an
advisory affects a model (for example the ECDSA side channel described in
Chapter 4), the remedy is to replace the key or to stop using the affected
algorithm. The dashboard reports known advisories for probed YubiKeys.

## Time synchronization

Several mechanisms in this book depend on the host clock:

* **TOTP** (Chapter 15) derives codes from 30-second time steps. The YubiKey
  OATH application has no clock: the host sends the time, so a skewed host
  clock produces wrong codes directly.
* **X.509 and SSH certificates** carry validity periods (`notBefore`,
  `notAfter`, `ssh-keygen -V`). A clock in the future accepts expired
  certificates; a clock in the past rejects new ones.
* **OCSP responses, CRLs, Kerberos tickets** and TLS session tickets all
  have time windows.

Enable `systemd-timesyncd` or `chrony`, and check `timedatectl show -p
NTPSynchronized --value`. On servers, use authenticated time (NTS with
chrony) where the infrastructure supports it, because a network attacker who
controls time can replay expired certificates.

## Reducing the attack surface of the key itself

A YubiKey 5 exposes up to seven applications over USB: OTP, U2F, FIDO2, OATH,
PIV, OpenPGP, and on some models YubiHSM Auth. Each enabled application is
code reachable from the host. Disable what you do not use:

```bash
ykman info                                   # enabled applications per transport
ykman config usb --force --disable OTP       # no more accidental "cccccc..." typing
ykman config usb --force --enable OTP        # undo
ykman config nfc --disable-all               # if you never use NFC
```

The `device-hardening` usage applies one `ykman config usb --force --disable
APP` per selected application, each with its undo command, and refuses a
selection that would disable every application over USB. OTP is the usual
candidate: its keyboard interface types a one-time password whenever the
contact is brushed, which leaks OTPs into chat windows and makes the device
enumerate as a keyboard (one more interface for USBGuard to allow). The key
re-enumerates after each change, so regenerate the lock-on-removal rule and the
USBGuard policy afterwards.

## Putting the layers in order

A safe sequence for an existing machine:

1. Enroll two keys (FIDO2 PIN set on both); verify with `pamtester`
   (Chapter 16).
2. Disable unused key applications (`device-hardening`).
3. Require the key on `sudo`, then `su`, polkit and the display manager
   (`pam`); remove `nullok`; enable faillock.
4. Apply `sudo-hardening`, `lock-on-removal`.
5. Deploy `sk-` SSH keys, then `sshd-hardening` (keep a session open).
6. Apply `sysctl-hardening` (baseline only), then `audit-rules`.
7. With every device plugged, apply `usbguard`.
8. Check Secure Boot, lockdown, disk encryption, MAC, firewall, updates and
   time synchronization.
9. Run the audit and keep the JSON output as a baseline.

## A security posture dashboard

The configurator turns the controls of this chapter into a set of read-only
checks. `yubikey-linux audit` prints a global score, a per-domain table and
the failed checks with their remediation; `yubikey-linux --json audit`
returns the same data as JSON for monitoring. `--domain D` (repeatable)
restricts the run, `--failed` shows only failed and warned checks. The
command exits with status 0 when the score is at least 60 and 1 otherwise,
which makes it usable as a gate in configuration-management runs.

![Audit scoring model](diagrams/23-audit-scoring.svg)

### Model

Each check has an identifier, a domain, a severity, a remediation text and
optionally the identifier of the usage that fixes it. Running a check yields
a status:

| Status | Meaning | Counted in the score |
|---|---|---|
| `pass` | The control is in place | Full weight earned |
| `warn` | Partially in place, or a weaker but acceptable setting | Half the weight earned |
| `fail` | The control is missing or misconfigured | Weight counted, nothing earned |
| `n/a` | Not applicable on this host (service not installed, feature not built) | Excluded |
| `error` | The check itself could not run | Excluded |

An exception inside a check becomes an `error` finding; one broken check never
breaks the dashboard. Checks only read the system: files, `/proc/sys`,
`/sys`, and the output of commands such as `systemctl is-active`, `sshd`
configuration files, `lsblk -J`, `mokutil --sb-state` and `timedatectl`. Some
inputs (`/etc/sudoers`) are readable only by root; run the audit as root for
complete results, otherwise those checks report `n/a` with the reason.

### Scoring

Severities carry weights: low 1, medium 2, high 4, critical 8. For a set of
findings, ignoring `n/a` and `error`:

```text
score = round(100 * sum(earned) / sum(weight))
earned = weight for pass, weight / 2 for warn, 0 for fail
```

The same formula produces the global score (all findings) and each domain
score (findings of that domain); a domain with no applicable finding has no
score. Grades are assigned from the global score:

| Grade | Score |
|---|---|
| A | 90 or more |
| B | 75 to 89 |
| C | 60 to 74 |
| D | 40 to 59 |
| F | below 40 |

Worked example for one domain: a high check passes (4 of 4), a medium check
warns (1 of 2), a low check fails (0 of 1) and a medium check is not
applicable. The score is 100 times 5 divided by 7, rounded: 71, a C.

Weighting by severity means that fixing one high-severity failure (for
example `PasswordAuthentication yes`) moves the score as much as four
low-severity ones. The failed list is sorted the same way: critical first,
then high, medium and low, and within a severity, failures before warnings.
The terminal output prints the top eight with a hint such as
`-> yubikey-linux wizard sshd-hardening`.

The domains are:

| Domain id | Title |
|---|---|
| `keys` | Hardware keys |
| `authentication` | Authentication (PAM, sudo, session) |
| `remote` | Remote access (SSH) |
| `platform` | Platform integrity (Secure Boot, TPM, disk) |
| `kernel` | Kernel hardening |
| `control` | Access control, audit and devices |
| `maintenance` | Updates and maintenance |

### Check catalogue

The table lists the 54 built-in checks returned by `default_checks()`, in
dashboard order. "Usage" is the configurator usage proposed as remediation; a
dash means the fix is manual (firmware setup, distribution tooling).

| Check id | Domain | Severity | What it verifies | Usage |
|---|---|---|---|---|
| `keys.present` | keys | low | A hardware security device is plugged (warns otherwise) | - |
| `keys.fido_pin` | keys | high | Every probed FIDO2 device has a PIN set | `fido2` |
| `keys.advisories` | keys | high | No known firmware advisory applies to a probed YubiKey | - |
| `keys.backup` | keys | medium | At least two credentials for the user in a `u2f_keys` file (warns with one) | `pam` |
| `keys.udev` | keys | medium | A udev rule tags security tokens with `uaccess` | - |
| `keys.otp_exposure` | keys | low | The OTP keyboard interface of YubiKeys is disabled (warns otherwise) | `device-hardening` |
| `keys.pcscd` | keys | low | `pcscd.socket` or `pcscd.service` is active | - |
| `auth.pam_sudo` | authentication | high | `/etc/pam.d/sudo` loads a key module (`pam_u2f`, `pam_yubico`, `pam_pkcs11`, `pam_sss`) | `pam` |
| `auth.pam_su` | authentication | medium | Same for `su` | `pam` |
| `auth.pam_login` | authentication | medium | Same for `gdm-password`, `lightdm`, `sddm` or `login` | `pam` |
| `auth.pam_polkit` | authentication | low | Same for `polkit-1` | `pam` |
| `auth.nullok` | authentication | high | `pam_unix.so` has no `nullok` in the common auth files | - |
| `auth.faillock` | authentication | medium | `pam_faillock` (or legacy `pam_tally2`) is configured (warns otherwise) | - |
| `auth.sudo_timeout` | authentication | medium | `timestamp_timeout` is 0 or 1 (warn up to 5 or unset, fail above or negative) | `sudo-hardening` |
| `auth.sudo_pty` | authentication | low | `Defaults use_pty` is set (warns otherwise) | `sudo-hardening` |
| `auth.lock_on_removal` | authentication | medium | A udev `remove` rule runs `loginctl lock-sessions` | `lock-on-removal` |
| `auth.hash` | authentication | low | `ENCRYPT_METHOD` is YESCRYPT or SHA512 in `/etc/login.defs` | - |
| `remote.sshd_password` | remote | high | Effective `PasswordAuthentication no` | `sshd-hardening` |
| `remote.sshd_root` | remote | high | Effective `PermitRootLogin` is `no` or `prohibit-password` | `sshd-hardening` |
| `remote.sshd_kbd` | remote | medium | Effective `KbdInteractiveAuthentication no` | `sshd-hardening` |
| `remote.sshd_verify` | remote | low | Effective `PubkeyAuthOptions verify-required` | `sshd-hardening` |
| `remote.user_hw_key` | remote | medium | The user's SSH public keys include an `sk-` or token-backed key (fails with software keys only) | `ssh` |
| `remote.forward_agent` | remote | low | `~/.ssh/config` does not set `ForwardAgent yes` under `Host *` | - |
| `remote.git_signing` | remote | low | `commit.gpgsign=true` globally (warns otherwise) | `git-signing` |
| `platform.secure_boot` | platform | high | UEFI boot with Secure Boot enabled (`mokutil --sb-state` or efivars) | `secureboot` |
| `platform.tpm` | platform | medium | A TPM 2.0 is present (warns for TPM 1.2) | - |
| `platform.disk_encryption` | platform | high | The root file system sits on a dm-crypt device | `luks` |
| `platform.lockdown` | platform | medium | Kernel lockdown is `integrity` or `confidentiality` (warns on `none`) | - |
| `sysctl.kernel.randomize_va_space` | kernel | high | ASLR = 2 | `sysctl-hardening` |
| `sysctl.kernel.kptr_restrict` | kernel | medium | At least 1 | `sysctl-hardening` |
| `sysctl.kernel.dmesg_restrict` | kernel | medium | Equal to 1 | `sysctl-hardening` |
| `sysctl.kernel.unprivileged_bpf_disabled` | kernel | high | At least 1 | `sysctl-hardening` |
| `sysctl.kernel.yama.ptrace_scope` | kernel | medium | At least 1 | `sysctl-hardening` |
| `sysctl.kernel.perf_event_paranoid` | kernel | low | At least 2 | `sysctl-hardening` |
| `sysctl.kernel.sysrq` | kernel | low | 0 or 176 | `sysctl-hardening` |
| `sysctl.fs.protected_symlinks` | kernel | medium | Equal to 1 | `sysctl-hardening` |
| `sysctl.fs.protected_hardlinks` | kernel | medium | Equal to 1 | `sysctl-hardening` |
| `sysctl.fs.protected_fifos` | kernel | low | At least 1 | `sysctl-hardening` |
| `sysctl.fs.protected_regular` | kernel | low | At least 1 | `sysctl-hardening` |
| `sysctl.fs.suid_dumpable` | kernel | medium | Equal to 0 | `sysctl-hardening` |
| `sysctl.dev.tty.ldisc_autoload` | kernel | low | Equal to 0 | `sysctl-hardening` |
| `sysctl.net.ipv4.tcp_syncookies` | kernel | medium | Equal to 1 | `sysctl-hardening` |
| `sysctl.net.ipv4.conf.all.rp_filter` | kernel | low | 1 or 2 | `sysctl-hardening` |
| `sysctl.net.ipv4.conf.all.accept_redirects` | kernel | low | Equal to 0 | `sysctl-hardening` |
| `sysctl.net.ipv4.conf.all.send_redirects` | kernel | low | Equal to 0 | `sysctl-hardening` |
| `sysctl.net.ipv4.conf.all.accept_source_route` | kernel | medium | Equal to 0 | `sysctl-hardening` |
| `control.mac` | control | high | SELinux enforcing or AppArmor enabled | - |
| `control.firewall` | control | high | firewalld, ufw or nftables is active | - |
| `control.auditd` | control | medium | The `auditd` service is active | `audit-rules` |
| `control.audit_rules` | control | low | A rule in `/etc/audit/rules.d/` watches `/etc/pam.d` (warns otherwise) | `audit-rules` |
| `control.usbguard` | control | medium | The `usbguard` service is active | `usbguard` |
| `maintenance.auto_updates` | maintenance | medium | unattended-upgrades enabled, or a `dnf-automatic` timer active | - |
| `maintenance.reboot` | maintenance | low | No `/var/run/reboot-required` flag (warns otherwise) | - |
| `maintenance.time_sync` | maintenance | medium | `timedatectl` reports `NTPSynchronized=yes` | - |

Some details of the evaluation logic are worth knowing when reading results:

* The sshd checks compute the **effective** value the way sshd does: they
  follow `Include` directives, keep the first value seen for each keyword and
  stop at the first `Match` block. A missing directive falls back to the
  OpenSSH default (`PasswordAuthentication yes`, for instance).
* The sysctl checks read `/proc/sys` directly, so they report the running
  value, not the configured one. A file in `/etc/sysctl.d/` that has not
  been loaded yet still fails.
* `keys.present` warns rather than fails without a key, and checks that need a
  probed device (`keys.fido_pin`, `keys.advisories`) become `n/a`, so an audit
  run without the key plugged still yields a meaningful score for the host.

### Mapping to published baselines

The checks are not a compliance tool, and no check claims conformance to a
specific clause. They map, in general terms, onto themes that recur in public
hardening guides such as the CIS Benchmarks for Linux distributions, the ANSSI
recommendations for configuring a GNU/Linux system, the DISA STIGs and the
Kernel Self-Protection Project recommended settings:

| Baseline theme | Dashboard checks |
|---|---|
| Strong and multi-factor authentication for privileged access | `auth.pam_*`, `auth.nullok`, `auth.faillock`, `keys.fido_pin`, `keys.backup` |
| Privilege escalation control and accountability | `auth.sudo_timeout`, `auth.sudo_pty`, `control.audit_rules`, `control.auditd` |
| Secure remote administration | `remote.sshd_*`, `remote.user_hw_key`, `remote.forward_agent` |
| Kernel attack-surface reduction and memory protections | `sysctl.kernel.*`, `sysctl.fs.*`, `sysctl.dev.*`, `platform.lockdown` |
| Network stack hardening | `sysctl.net.*`, `control.firewall` |
| Boot and storage integrity | `platform.secure_boot`, `platform.tpm`, `platform.disk_encryption` |
| Confinement | `control.mac` |
| Peripheral control | `control.usbguard`, `keys.otp_exposure`, `auth.lock_on_removal` |
| Patch management and time | `maintenance.*` |

Organizations bound to a specific benchmark should run the benchmark's own
tooling (for example OpenSCAP content for their distribution) and use the
dashboard for the hardware-key-specific controls that general benchmarks do
not cover: key enrollment, backup keys, PIN state, firmware advisories, OTP
exposure and lock on removal.

## Security considerations

* **Hardening is layered, not cumulative.** A perfect sysctl baseline does
  not compensate for `PasswordAuthentication yes`. Fix high-severity findings
  first; the score weighting reflects that.
* **Test every change in a second session.** PAM, sudo, sshd and USBGuard
  can each lock you out. Keep a root shell and a second key at hand.
* **Rerun the audit after updates.** Distribution upgrades replace PAM
  profiles, sshd drop-ins and sysctl defaults.
* **Watch what the score cannot see.** The dashboard does not inspect
  browser sessions, cloud consoles, password managers or backup systems, all
  of which may still accept passwords.

## Sources

1. Linux kernel documentation, "Documentation for /proc/sys/kernel/", kernel.org, https://docs.kernel.org/admin-guide/sysctl/kernel.html — consulted 2026-12-21.
2. Linux kernel documentation, "Documentation for /proc/sys/fs/", kernel.org, https://docs.kernel.org/admin-guide/sysctl/fs.html — consulted 2026-12-21.
3. Linux kernel documentation, "Documentation for /proc/sys/net/" and "IP Sysctl", kernel.org, https://docs.kernel.org/networking/ip-sysctl.html — consulted 2026-12-21.
4. Linux kernel documentation, "Yama", kernel.org, https://docs.kernel.org/admin-guide/LSM/Yama.html — consulted 2026-12-21.
5. Linux kernel man page, kernel_lockdown(7), man7.org, https://man7.org/linux/man-pages/man7/kernel_lockdown.7.html — consulted 2026-12-21.
6. Kernel Self-Protection Project, "Recommended Settings", https://kspp.github.io/Recommended_Settings — consulted 2026-12-21.
7. sudoers(5) manual, sudo project, https://www.sudo.ws/docs/man/sudoers.man/ — consulted 2026-12-21.
8. sshd_config(5) manual, OpenBSD/OpenSSH, https://man.openbsd.org/sshd_config — consulted 2026-12-21.
9. ssh-keygen(1) manual, OpenBSD/OpenSSH, https://man.openbsd.org/ssh-keygen — consulted 2026-12-21.
10. USBGuard documentation, "rules.conf" and "usbguard-daemon.conf", https://usbguard.github.io/documentation/ — consulted 2026-12-21.
11. udev(7) manual, systemd project, https://www.freedesktop.org/software/systemd/man/latest/udev.html — consulted 2026-12-21.
12. loginctl(1) manual, systemd project, https://www.freedesktop.org/software/systemd/man/latest/loginctl.html — consulted 2026-12-21.
13. auditctl(8) and audit.rules(7) manuals, Linux Audit project, https://man7.org/linux/man-pages/man8/auditctl.8.html — consulted 2026-12-21.
14. ykman CLI reference, Yubico, https://docs.yubico.com/software/yubikey/tools/ykman/ — consulted 2026-12-21.
15. ANSSI, "Recommandations de configuration d'un système GNU/Linux" (configuration recommendations for a GNU/Linux system), https://cyber.gouv.fr/publications/recommandations-de-securite-relatives-un-systeme-gnulinux — consulted 2026-12-21.
16. Center for Internet Security, "CIS Benchmarks" (Linux distributions), https://www.cisecurity.org/cis-benchmarks — consulted 2026-12-21.
17. sysctl.d(5) manual, systemd project, https://www.freedesktop.org/software/systemd/man/latest/sysctl.d.html — consulted 2026-12-21.
