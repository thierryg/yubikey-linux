# yubikey-linux — User Guide

This guide walks through the everyday tasks. Every command accepts
`--help`; `--json` gives machine-readable output; `--dry-run` shows the
commands instead of running them; `--lang CODE` changes the language for
one run (`yubikey-linux language fr` makes it permanent).

## 1. Install

```bash
sudo scripts/install.sh                 # interactive
sudo scripts/install.sh --yes --minimal # only what the tool itself needs
sudo scripts/install.sh --groups core,yubikey,openpgp,pam,ssh,git --autostart yes
```

The installer detects the distribution (Debian, Ubuntu, Mint, Fedora,
RHEL/Rocky/Alma — enabling EPEL and CRB —, Gentoo) and the desktop, installs
only the packages that are missing **and** available in your repositories,
installs the udev rules, the polkit policy and the desktop entries, enables
`pcscd`, then asks whether to start the tray icon at login and whether to
start it and open the configurator now. On GNOME it also installs the
AppIndicator extension, without which tray icons are hidden.

Everything it does is recorded in `/var/lib/yubikey-linux/install-manifest`;
`sudo /opt/yubikey-linux/uninstall.sh` undoes it. Options:
`--revert-config` (also undo the configurations you applied),
`--remove-packages` (packages the installer added), `--purge` (state and
settings).

## 2. First run: the self check

```bash
yubikey-linux doctor
```

It lists every dependency (present/missing, with the usages that need it),
whether the udev rules give your session access to the security devices,
and whether `pcscd` is running. Fix with `yubikey-linux deps install` and
`yubikey-linux udev install`. The GUI shows the same in **System check**.

## 3. Devices

```bash
yubikey-linux devices                # security devices with capabilities
yubikey-linux devices --all          # every USB device, lsusb style
yubikey-linux devices --watch        # live: + plugged / - removed
yubikey-linux device 1050:0407       # details: capabilities, keys, certificates, advisories
```

Each capability has a state: **available**, **unavailable** (the hardware
has it but it is disabled or not set up), **unsupported** (this model cannot
do it) or **requires firmware** (a newer firmware is needed — e.g. Ed25519
on YubiKey 5 below 5.2.3). Firmware security advisories (for example
EUCLEAK on YubiKey 5 below 5.7.0) are shown in red.

## 4. Security dashboard

```bash
yubikey-linux audit                  # score, grade, per-domain table, top recommendations
yubikey-linux audit --failed         # only what needs attention
yubikey-linux audit --domain remote --json
sudo yubikey-linux audit             # root can read /etc/sudoers, audit rules, etc.
```

Each failed check names the usage that fixes it:
`yubikey-linux wizard <usage>`. In the GUI, double-click a finding.

## 5. Configuring a usage

The safest path is the guided wizard (terminal) or the GUI:

```bash
yubikey-linux wizard                 # choose a usage, answer the questions
yubikey-linux wizard pam --advanced  # show every option
yubikey-linux-gui --advanced         # GUI: pick several usages, configured in a sensible order
```

The scriptable path is `usage`:

```bash
yubikey-linux usages                          # all usages and their state
yubikey-linux usage show ssh                  # options with help
yubikey-linux usage plan ssh -o server=admin@bastion.example.org
yubikey-linux usage apply ssh -o server=admin@bastion.example.org
yubikey-linux usage test ssh
yubikey-linux usage revert ssh
yubikey-linux journal                         # what was applied, when
```

Secrets (PINs, vault passwords) are asked with a hidden prompt. In
non-interactive runs they are read from `YKL_<OPTION>` environment variables
(for example `YKL_ADMIN_PIN`) — never pass them with `-o`.

## 6. Recipes

### Login and sudo with the key (PAM)

| You want | Options |
|---|---|
| Key **and** password (2FA), password alone still works if the key is lost | `-o mode=key_and_password -o fallback=yes` |
| Key **and** password, strictly | `-o mode=key_and_password -o fallback=no` |
| Key **instead of** the password, password if the key is absent | `-o mode=key_only -o fallback=yes` |
| Key only, no password at all | `-o mode=key_only -o fallback=no` |

Choose the services with `-o services=sudo,su,polkit-1,gdm-password` (the
display-manager and screen-locker services present on your system are
listed by `usage show pam`). The key is enrolled into
`/etc/Yubico/u2f_keys` (or `~/.config/Yubico/u2f_keys` with
`-o authfile_scope=user`); plug the second key and run the plan again to
enroll a backup.

> **Warning.** Keep a root shell open (`sudo -i` in another terminal) until
> `yubikey-linux usage test pam` succeeds. Strict modes are refused while no
> key is enrolled for the user (override with `-o force=yes` only if you
> know why).

Related hardening: `sudo-hardening` (ask for the key at every elevation),
`lock-on-removal` (lock the session when the key is unplugged).

### SSH key on the key

```bash
yubikey-linux usage apply ssh -o mode=fido -o server=me@host.example.org      # ed25519-sk, resident, PIN + touch
yubikey-linux usage apply ssh -o mode=gpg-agent                               # OpenPGP authentication subkey
yubikey-linux usage apply ssh -o mode=pkcs11 -o server=me@host.example.org    # PIV slot 9a
```

The public key is deployed with `ssh-copy-id` and a `Host` block is added to
`~/.ssh/config`. On the server, `sshd-hardening` disables passwords and can
require FIDO keys with user verification.

### Sign Git commits

```bash
yubikey-linux usage apply git-signing                 # GPG key on the card, all repositories
yubikey-linux usage apply git-signing -o method=ssh   # SSH signing with the sk key
```

### OpenPGP card

```bash
yubikey-linux wizard openpgp      # KDF, RSA-4096 or Curve25519, keys generated on the card, touch policy
```

The card must be empty (or `-o force=yes` to replace its keys — this
destroys them). The public key is exported to `~/openpgp-public.asc`.

### Disk unlock (LUKS2)

```bash
sudo yubikey-linux usage apply luks -o device=/dev/nvme0n1p3
```

Adds a FIDO2 token slot with `systemd-cryptenroll`; your passphrase slot is
kept. Requires systemd 248 or later and a LUKS2 volume.

### Browsers, Secure Boot, VPN, DevSecOps

| Usage | What it does |
|---|---|
| `browser` | loads the PKCS#11 module in Firefox (every profile, snap and flatpak too) and Chrome, for client certificates; checks WebAuthn access |
| `secureboot` | Secure Boot signing key in PIV slot 9c, certificate exported as DER and enrolled with `mokutil` (confirm at the next boot) |
| `eap-tls`, `openvpn` | 802.1X / OpenVPN authentication with the certificate on the key |
| `wireguard` | private key generated in memory and stored only encrypted to the card; `~/.local/bin/yubikey-linux-wg up wg0` decrypts it (PIN/touch) and loads it |
| `ansible-vault` | vault password encrypted to the card; `ansible-playbook` asks the card through a vault client script |
| `password-store`, `sops` | pass and SOPS keyed to the card's fingerprint |
| `package-signing`, `cosign` | sign RPM/Debian packages and container images with the key |
| `sysctl-hardening`, `usbguard`, `audit-rules`, `device-hardening` | system hardening reported by the dashboard |

## 7. Tray icon

`yubikey-linux-tray` shows a notification when a key is plugged or removed
and offers: open the configurator, **advanced guided setup**, security
dashboard, device list, refresh, system check. Enable it at login with
`yubikey-linux autostart enable` (or in the GUI settings).

## 8. When something goes wrong

| Symptom | Fix |
|---|---|
| `doctor`: udev rules missing, key not accessible | `yubikey-linux udev install`, then unplug/replug |
| Smart-card functions unavailable | `sudo systemctl enable --now pcscd.socket`; if GnuPG and pcscd fight over the card, `usage apply openpgp -o scdaemon=pcsc-shared` |
| Locked out of sudo after a PAM change | from the root shell you kept open: `yubikey-linux usage revert pam`; otherwise boot a rescue system and remove the `# BEGIN yubikey-linux:` block from `/etc/pam.d/<service>` |
| A transaction failed | it was rolled back automatically; rerun with `-vv` and read `~/.local/state/yubikey-linux/yubikey-linux.log` (secrets are redacted) |
| No tray icon on GNOME | enable the "AppIndicator and KStatusNotifierItem Support" extension |

Exit codes: 0 success, 1 error, 2 invalid input, 3 missing dependency,
4 command failure, 5 permission denied, 6 device error, 7 unsupported,
8 configuration error, 9 transaction rolled back, 10 refused by a safety
guard, 130 interrupted.
