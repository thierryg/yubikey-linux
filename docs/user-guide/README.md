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
and whether `pcscd` is running. Fix with `yubikey-linux deps install` (base
packages; add `--usage ID` for the tools of one usage) and
`yubikey-linux udev install`. The GUI shows the same in **System readiness**,
with a **Fix** button per problem.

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
`yubikey-linux wizard <usage>`. In the GUI (**Security check**), select a
finding and click **Fix...**.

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

## 7. Graphical configurator

```bash
yubikey-linux-gui                    # opens on the Overview
yubikey-linux-gui --page add-key     # open a given page directly
yubikey-linux-gui --lang fr          # force a language
```

`--page` accepts `overview`, `add-key`, `add-usage`, `installed`, `keys`,
`audit`, `system`, `history`, `settings`, `help` and `new-device`. The names
of earlier versions still work: `dashboard` (overview), `devices` (keys),
`usages` (add-usage), `health` (system) and `journal` (history).

### Layout

* **Sidebar** on the left: one entry per page, with a short subtitle;
  `Alt+1` to `Alt+9` jump to the first nine pages.
* **Page header**: the title, the purpose of the page and a numbered
  **What you can do here** guide.
* **Contextual help panel** on the right: *what is this, why it matters,
  how to proceed, risks*, plus links to this guide, the architecture
  document and the reference handbook. It follows the current page and
  wizard step. Toggle it with **Help** in the toolbar, the **?** button of a
  wizard, or **F1**.
* **Status bar**: number of keys, configured usages, score and system
  readiness. **F5** (or **Refresh**) probes the devices and runs the checks
  again.
* Every button and field has a tooltip. States are always written as text
  with a symbol (✔ ⚠ ✖ ↑), never as a color alone, and the colors follow
  the light or dark desktop theme.

### Overview

What is installed at a glance: the detected keys with their capability
badges, the configured usages (from the journal), the readiness of the
system, the security score with the three most important actions, and four
entry points: add a key, add a usage, run the security check, fix the
system problems. Empty states explain what to do when no key is plugged or
nothing is configured yet.

<img src="images/gui-overview.png" alt="Overview" width="800">

### Add a key (wizard)

1. **Plug in**: the key is detected automatically (with troubleshooting
   tips while nothing is found).
2. **Identify**: vendor, model, serial, firmware, USB interfaces and the
   capability badges, with a legend of the four states. A key that is not
   recognized exactly offers **Not recognized? Add support...**.
3. **System support**: the tools, udev rules and `pcscd` this key needs,
   each with a **Fix** button (runs in a terminal and asks for your
   password).
4. **Suggested usages**: the usages this key makes possible, none
   preselected; **Configure selected** opens one usage wizard after
   the other.

<img src="images/gui-add-key-2-identify.png" alt="Add a key, identification" width="800">

<img src="images/gui-add-key-3-support.png" alt="Add a key, system support" width="800">

The arduino-hsm prototype is recognized with its own entry and an
"uncertified DIY prototype" note:

<img src="images/gui-add-key-2-identify-arduino-hsm.png" alt="Add a key, arduino-hsm prototype" width="800">

### New device support (wizard)

For a key or HSM the configurator does not know: pick it in the list of
USB devices (unknown ones first), describe it (id, vendor, model, category,
optionally require the USB product name — recommended on shared test IDs
such as `1209:0001`), tick its protocols, then review the JSON definition and
the generated udev rule. **Save and detect again** writes
`~/.config/yubikey-linux/devices.d/<id>.json` and reloads the knowledge
base; **Export definition...** saves a copy to share upstream. A definition
with the id of a built-in entry replaces it; invalid files are listed in
**Settings** and ignored.

The generated udev rule is as narrow as possible: FIDO interfaces are already
covered by the generic security-token rule and smart cards by `pcscd`, so most
keys need no device rule at all; vendor-class HSMs get access to the USB device
only. When the picked device exposes a **keyboard or mouse** interface (HID boot
protocol), or no FIDO, smart-card or vendor interface at all, the review step
shows a red warning: raw access to such a device would let any program of the
session read what is typed on it. No access rule is generated for its HID
interfaces unless you tick the explicit confirmation.

<img src="images/gui-new-device-4-review.png" alt="New device support, review" width="800">

<img src="images/gui-new-device-keyboard-warning.png" alt="New device support, keyboard warning" width="800">

### Add a usage (catalogue)

Every usage grouped by topic (login and PAM, SSH, Git and code signing,
disk, browser and PKI, VPN, DevSecOps, hardening), with a search box and
an **Only usages possible now** filter. Each card shows the description,
the tools and key functions needed, one compatibility badge per detected
key, and its state (*ready*, *configured*, *missing tool*, *no compatible
key*). **Set up...** opens the usage wizard; **Advanced guided setup**
configures several usages in a sensible order.

<img src="images/gui-add-usage.png" alt="Add a usage" width="800">

### Usage wizard

1. **Introduction**: what the usage does, the prerequisites (distribution,
   tools, compatible key) with **Fix** buttons, and the main risk.
2. **Options**: one field per option with its help and default value;
   required fields are marked `*`, problems are shown in red under the
   field, PINs and passwords are typed in hidden fields and never stored.
3. **Review the changes**: how the plan will run, the files that will
   change (with a diff), the commands, the manual steps and the rollback
   guarantee. Nothing has changed yet.
4. **Apply**: user-level plans run directly; plans that need root or a PIN
   run in a terminal window that asks for your password there (the GUI
   itself never runs as root).
5. **Test & finish**: test results, what changed, the commands to test and
   revert later, and a link to the history.

<img src="images/gui-usage-pam-options.png" alt="Usage wizard, options" width="800">

<img src="images/gui-usage-pam-review.png" alt="Usage wizard, review" width="800">

<img src="images/gui-usage-5-finish.png" alt="Usage wizard, test and finish" width="800">

### Installed usages

One card per configured usage: date, number of change sets, the keys it
works with and the test command. **Test** runs its checks, **Details** lists
every file and command it changed, **Reconfigure...** opens the wizard
again and **Revert** (after a confirmation) restores the previous state in
a terminal.

<img src="images/gui-installed.png" alt="Installed usages" width="800">

### Keys, security check, system readiness, history

* **Keys**: every detected device (optionally all USB devices) with its
  details, capabilities, objects and advisories.
* **Security check**: the score and grade, the findings grouped by domain
  (failed first, **Only problems** filter), an explanation of the selected
  finding, **Fix...** to open the usage that solves it, and the score
  history ("48 -> 77 (+29) over 4 checks").
* **System readiness**: dependencies, udev rules and services, with the
  exact command behind each **Fix**.
* **History**: the journal in plain language, newest first; expand an entry
  to see its changes.

<img src="images/gui-audit.png" alt="Security check" width="800">

<img src="images/gui-system.png" alt="System readiness" width="800">

<img src="images/gui-history.png" alt="History" width="800">

### Settings and Help

**Settings** explains each option under its control (language, tray at
login, notifications, refresh interval, advanced options, local API port
and token — hidden unless you click **Reveal**) and lists the user device
definitions with their errors. **Help** has a getting-started guide, a
glossary (FIDO2, PIV, OpenPGP card, PKCS#11, udev, pcscd...) and a FAQ.

<img src="images/gui-settings.png" alt="Settings" width="800">

<img src="images/gui-help.png" alt="Help" width="800">

The screenshots are produced with demo data by
`QT_QPA_PLATFORM=offscreen python3 -B scripts/gui-screenshots.py [LANG] [OUTDIR]`
(nothing on the host is changed).

## 8. Tray icon

`yubikey-linux-tray` shows a notification when a key is plugged or removed
and offers: **Overview**, **Add a key**, **Add a usage**, **Installed
usages**, **Security check**, the list of plugged devices (opens **Keys**),
**System readiness**, **Advanced guided setup**, refresh and quit. Enable it
at login with `yubikey-linux autostart enable` (or in the GUI settings).

## 9. When something goes wrong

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
