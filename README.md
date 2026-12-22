# yubikey-linux

Configurator for **hardware security keys, smart cards, TPM 2.0 and HSMs on
GNU/Linux**: YubiKey, Nitrokey, SoloKeys, Google Titan, OnlyKey, Feitian,
SmartCard-HSM, YubiHSM 2, OpenPGP cards, PIV tokens and more.

It detects the plugged devices (lsusb-like, live refresh), tells which
functions each one offers — **available**, **unavailable**, **unsupported** or
**requires a newer firmware** — and configures the usages a Linux engineer
needs, with a preview of every change, a journal and a one-command rollback.

| Front end | Command |
|---|---|
| CLI | `yubikey-linux` |
| GUI (Qt) | `yubikey-linux-gui` — guided pages and wizards (`--page add-key`, `--advanced` for the guided expert mode) |
| Tray icon | `yubikey-linux-tray` (device notifications, shortcut to the advanced guided setup) |
| Local API | `yubikey-linux api serve` — JSON on 127.0.0.1, see [docs/api](docs/api/README.md) |

Languages: English (default), French, German, Dutch, Spanish, Portuguese,
Indonesian, Traditional Chinese, Japanese, Russian, Korean.
Distributions: Debian, Ubuntu, Linux Mint, Fedora, RHEL / Rocky / AlmaLinux, Gentoo.

## Usages

| Group | Usages |
|---|---|
| Authentication | PAM with the key only, key + password, password fallback or none (sudo, su, login, GDM/SDDM/LightDM, polkit, screen lockers) · sudo hardening · lock the session when the key is removed · FIDO2 PIN · HMAC challenge-response · static password · TOTP/HOTP |
| Remote access | SSH key on the device (FIDO `ed25519-sk`, OpenPGP via gpg-agent, PIV via PKCS#11) deployed to a server · sshd hardening · SSH certificate authority in PIV |
| Code & PKI | Git commit/tag signing (GPG or SSH) · OpenPGP card provisioning (RSA-4096 / Curve25519, KDF, touch policy) · PIV certificates and CSRs · PKCS#11 for every application (p11-kit, OpenSSL 3) · Firefox and Chrome (client certificates, WebAuthn) · UEFI Secure Boot key (MOK, DER) |
| Data & network | LUKS2 unlock with FIDO2 · 802.1X EAP-TLS · OpenVPN · WireGuard (private key encrypted to the card) |
| DevSecOps | Ansible Vault · pass · SOPS (GitOps, Kubernetes) · RPM/Debian package signing · cosign container signing |
| Hardening | Disable unused key applications · kernel sysctl baseline · USBGuard allow-list · auditd rules |

`yubikey-linux audit` (and the GUI dashboard) scores the security posture of
the machine across 7 domains — hardware keys, authentication, remote access,
platform integrity, kernel, access control, maintenance — and links each
failed check to the usage that fixes it.

## Screenshots

The graphical configurator guides every task step by step; each screen has a
"What you can do here" guide and a contextual help panel (**?** or **F1**).
The images below come from `scripts/gui-screenshots.py` with its built-in
demo data set (a YubiKey 5 NFC, the arduino-hsm prototype and an unknown FIDO
token; three configured usages). The full walkthrough is in the
[user guide](docs/user-guide/README.md#7-graphical-configurator).

**Overview** — detected keys and their capabilities, configured usages,
security score with the top actions, and one-click entry points.

<img src="docs/user-guide/images/gui-overview.png" alt="Overview page" width="800">

**Add a security key** — plug, identify, check system support, then pick the
suggested usages.

<img src="docs/user-guide/images/gui-add-key-2-identify.png" alt="Add a key wizard, identification step" width="800">

**Add a usage** — catalogue grouped by topic with search, requirements and
per-key compatibility badges.

<img src="docs/user-guide/images/gui-add-usage.png" alt="Usage catalogue" width="800">

**Usage wizard** — options with inline help and validation (secrets in hidden
fields), then the exact review of every file and command before anything
changes.

<img src="docs/user-guide/images/gui-usage-pam-options.png" alt="Usage wizard, options step" width="800">

<img src="docs/user-guide/images/gui-usage-pam-review.png" alt="Usage wizard, review step" width="800">

**Installed usages** — what is configured on this computer, with Test, Details
and Revert.

<img src="docs/user-guide/images/gui-installed.png" alt="Installed usages" width="800">

**Security check** — findings grouped by domain, failed-only filter, score
history and a guided Fix; the contextual help panel is open on the right.

<img src="docs/user-guide/images/gui-audit.png" alt="Security check with the help panel" width="800">

## Quick start

```bash
git clone <this repository> && cd yubikey-linux
sudo scripts/install.sh            # core and GUI only, nothing else is enabled
sudo scripts/install.sh --groups core,gui,yubikey,openpgp,smartcard   # opt in to more (or --groups all)
yubikey-linux doctor               # dependencies, udev rules, pcscd
yubikey-linux devices              # what is plugged and what it can do
yubikey-linux audit                # security dashboard
yubikey-linux wizard               # guided configuration in the terminal
yubikey-linux usage plan pam -o mode=key_and_password -o fallback=yes   # preview
yubikey-linux usage apply pam -o mode=key_and_password -o fallback=yes
yubikey-linux usage test pam
yubikey-linux usage revert pam     # undo
sudo /opt/yubikey-linux/uninstall.sh   # remove everything the installer did
```

Run from the source tree without installing: `make run ARGS="devices"`.

> **Warning.** Changing PAM or sshd can lock you out. Keep a root shell open
> until `yubikey-linux usage test pam` succeeds, enroll a backup key, and read
> the plan before applying it. Strict policies are refused while no
> credential is enrolled.

### Example installation (Ubuntu 22.04, GNOME)

A real run of `sudo ./scripts/install.sh` (user name replaced by `alice`):

```text
$ sudo ./scripts/install.sh
==> yubikey-linux installer
    distribution : Ubuntu 22.04.5 LTS (family: debian, version 22.04)
    desktop      : ubuntu:GNOME (x11), user alice
==> Installing the application in /opt/yubikey-linux
    application installed
==> Installing dependencies for Ubuntu 22.04.5 LTS (debian)
W: ... GPG error: http://dl.google.com/linux/earth/deb stable InRelease ... NO_PUBKEY ...   (1)
yubikey-linux: not available in the configured repositories: sops                     (2)
yubikey-linux: not available in the configured repositories: cosign
    all selected dependencies are already installed
==> Installing udev rules, polkit policy, desktop entries and icon
    system files installed
==> Enabling the smart-card daemon (pcscd)
    pcscd.socket enabled
Start the tray icon automatically when alice logs in? [Y/n]
==> Enabling the tray icon at login for alice
    autostart enabled (~alice/.config/autostart/yubikey-linux-tray.desktop)
==> Self check
    YubiKey-Linux Configurator 1.0.0
    Platform: Ubuntu 22.04.5 LTS (family debian) -- desktop GNOME (x11)
      GNOME hides tray icons by default: enable the 'AppIndicator and KStatusNotifierItem Support' extension (package gnome-shell-extension-appindicator).   (3)

    Dependency           State    Group      Detail
    -------------------  -------  ---------  -----------------------------------------
    python3              present  core       /usr/bin/python3
    pyqt                 present  gui        PyQt5
    udevadm              present  core       /usr/bin/udevadm
    pkexec               present  gui        /usr/bin/pkexec
    notify-send          present  gui        /usr/bin/notify-send
    lsusb                present  core       /usr/bin/lsusb
    ykman                present  yubikey    /usr/bin/ykman
    gpg                  present  openpgp    /usr/bin/gpg
    scdaemon             present  openpgp    /usr/lib/gnupg/scdaemon
    pinentry             present  openpgp    /usr/bin/pinentry
    pcscd                present  smartcard  /usr/sbin/pcscd
    ccid                 present  smartcard  /usr/lib/pcsc/drivers/ifd-ccid.bundle
    pcsc_scan            present  smartcard  /usr/bin/pcsc_scan
    opensc               present  smartcard  /usr/bin/opensc-tool
    p11-kit              present  smartcard  /usr/bin/p11-kit
    ykcs11               present  smartcard  /usr/lib/x86_64-linux-gnu/libykcs11.so
    yubico-piv-tool      present  smartcard  /usr/bin/yubico-piv-tool
    fido2-token          present  fido       /usr/bin/fido2-token
    pam_u2f              present  pam        /lib/x86_64-linux-gnu/security/pam_u2f.so
    pamu2fcfg            present  pam        /usr/bin/pamu2fcfg
    pam_yubico           present  pam        /lib/security/pam_yubico.so
    ykpers               present  pam        /usr/bin/ykpamcfg
    pamtester            present  pam        /usr/bin/pamtester
    ssh-keygen           present  ssh        /usr/bin/ssh-keygen
    git                  present  git        /usr/bin/git
    systemd-cryptenroll  present  luks       /usr/bin/systemd-cryptenroll
    cryptsetup           present  luks       /usr/sbin/cryptsetup
    tpm2-tools           present  tpm        /usr/bin/tpm2_getcap
    modutil              present  web        /usr/bin/modutil
    mokutil              present  platform   /usr/bin/mokutil
    sbsign               present  platform   /usr/bin/sbsign
    pkcs11-engine        missing  platform   secureboot                                 (4)
    sshd                 present  ssh        /usr/sbin/sshd
    visudo               present  core       /usr/sbin/visudo
    nmcli                present  network    /usr/bin/nmcli
    openvpn              present  network    /usr/sbin/openvpn
    wg                   present  network    /usr/bin/wg
    pass                 present  devsecops  /usr/bin/pass
    sops                 missing  devsecops  sops
    cosign               missing  devsecops  cosign
    ansible              present  devsecops  /usr/bin/ansible-playbook
    usbguard             present  hardening  /usr/bin/usbguard
    auditctl             present  hardening  /usr/sbin/auditctl

    udev rules: OK
    service pcscd.socket: active=True enabled=True

    Everything needed is installed.
    installation complete -- manifest: /var/lib/yubikey-linux/install-manifest
    uninstall with: sudo /opt/yubikey-linux/uninstall.sh
Start the tray icon and open the configurator now? [Y/n]
```

1. `apt` warnings about a third-party repository of the host (here Google
   Earth) are unrelated to yubikey-linux: the installer goes on with the
   existing package indexes.
2. `sops` and `cosign` are not packaged by Ubuntu 22.04; install them from
   their upstream releases if you need the DevSecOps usages.
3. On GNOME, install and enable the AppIndicator extension to see the tray
   icon.
4. Missing **optional** dependencies only disable the usages that need them
   (here Secure Boot signing with a PKCS#11 key, SOPS and cosign); required
   ones would be listed as issues and make the self check fail.

The installer records every change it makes in the manifest
(`/var/lib/yubikey-linux/install-manifest`) used by `uninstall.sh`.

## Companion hardware: arduino-hsm

[arduino-hsm/](arduino-hsm/README.md) is a DIY, open-hardware USB security
key built on an Arduino Portenta H7 and its NXP SE050C2 secure element. It
speaks the same protocols as the keys this configurator supports (FIDO2/U2F,
OATH, OpenPGP card, PIV, OTP) and is recognized by it (USB `1209:0001`,
development PID). It has its own build: C++ firmware with 607 unit tests, a
Linux simulator tested against libfido2, OpenSSH, ykman and GnuPG, the
schematic, BOM and price estimate, all gathered in
[arduino-hsm/hardware/arduino-hsm-schematic.pdf](arduino-hsm/hardware/arduino-hsm-schematic.pdf).

```bash
make hsm-check       # = make -C arduino-hsm check (unit, ASan, simulator, hardware, board stubs)
make hsm-firmware    # compile for the Portenta H7 (arduino-cli)
```

It is an uncertified prototype: see
[arduino-hsm/docs/security-model.md](arduino-hsm/docs/security-model.md).

## Safety and secrets

* Every change is a **plan** (diffs and commands) applied in a
  **transaction**: on failure everything already done is rolled back; on
  success it is journaled and `usage revert` restores the previous state.
* Files owned by the system are edited only inside marked blocks
  (`# BEGIN yubikey-linux:ID` … `# END yubikey-linux:ID`).
* PINs, PUKs, management keys, OATH seeds, vault passwords and WireGuard
  private keys never appear on a command line, in logs, in the journal or in
  clear on disk.
* The API listens on loopback only, requires a bearer token and refuses
  browser (cross-origin) requests and plans that need root.

## Development

```bash
make test           # unit tests (pytest, no bytecode written)
make lint           # ruff (if installed), syntax, bash -n
make docker-test    # install/configure/uninstall validation on 7 distributions (tests/docker)
make docs           # architecture and reference PDFs (pandoc, graphviz, Chrome or WeasyPrint)
cmake -S . -B build && ctest --test-dir build      # same tests through CTest
```

## Documentation

| Document | Source | PDF |
|---|---|---|
| Architecture (design, classes, sequences, extension points) | [docs/architecture](docs/architecture/) | `docs/architecture/yubikey-linux-Architecture.pdf` |
| Hardware Security Keys and HSMs — engineering reference ("bible") | [docs/bible](docs/bible/) | `docs/bible/HSM-Engineering-Reference.pdf` |
| User guide | [docs/user-guide](docs/user-guide/README.md) | — |
| Local API (OpenAPI 3) | [docs/api](docs/api/) | — |
| arduino-hsm project book (schematic, BOM, prices, firmware, all its docs) | [arduino-hsm](arduino-hsm/README.md) | `arduino-hsm/hardware/arduino-hsm-schematic.pdf` |

PDFs are rebuilt with `python3 docs/tools/md2pdf.py DOC_DIR`.

## License

MIT — see [LICENSE](LICENSE).
