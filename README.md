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
| GUI (Qt) | `yubikey-linux-gui` (`--advanced` for the guided expert mode) |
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

## Quick start

```bash
git clone <this repository> && cd yubikey-linux
sudo scripts/install.sh            # detects the distribution and desktop, installs dependencies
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

PDFs are rebuilt with `python3 docs/tools/md2pdf.py DOC_DIR`.

## License

MIT — see [LICENSE](LICENSE).
