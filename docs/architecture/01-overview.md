# Overview

yubikey-linux turns a hardware security device into a working part of a
GNU/Linux workstation: it detects the device, explains what it can do, and
configures the operating system and the user's tools to use it (login and
`sudo` through PAM, SSH, Git signing, OpenPGP, PIV, OATH, LUKS, VPN, browser
client certificates, DevSecOps secrets, host hardening). It also audits the
security posture of the host and scores it.

This chapter states the goals and the quality attributes that drive the
design, places the tool in its system context, and gives the map of the
code: layers, repository layout and runtime processes.

## Goals and non-goals

### Goals

| Goal | How the architecture serves it |
|---|---|
| Detect every security device without privileges | USB enumeration from sysfs (`devices/sysfs_usb.py`), HID report-descriptor parsing for FIDO (`devices/hid.py`), TPM detection from `/sys/class/tpm` |
| Never claim a capability the hardware lacks | Every capability carries an explicit state and a source (`core/capability.py`); probes by external tools override the static knowledge base |
| Configure many usages with one workflow | A `Usage` template method (`usages/base.py`) fixes status, options, plan, apply, test; 29 usages only fill the hooks |
| Make every change reviewable and reversible | Usages produce a `Plan` of `Change` objects; a `Transaction` applies them all or none; a `Journal` allows a later revert (`core/transaction.py`) |
| Never lock the operator out | Safety guards raise `SafetyError` (exit code 10) before a dangerous plan is built: strict PAM without an enrolled credential, `sshd` key-only without a FIDO key, disabling every YubiKey application |
| One core, several front ends | `Application` (`app.py`) is the only object the CLI, GUI, tray and API talk to |
| Run on mainstream distributions | Families `debian`, `fedora`, `rhel`, `gentoo` (`system/distro.py`), one package manager strategy per family, systemd and OpenRC |
| Be auditable by a security engineer | Standard library only in the core; no network access except the loopback YubiHSM connector status; plain JSON data files |

### Non-goals

* **No cryptography in Python.** The tool never generates, stores or handles
  private keys itself. Key generation happens on the device through the
  vendor tools (`ykman`, `gpg --card-edit`, `ssh-keygen -t ed25519-sk`,
  `fido2-token`). The only secrets the process ever holds in memory are
  operator-supplied PINs and OATH seeds, and two values it generates and
  immediately encrypts to the card (a WireGuard private key and an Ansible
  Vault password, see chapter 6).
* **No replacement of distribution tooling.** Shared PAM stacks owned by
  `pam-auth-update` or `authselect` (`common-auth`, `system-auth`) are never
  edited; only per-service files are.
* **No remote management.** The HTTP API binds to the loopback interface
  only and cannot apply plans that need root.
* **No firmware update.** YubiKey firmware cannot be updated; the tool only
  reports published advisories for the detected version.
* **No package of its own.** Version 1.0.0 is installed by
  `scripts/install.sh` into `/opt/yubikey-linux` (or with pip/CMake); there
  is no `.deb`/`.rpm`/ebuild yet.

## Quality attributes

### Safety: no lock-out

The worst failure of an authentication configurator is to leave the
operator unable to log in or to elevate. The design addresses it at four
levels:

1. **Policy guards in the plan builder.** `PamUsage.build_plan` refuses a
   policy without password fallback when the target user has no enrolled
   credential and no enrollment is part of the plan;
   `SshdHardeningUsage.build_plan` refuses FIDO-only `sshd` when
   `~/.ssh/authorized_keys` holds no `sk-` key; `DeviceHardeningUsage.validate`
   refuses to disable every USB application. Each raises `SafetyError` and
   can only be bypassed by an explicit advanced `force` option.
2. **Conservative defaults.** The PAM usage defaults to two-factor with
   fallback (`key_and_password`, `fallback=yes`), the PAM service list
   defaults to `sudo` only, and `sshd-hardening` keeps the validation step
   (`sshd -t`) before the reload.
3. **Atomicity.** A failure in the middle of a plan rolls back the changes
   already applied, in reverse order. Files are written with
   write-to-temporary, `fsync`, `rename`, so a crash never leaves a
   half-written PAM file.
4. **Operator warnings.** Plans touching authentication carry warnings
   ("keep a root shell open until the test succeeds") that every front end
   displays before the confirmation.

### Reversibility

Every change knows how to undo itself (`Change.rollback`) and how to
describe its undo data as a JSON memento (`Change.to_record`). The memento is
written to the journal after a successful transaction, so
`yubikey-linux usage revert ID` and `uninstall.sh --revert-config` can undo it
later, from another process. Changes that cannot be undone automatically
(a key copied to a remote server, a resident FIDO credential, a slot
overwritten on the device) are listed as manual steps in the plan.

### Least privilege

* Discovery, audit and every probe run with the operator's privileges.
* A plan is flagged `requires_root` only when one of its changes is; the CLI
  re-executes itself (through the root launcher) with `sudo`, or `pkexec`
  when `sudo` is absent, only at that point, after showing the plan.
* The GUI never runs as root: root or interactive plans are delegated to the
  CLI in a terminal window.
* The API refuses root plans with `403` and interactive plans with `409`.
* The tray never applies anything.

### Secrets hygiene

PINs, PUKs, management keys, OATH seeds and generated secrets are passed to
external tools on standard input, never on their command line; command
lines are redacted before logging (`core/runner.py`); log records are
filtered by a regular expression (`core/logsetup.py`); option values of kind
`secret` are excluded from plans and journals. Chapter 12 lists every rule
and the residual risks.

### Offline operation

The core needs no network. Dependencies are probed locally, the device
knowledge base and the advisories are packaged with the code, the API is
loopback-only. The only network traffic the tool initiates is the
installer's package installation and the `ssh-copy-id` step of the SSH usage
when the operator asks for it.

### Distribution coverage

| Family | Distributions (os-release `ID`) | Package manager | Init | Shared PAM stack (never edited) |
|---|---|---|---|---|
| `debian` | debian, ubuntu, linuxmint, pop, elementary, zorin | `apt-get`, `dpkg-query` | systemd | `common-auth` (pam-auth-update) |
| `fedora` | fedora | `dnf`, `rpm` | systemd | `system-auth` (authselect) |
| `rhel` | rhel, centos, rocky, almalinux, ol | `dnf` plus EPEL and CRB/PowerTools | systemd | `system-auth` (authselect) |
| `gentoo` | gentoo | `emerge`, `qlist` | OpenRC or systemd | `system-auth` (sys-auth/pambase) |

The Docker validation bench (chapter 11) installs and exercises the tool on
Debian 12, Ubuntu 22.04 and 24.04, Linux Mint 22, Fedora 42, Rocky Linux 9
and a Gentoo stage 3.

### Portability of the core

The core requires Python 3.8 or newer and the standard library only
(`pyproject.toml`: `dependencies = []`). PyQt5 or PyQt6 is needed only by the
GUI and the tray. Every external program is optional: a missing tool turns
the usages that need it into the `missing_dependency` state and the
providers that wrap it into "tool not installed" notes.

## System context

![System context: the configurator between the operator, the host and the hardware](diagrams/01-system-context.svg)

The tool sits between three worlds:

* **People and local programs** that drive it: the operator through the CLI,
  GUI or tray, and local scripts through the HTTP API.
* **The host**: kernel interfaces read without privileges (sysfs, procfs),
  configuration files written through managed blocks or owned files,
  external tools run through the command runner, and the native package
  manager.
* **The hardware**, which the tool never addresses directly except for
  reading sysfs attributes and HID report descriptors: every device
  operation goes through a vendor or standard tool (`ykman`, `gpg`,
  `fido2-token`, `pkcs11-tool`), or through `yubihsm-connector` for the
  YubiHSM 2.

## Layers

![Package layers and allowed dependencies](diagrams/01-layers.svg)

The package is organized in five layers. A layer depends only on the layers
below it; the front ends depend only on the facade (plus a few presentation
helpers such as the translator).

| Layer | Packages | Responsibility |
|---|---|---|
| Front ends | `cli`, `gui`, `tray`, `api` | Presentation, input parsing, elevation, rendering of plans and reports |
| Facade | `app` | Composition root: builds and wires every service; one method per front-end operation |
| Domain | `usages`, `audit`, `devices` | Usages and their plans, audit checks and scores, device discovery and probing |
| Host integration | `system` | Distribution, desktop, packages, dependencies, udev, services, privileges, autostart |
| Core | `core`, `i18n`, `data` | Errors, capabilities, command runner, events, files, managed blocks, transactions, settings, logging, translations, packaged JSON |

Two edges cross the layering on purpose, both at process level: the tray
starts the GUI as a separate process, and the GUI runs the CLI in a terminal
window for plans it must not apply itself.

## Repository layout

| Path | Content |
|---|---|
| `src/yubikey_linux/__init__.py` | Version (`1.0.0`), `APP_ID` (`yubikey-linux`), `APP_NAME` |
| `src/yubikey_linux/__main__.py` | `python3 -m yubikey_linux` dispatches to `cli.main.main` |
| `src/yubikey_linux/app.py` | `Application` facade and `HealthReport` |
| `src/yubikey_linux/core/` | `errors`, `capability`, `runner`, `events`, `fsutil`, `managed_block`, `transaction`, `settings`, `logsetup` |
| `src/yubikey_linux/system/` | `distro`, `desktop`, `packages`, `dependencies`, `udev`, `services`, `privileges`, `libpaths`, `autostart` |
| `src/yubikey_linux/devices/` | `model`, `sysfs_usb`, `hid`, `knowledge`, `identify`, `inventory`, `tpm`, `providers/` (`base`, `ykman`, `gpgcard`, `fido2`, `pkcs11`, `yubihsm`) |
| `src/yubikey_linux/usages/` | `base`, `registry` and one module per usage family (`pam`, `ssh`, `git_signing`, `openpgp`, `fido2`, `piv`, `oath`, `static_password`, `pkcs11`, `browser`, `secureboot`, `luks`, `network`, `devsecops`, `hardening`) |
| `src/yubikey_linux/audit/` | `model` (status, severity, findings, scores), `checks` (54 built-in checks), `auditor` |
| `src/yubikey_linux/api/` | `router` (transport-independent routing), `server` (HTTP server, token, request hardening) |
| `src/yubikey_linux/cli/` | `main` (argument parser, `Cli`), `wizard` (terminal wizard), `render` (tables, colors, JSON) |
| `src/yubikey_linux/gui/` | `qt` (PyQt6/PyQt5 shim), `viewmodels`, `main_window`, `wizard`, `terminal` |
| `src/yubikey_linux/tray/` | `tray` (system tray icon) |
| `src/yubikey_linux/i18n/` | `Translator` and `locales/*.json` (11 languages) |
| `src/yubikey_linux/data/` | `devices.json` (knowledge base), `dependencies.json` (dependency catalog), `load_json` |
| `data/` | udev rules, polkit policy, desktop entries, icon, systemd user unit |
| `scripts/` | `install.sh`, `uninstall.sh`, `check-i18n.py` |
| `tests/unit/` | pytest unit tests (no host access) |
| `tests/fixtures/tools/` | captured outputs of `ykman`, `gpg`, `fido2-token`, `pkcs11-tool` |
| `tests/docker/` | Docker validation bench (`Dockerfile`, `run.sh`, `validate.sh`, `targets.conf`) |
| `docs/` | this document, the reference bible, the user guide, the API specification, the PDF build tools |
| `Makefile`, `CMakeLists.txt`, `pyproject.toml` | developer, CMake/CTest and packaging entry points |

## Runtime processes

![Processes and privilege boundaries at run time](diagrams/01-processes.svg)

The same package provides several programs. Each one builds its own
`Application`; they share state only through files (settings, journal, API
token, autostart entry).

| Program | Entry point | Runs as | Long-lived threads | Applies plans? |
|---|---|---|---|---|
| `yubikey-linux` | `cli.main:main` | the operator; re-executed as root through `sudo` (or `pkexec`) for root plans | `DeviceMonitor` only with `devices --watch` | Yes (all kinds) |
| `yubikey-linux-gui` | `cli.main:gui_main` (`main(["gui", ...])`) | the operator, never root | Qt loop, `DeviceMonitor` | User-only, non-interactive plans in-process; others through the CLI in a terminal |
| `yubikey-linux-tray` | `cli.main:tray_main` | the operator | Qt loop, `DeviceMonitor` | No |
| `yubikey-linux api serve` | `cli.main:main` | the operator (systemd user unit) | `ThreadingHTTPServer` worker threads | User-only, non-interactive plans |
| `/opt/yubikey-linux/bin/yubikey-linux-root` | launcher script | root: the program `root_command` re-executes under `sudo` or `pkexec` (pkexec target declared by the polkit policy) | as the CLI | as the CLI |

### Elevation

Elevation is decided late and by the plan, not by the command:

1. The CLI builds and displays the plan as the operator.
2. If `plan.requires_root` is true, the process is not root and the run is
   not a dry run, the CLI builds the root command line with
   `root_command(sys.argv[1:])` (`system/privileges.py`), prefixes it with
   `sudo` (or `pkexec` when `sudo` is not installed) through
   `elevate_argv`, and replaces itself with `os.execvp`. The elevated
   process rebuilds the plan and asks for confirmation again.
3. `root_command` re-executes the installed root launcher
   `<prefix>/bin/yubikey-linux-root` (`/opt/yubikey-linux/bin/...` with the
   default prefix) when it exists. The launcher sets `PYTHONPATH` itself, so
   the package is found although `sudo` and `pkexec` reset the environment.
   Without an installed launcher (source tree), the command line is
   `env PYTHONPATH=<package parent> PYTHONDONTWRITEBYTECODE=1 python3 -B -m yubikey_linux ARGS`.
4. The elevated process resolves the human operator from `SUDO_USER` or
   `PKEXEC_UID` (`system/privileges.py: invoking_user`), so usages still
   target the operator's home directory and account. Files it creates in
   that home belong to the operator, and user-scoped tools (`gpg`, `wg`)
   run as the operator (chapter 3).
5. The transaction is recorded in the root journal
   `/var/lib/yubikey-linux/journal.json`; user-level transactions go to
   `~/.local/state/yubikey-linux/journal.json`.

> **Note.** The polkit policy `org.yubikey-linux.configure` declares
> `/opt/yubikey-linux/bin/yubikey-linux-root` as its program, with
> `auth_admin` (no cached authorization). Because `root_command` targets
> that launcher, the `pkexec` path (used when `sudo` is not installed)
> runs under this action. No code path calls
> `elevate_argv(..., graphical=True)`: the GUI elevates through the CLI
> running in a terminal (chapter 8).

### Threads

* `DeviceMonitor` polls sysfs in a daemon thread named `ykl-device-monitor`
  and publishes events synchronously on the `EventBus`. Qt subscribers
  re-emit them as Qt signals so the handlers run in the GUI thread (queued
  connection).
* `ApiServer` uses `ThreadingHTTPServer` with daemon threads: requests are
  handled concurrently and share one `Application`. `DeviceInventory`
  protects its probe cache with a re-entrant lock; the journal is rewritten
  atomically under an exclusive `fcntl` lock on `journal.json.lock`, so
  concurrent CLI, GUI and API writers never lose an entry (chapter 3).

## Summary of the main flows

| Flow | Entry | Path | Chapter |
|---|---|---|---|
| Device listing | `devices`, GUI devices tab, `GET /v1/devices` | `UsbEnumerator` then `IdentificationChain` then providers, cached | 5 |
| Hot-plug notification | tray, GUI, `devices --watch` | `DeviceMonitor.poll_once` then `EventBus` then Qt signal | 5 |
| Configure a usage | `usage apply`, wizard, `POST /v1/usages/ID/apply` | `Usage.plan` then review then `Transaction.execute` then `Journal.append` | 3, 6 |
| Revert | `usage revert`, `journal --revert-all`, `uninstall.sh --revert-config` | `Journal.active` then `revert_entry` then `mark_reverted` (or `mark_revert_failed`) | 3 |
| Audit | `audit`, dashboard, `GET /v1/audit` | `Auditor.run` over `AuditEnv` then `AuditReport` scores | 7 |
| Health | `doctor`, GUI health tab, `GET /v1/health` | `DependencyChecker` plus `UdevManager.status` plus `ServiceManager` | 4 |
| Installation | `scripts/install.sh` | detection, `deps resolve`, files, manifest, `doctor` | 11 |
