# Installation, Packaging and Validation

The project ships as a source tree with an installer script rather than as
distribution packages: one script supports the four families with their
native package managers, and a manifest makes the installation exactly
reversible. A `pyproject.toml` also allows a classic `pip install` for
development, and a Docker bench validates the installer and the
configurator on seven distributions.

## Installer

`scripts/install.sh` is a Bash script (`set -Eeuo pipefail`, `umask 022`)
that must run as root, except with `--dry-run`. It reuses the configurator
itself from the source tree (`ykl`, which is `python3 -B -m yubikey_linux`
with `PYTHONPATH=src`) to resolve package names and render udev rules, so
the dependency catalogue and the knowledge base are the single source of
truth for both.

### Options

| Option | Default | Effect |
|---|---|---|
| `-y`, `--yes` | ask | Non-interactive: every question takes its default |
| `--groups LIST` | `core,gui` | Dependency groups to install, or `all`; security features are opt-in (`core`, `gui`, `yubikey`, `openpgp`, `smartcard`, `fido`, `pam`, `ssh`, `git`, `luks`, `tpm`, `web`, `platform`, `network`, `devsecops`, `hardening`) |
| `--minimal` | | Only the `core` group |
| `--no-deps` | | Do not install packages |
| `--no-gui` | | Skip the Qt dependencies, the GUI and tray launchers, the desktop entry and autostart |
| `--autostart yes, no or ask` | `no` | Tray icon at login for the invoking user |
| `--start yes, no or ask` | `no` | Start the tray and open the GUI at the end (graphical sessions only) |
| `--prefix DIR` | `/opt/yubikey-linux` | Application directory |
| `--dry-run` | | Print every action (`[dry-run] ...`), change nothing, write no manifest and no log |
| `--force` | | Continue on an unknown distribution, without dependencies |

Exit codes: 0 success, 1 error, 2 usage error, 3 unsupported system
(`/etc/os-release` missing, unknown family without `--force`, no Python
3.8).

Questions accept the same answers as the CLI (`y`, `yes`, `o`, `oui`, `j`,
`ja`, `s`, `si`, `sí`); without a TTY on standard input they take their
default, so the script never blocks in automation.

### Steps

![Installer sequence](diagrams/11-install.svg)

| Step | Function | Actions |
|---|---|---|
| 1 | `detect_distro` | Source `/etc/os-release`; family from `ID` and `ID_LIKE` (Gentoo, Fedora, RHEL and clones including Oracle Linux, Debian, Ubuntu and Mint) |
| 2 | `detect_desktop` | `XDG_CURRENT_DESKTOP` and `XDG_SESSION_TYPE`; since `sudo` drops them, read them from `/proc/PID/environ` of a session process of the invoking user (`SUDO_USER`, or `PKEXEC_UID`) |
| 3 | `python_ok` | Python 3.8 or newer, installed with the package manager when missing |
| 4 | `install_application` | Refuse an existing prefix without the `.yubikey-linux` marker; copy `src/yubikey_linux` with `tar --exclude=__pycache__ --exclude='*.pyc'`; directories 0755, files 0644; write the marker (install date, version), the license and `uninstall.sh`; generate the launchers `yubikey-linux`, `yubikey-linux-gui` and `yubikey-linux-tray` in `PREFIX/bin` (they set `PYTHONPATH=PREFIX/lib` and `PYTHONDONTWRITEBYTECODE=1` and run `python3 -B -m yubikey_linux`) and symlink them into `/usr/local/bin`; generate the root launcher `PREFIX/bin/yubikey-linux-root` (same environment, no sub-command), which is both the program of the polkit action and the command `root_command` re-executes under `sudo` or `pkexec` |
| 5 | `install_dependencies` | RHEL family: enable CodeReady Builder (RHEL, through `subscription-manager`) or CRB/PowerTools (clones), and EPEL; refresh metadata; `ykl deps resolve --family F --group G...` lists the missing packages; on GNOME add the AppIndicator extension; ask; install in bulk, then one by one if the bulk transaction fails (one unavailable package must not block the others); record the packages actually installed |
| 6 | `install_system_files` | Render the udev rules from the knowledge base (fallback: the static copy in `data/udev/`) to `/etc/udev/rules.d/70-yubikey-linux.rules`, reload and trigger `hidraw` and `usb`; polkit policy (prefix substituted); SVG icon and icon cache; desktop entry; systemd user unit for the API |
| 7 | `enable_services` | Only when the `yubikey`, `openpgp` or `smartcard` group is selected: `systemctl enable --now pcscd.socket` when it is not yet enabled (systemd), or `rc-update add pcscd default` (OpenRC); nothing in a container without an init system |
| 8 | `configure_autostart` | Only with `--autostart yes` (or `ask`): run `yubikey-linux autostart enable` as the invoking user through `runuser`, with `HOME`, `XDG_RUNTIME_DIR`, the session bus and display variables |
| 9 | self check | `yubikey-linux doctor`, indented in the output |
| 10 | `final_launch` | Only with `--start yes` (or `ask`), in a graphical session: start the tray and the GUI as the user (`setsid -f`) |

Every command goes through `run`, which logs it to
`/var/log/yubikey-linux-install.log` and prints it instead of running it in
dry-run mode.

### Manifest

`/var/lib/yubikey-linux/install-manifest` (directory 0700, file 0600) is an
append-only `KEY=VALUE` list; re-running the installer appends, and the
uninstaller removes duplicates:

```text
prefix=/opt/yubikey-linux
dir=/opt/yubikey-linux
file=/usr/local/bin/yubikey-linux
file=/usr/local/bin/yubikey-linux-gui
file=/usr/local/bin/yubikey-linux-tray
package=pamu2fcfg
package=libpam-u2f
file=/etc/udev/rules.d/70-yubikey-linux.rules
file=/usr/share/polkit-1/actions/org.yubikey-linux.policy
file=/usr/share/icons/hicolor/scalable/apps/yubikey-linux.svg
file=/usr/share/applications/yubikey-linux.desktop
file=/usr/lib/systemd/user/yubikey-linux-api.service
service=pcscd.socket
autostart=alice
```

| Key | Recorded when | Undone by |
|---|---|---|
| `prefix` | always | locating the application |
| `dir` | application directory created | `rm -rf`, only if the directory holds the marker |
| `file` | a file or symlink is installed | `rm -f` |
| `package` | a package was installed by this run (already installed packages are not recorded) | removal on `--remove-packages` |
| `service` | a systemd unit was enabled by this run | `systemctl disable --now` |
| `openrc` | a service was added to the default runlevel | `rc-update del` |
| `autostart` | tray autostart enabled for a user | removal of the user's autostart entry |

## Uninstaller

`PREFIX/uninstall.sh` (or `scripts/uninstall.sh` from the source tree, which `make uninstall` runs) reads the manifest and undoes
it in reverse order of recording:

| Option | Effect |
|---|---|
| `-y`, `--yes` | No confirmation |
| `--revert-config` | First revert every active journal entry: `journal --revert-all` as root (system journal), then as the invoking user through `runuser` (user journal) |
| `--remove-packages` | Remove the recorded packages after a second confirmation, default no (`apt-get remove`, `dnf remove`, or `emerge --deselect` followed by a hint to run `emerge --depclean`) |
| `--purge` | Delete the state directory, the install log and the user's settings and state (`~/.config/yubikey-linux`, `~/.local/state/yubikey-linux`) |
| `--dry-run` | Print the actions |

Design decisions:

* **Configuration is kept by default.** Removing the tool must never
  silently change authentication: a PAM stack referencing `pam_u2f` keeps
  working without the configurator, whereas reverting it would return to
  passwords without the operator noticing. `--revert-config` is explicit.
* **Directory removal is guarded.** A recorded directory is removed only if
  it contains the `.yubikey-linux` marker, and never if it is `/`, `/usr`,
  a `bin` directory under `/usr`, `/etc`, `/opt`, `/home` or `/root`.
* **The user's keys are never deleted.** Even with `--purge`, GnuPG and SSH
  keys, `~/.config/Yubico/u2f_keys` and the secrets encrypted to the card
  (WireGuard, Ansible Vault) are kept: they belong to the user, not to the
  tool.
* **Without `--purge`** only the manifest is removed; the journal stays in
  `/var/lib/yubikey-linux` so that a later reinstallation can still revert.

## Python packaging

`pyproject.toml` declares a setuptools package `yubikey-linux` 1.0.0 for
Python 3.8 or newer, without runtime dependencies:

| Section | Content |
|---|---|
| `[project.scripts]` | `yubikey-linux` |
| `[project.gui-scripts]` | `yubikey-linux-gui`, `yubikey-linux-tray` |
| `[project.optional-dependencies]` | `gui` (PyQt5), `dev` (pytest, ruff) |
| `[project.entry-points."yubikey_linux.providers"]` | Plugin group (empty; commented example) |
| package data | `data/*.json`, `i18n/locales/*.json` |
| `[tool.pytest.ini_options]` | `testpaths = ["tests/unit"]`, `-p no:cacheprovider` |
| `[tool.ruff]` | Lint configuration |

A `pip install .` provides the commands but not the system integration
(udev rules, polkit policy, desktop entry, pcscd); those come from
`install.sh` or from `yubikey-linux udev install` and the distribution's
packages. No `.deb`, `.rpm` or ebuild is produced in 1.0.0.

## Build tools

### Makefile

The Makefile exports `PYTHONDONTWRITEBYTECODE=1` and `PYTHONPATH=src` for
every target:

| Target | Action |
|---|---|
| `test` | `python3 -B -m pytest -q -p no:cacheprovider tests/unit` |
| `coverage` | Same with `--cov=yubikey_linux --cov-report=term-missing` (needs pytest-cov) |
| `lint` | `ruff check src tests` when available, a forced `compileall` of `src` as a syntax check followed by the removal of every `__pycache__` it created, `bash -n` on the scripts |
| `run`, `doctor` | Run the CLI from the source tree |
| `docs`, `docs-arch`, `docs-bible` | Build the PDF documents with `docs/tools/md2pdf.py` |
| `docker-test` | `tests/docker/run.sh` |
| `install`, `uninstall` | `scripts/install.sh`, `uninstall.sh` |
| `dist` | `python3 -m build --sdist --wheel` (source archive and wheel) |
| `clean` | Remove `__pycache__`, `build`, `dist`, egg-info, documentation build directories and Docker results |

### CMake

`CMakeLists.txt` offers the same workflow to teams that standardize on
CMake and CTest: tests `unit` (pytest), `cli-version`, `cli-udev-render`
and `deps-packages-all-families`; custom targets `docs` and `docker-test`;
`install()` rules to `YKL_PREFIX`.

## Docker validation bench

The bench runs the full installation, a set of CLI checks, real
transactions with rollback, the unit tests and the uninstallation on fresh
images of each supported distribution.

| File | Role |
|---|---|
| `tests/docker/targets.conf` | One line per target: name, base image, installer options |
| `tests/docker/Dockerfile` | `ARG BASE`; installs only `tar`, `procps`, `findutils`, `python3` (what any real system has) and sets `PYTHONDONTWRITEBYTECODE=1`, `NO_COLOR=1`; copies the project to `/src`; entry point `validate.sh` |
| `tests/docker/run.sh` | Builds and runs the targets (`JOBS=3` in parallel by default, `KEEP_IMAGES=1` keeps the images for fast re-runs); writes `results/NAME.log` and appends one line per target to `results/summary.txt` |
| `tests/docker/validate.sh` | The scenario, printing `RESULT PASS`, `RESULT FAIL` or `RESULT SKIP` lines |

### Targets

| Target | Base image | Installer options |
|---|---|---|
| `debian12` | `debian:12` | groups `core,yubikey,openpgp,smartcard,fido,pam,ssh,git,hardening,network,devsecops` |
| `ubuntu2204` | `ubuntu:22.04` | same |
| `ubuntu2404` | `ubuntu:24.04` | same |
| `mint22` | `linuxmintd/mint22-amd64` | same |
| `fedora42` | `fedora:42` | same |
| `rocky9` | `rockylinux/rockylinux:9` | same |
| `gentoo` | `gentoo/stage3:latest` | `--minimal` (compiling the full set would take hours) |

### Scenario

1. **Installation**: `install.sh --dry-run`, then the real installation;
   check the launcher, udev rules, package, manifest and icon; check that
   no bytecode exists under `/opt/yubikey-linux`.
2. **CLI**: version, doctor (0 or 1 accepted in a container), package
   resolution for the four families, `devices --all --json` and
   `usages --json` (valid JSON), `udev status`, audit, `usage show` and
   `usage plan` for every usage (accepted exit codes 0, 2, 3, 6, 7, 8 and
   10: in a container without a key most plans legitimately stop on
   validation, dependencies or devices), the CLI in each of the eleven
   languages, `check-i18n.py`.
3. **Transactions**: snapshot (SHA-256) of the files of
   `sysctl-hardening`, `audit-rules` and `lock-on-removal`; apply
   `sysctl-hardening` and `lock-on-removal` (`match=vendor`); show the
   journal; revert both; compare the snapshot. When `pam_u2f` is installed:
   apply a two-factor PAM policy on `sudo`, check `pam_u2f.so` in
   `/etc/pam.d/sudo`, revert, check the file is byte-identical, then check
   that a strict policy without credential is refused with exit code 10.
4. **Unit tests**: `pytest -q -p no:cacheprovider -x tests/unit`
   (installing `python3-pytest` when available).
5. **Uninstallation**: `uninstall.sh --dry-run`, then
   `uninstall.sh --yes --purge --remove-packages`; check that every
   installed file, the prefix and the state directory are gone.

### Results

Run of 2026-12-21 (`tests/docker/results/`):

| Target | Pass | Fail | Skip | Notes |
|---|---|---|---|---|
| `debian12` | 109 | 0 | 0 | Complete scenario, PAM transaction included |
| `ubuntu2204` | 109 | 0 | 0 | Complete scenario |
| `ubuntu2404` | 109 | 0 | 0 | Complete scenario |
| `mint22` | 109 | 0 | 0 | Complete scenario |
| `fedora42` | 109 | 0 | 0 | Complete scenario |
| `rocky9` | 109 | 0 | 0 | Complete scenario with EPEL and CRB |
| `gentoo` | 103 | 0 | 2 | `--minimal`: PAM transaction skipped (`pam_u2f` not installed), unit tests skipped (no pytest in the stage3 image) |

All seven targets pass: the six complete targets (`debian12`,
`ubuntu2204`, `ubuntu2404`, `mint22`, `fedora42`, `rocky9`) with 109
checks each, and `gentoo` in `--minimal` mode with 103 checks passed and 2
skipped. The unit-test step runs the whole suite (about 2,600 tests,
`make test`) inside each target that provides pytest.

> **Note.** The bench runs as root inside the containers. It therefore
> does not exercise the CLI's re-execution through `sudo` or `pkexec`
> (`root_command`, chapter 4), nor the ownership rules of mixed plans, nor
> anything that needs a device, a desktop session, systemd as PID 1 or
> udev events; those paths are covered by unit tests with scripted runners
> and fake sysfs trees, and by manual tests on hardware.
