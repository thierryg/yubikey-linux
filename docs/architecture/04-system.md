# System Integration

The `system` package adapts the configurator to the host: which
distribution and desktop it runs on, which package manager and init system
to drive, which external components are installed, whether udev grants the
user access to the devices, how to elevate, and how to start the tray at
login. Every probe goes through the command runner or through injectable
file-system functions, so the whole package is testable without touching
the host.

![System integration classes](diagrams/04-system-classes.svg)

## Distribution detection

`detect_distro(os_release_path=None)` reads the first existing file among
the given path, `/etc/os-release` and `/usr/lib/os-release`, as mandated by
os-release(5). `parse_os_release` splits `KEY=value` lines with `shlex`, so
quoted values and escapes are handled; a line `shlex` cannot parse falls
back to stripping quotes. Missing fields default to `ID=linux`,
`NAME=Linux`.

`family_of(ID, ID_LIKE)` walks the tokens `[ID] + ID_LIKE` in that order
and returns the family of the first token found in this table:

| os-release token | Family |
|---|---|
| `linuxmint`, `ubuntu`, `debian`, `pop`, `elementary`, `zorin` | `debian` |
| `fedora` | `fedora` |
| `rhel`, `centos`, `rocky`, `almalinux`, `ol` | `rhel` |
| `gentoo` | `gentoo` |
| anything else | `unknown` |

Because `ID` comes first, Fedora (`ID=fedora`) is `fedora` while Rocky
Linux (`ID=rocky`, `ID_LIKE="rhel centos fedora"`) is `rhel`, and a
derivative such as KDE neon (`ID=neon`, `ID_LIKE="ubuntu debian"`) is
recognized through `ID_LIKE`.

`DistroInfo.supported` is true for the four families; `major_version`
parses the integer before the first dot of `VERSION_ID` (0 for Gentoo, which
has no version). `SUPPORTED_IDS` lists the distributions officially tested;
it is informational and does not change `supported`.

> **Note.** `scripts/install.sh` has its own shell implementation of the
> same mapping (it must run before Python is guaranteed to be present). It
> matches on the space-separated `ID` and `ID_LIKE` words and gives the same
> result for every distribution of the validation bench.

The family is used to choose the package manager, to compute package names
from the dependency catalog, to pick the `sshd` unit name (`ssh.service` on
Debian, `sshd.service` elsewhere), to adapt warnings (authselect on Fedora
and RHEL, initramfs-tools on Debian for LUKS) and to mark the automatic
updates audit check as not applicable on Gentoo.

## Desktop and tray support

`detect_desktop(env=None)` joins `XDG_CURRENT_DESKTOP`,
`XDG_SESSION_DESKTOP` and `DESKTOP_SESSION`, splits on `:` and `/`, and
maps the first recognized token (exact match or prefix) to a canonical
name:

| Tokens | Desktop | `tray_supported` |
|---|---|---|
| `gnome`, `ubuntu` | GNOME | `extension` |
| `unity` | Unity | `yes` |
| `kde`, `plasma` | KDE Plasma | `yes` |
| `xfce` | Xfce | `yes` |
| `x-cinnamon`, `cinnamon` | Cinnamon | `yes` |
| `mate` | MATE | `yes` |
| `lxqt`, `lxde` | LXQt, LXDE | `yes` |
| `budgie` | Budgie | `yes` |
| `deepin` | Deepin | `yes` |
| `cosmic` | COSMIC | `yes` |
| `pantheon`, `sway`, `hyprland`, `i3` | Pantheon, Sway, Hyprland, i3 | `unknown` |

The session type comes from `XDG_SESSION_TYPE`, or is inferred from
`WAYLAND_DISPLAY` (wayland) and `DISPLAY` (x11), else `tty`. On GNOME,
`tray_hint` tells the operator to enable the "AppIndicator and
KStatusNotifierItem Support" extension (package
`gnome-shell-extension-appindicator`); the installer adds this package
automatically on GNOME sessions.

## Package managers

| Class | Family | `is_installed` | `is_available` | Install command |
|---|---|---|---|---|
| `AptManager` | `debian` | `dpkg-query -W -f=${Status} PKG` contains `install ok installed` | `apt-cache show --no-all-versions PKG` prints something | `apt-get install --no-install-recommends [-y] PKGS` (refresh: `apt-get update`) |
| `DnfManager` | `fedora` | `rpm -q --quiet PKG` | `dnf -q list --available PKG` succeeds | `dnf install [-y] PKGS` |
| `RhelDnfManager` | `rhel` | as dnf | as dnf | as dnf; `repository_commands` returns `dnf config-manager --set-enabled crb` (EL9+) or `powertools` (EL8), then `dnf install -y epel-release` |
| `EmergeManager` | `gentoo` | `qlist -I ATOM` when portage-utils is installed, else a glob on `/var/db/pkg/ATOM-[0-9]*` | always true | `emerge --noreplace [--ask] ATOMS` (`--ask` unless assume-yes) |

### Alternatives

A package specification may list alternatives separated by a vertical bar,
for example `pinentry-gnome3`, `pinentry-qt` or `pinentry-curses` for
Debian, or `pkexec` versus the older `policykit-1`. `resolve(spec)` returns
the first alternative already installed, else the first one the
repositories know, else the first one. `missing(specs)` returns the resolved
names of the specifications none of whose alternatives is installed.

### Where the commands run

* `yubikey-linux deps install` builds the install command for the missing
  base packages (or those selected by `--usage`, `--dep` or `--group`), prints
  the `caution` of packages with side effects, elevates it with `sudo` when needed, asks for confirmation and
  runs it interactively (one-hour timeout).
* `yubikey-linux deps resolve` is the installer helper: it prints, one per
  line, the missing packages that the configured repositories actually
  provide, and reports the others on standard error as "not available in the
  configured repositories". `install.sh` therefore never asks the package
  manager for a package that does not exist (for example `sops` or `cosign`
  on distributions that do not ship them).
* `deps packages [--family F] [--group G] [--missing]` prints the catalog
  packages for any family, which lets a packager compute the dependency list
  of another distribution.

## Dependency catalog

`data/dependencies.json` is the single source of truth for external
components, read both by the Python checker and, through the CLI, by the
installer.

### Schema

```json
{
  "schema_version": 1,
  "comment": "...",
  "extra_repositories": {
    "rhel": {"name": "EPEL", "packages": ["epel-release"], "notes": "..."}
  },
  "services": [
    {"id": "pcscd", "systemd": ["pcscd.socket", "pcscd.service"],
     "openrc": "pcscd", "required_by": ["piv", "openpgp", "pkcs11", "oath"]}
  ],
  "dependencies": [
    {
      "id": "pam_u2f",
      "kind": "pam_module",
      "probe": ["pam_u2f.so"],
      "description": "...",
      "required": false,
      "group": "pam",
      "used_by": ["pam"],
      "packages": {"debian": ["libpam-u2f"], "fedora": ["pam-u2f"],
                   "rhel": ["pam-u2f"], "gentoo": ["sys-auth/pam_u2f"]}
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `id` | Identifier referenced by `Usage.required_dependencies` and `DependencyReport.present` |
| `kind` | Probe method (see below) |
| `probe` | Candidates; the dependency is present when any candidate is found |
| `required` | Missing required dependencies make the health report fail |
| `group` | Installer selection unit (`--groups`) |
| `used_by` | Usages or features that need it (`devices`, `gui`, `tray`, usage ids) |
| `packages` | Package specifications per family, with alternatives |

The 1.0.0 catalog has 43 entries in 16 groups; only `python3` and
`udevadm` are required.

| Group | Dependencies |
|---|---|
| `core` | `python3` (required), `udevadm` (required), `lsusb`, `visudo` |
| `gui` | `pyqt` (PyQt5 or PyQt6), `pkexec`, `notify-send` |
| `yubikey` | `ykman` |
| `openpgp` | `gpg`, `scdaemon`, `pinentry` |
| `smartcard` | `pcscd`, `ccid`, `pcsc_scan`, `opensc`, `p11-kit`, `ykcs11`, `yubico-piv-tool` |
| `fido` | `fido2-token` |
| `pam` | `pam_u2f`, `pamu2fcfg`, `pam_yubico`, `ykpers`, `pamtester` |
| `ssh` | `ssh-keygen`, `sshd` |
| `git` | `git` |
| `luks` | `systemd-cryptenroll`, `cryptsetup` |
| `tpm` | `tpm2-tools` |
| `web` | `modutil` |
| `platform` | `mokutil`, `sbsign`, `pkcs11-engine` |
| `network` | `nmcli`, `openvpn`, `wg` |
| `devsecops` | `pass`, `sops`, `cosign`, `ansible` |
| `hardening` | `usbguard`, `auditctl` |

### Checker kinds

| `kind` | Probe | Location reported |
|---|---|---|
| `binary` | `runner.which(candidate)` (PATH plus `/usr/sbin`, `/sbin`) | absolute path |
| `file` | `exists(candidate)` for absolute paths (for example the `scdaemon` and CCID driver locations) | the path |
| `pam_module` | glob of `candidate` in `/lib/security`, `/lib64/security`, `/usr/lib/security`, `/usr/lib64/security` and the multiarch `*-linux-gnu*/security` directories | first match |
| `library` | glob in `/usr/lib`, `/usr/lib64`, `/lib`, `/lib64`, multiarch, `/usr/local/lib` and the `pkcs11` subdirectories | first match |
| `python_module` | `importlib.util.find_spec(candidate)` | module name |

The glob, exists and module functions are constructor parameters, so tests
run the checker against an in-memory file system. `DependencyReport`
answers `present(id)`, `missing`, `missing_required`, `ok`,
`missing_for(usage)` and `packages_to_install(family, groups)` (required
dependencies are always included whatever the groups).

### Health report

`Application.health()` combines:

1. a fresh dependency report;
2. the udev status for the knowledge-base vendors;
3. the desktop information;
4. when `pcscd` is installed, the state of `pcscd.socket` (systemd) or
   `pcscd` (OpenRC); on systemd, if the socket is neither active nor
   enabled, the state of `pcscd.service`.

Issues are translated messages: unsupported distribution, each missing
required dependency, missing udev coverage, inactive `pcscd`.
`HealthReport.ok` is true when there is no issue; `yubikey-linux doctor`
exits with 1 otherwise.

## udev rules

Non-root users need read/write access to the `hidraw` nodes of FIDO
authenticators (CTAPHID) and to some vendor USB interfaces (YubiHSM 2,
Nitrokey HSM). `system/udev.py` checks the existing rules and can install
the project's own file `/etc/udev/rules.d/70-yubikey-linux.rules`,
generated from the knowledge base.

### Generation

`render_rules(db)` produces:

```text
ACTION=="remove", GOTO="yubikey_linux_end"

# FIDO authenticators (any vendor): HID usage page 0xF1D0 is flagged by udev
# hid builtin as ID_SECURITY_TOKEN on systemd >= 244.
SUBSYSTEM=="hidraw", ENV{ID_SECURITY_TOKEN}=="1", TAG+="uaccess"

# Yubico YubiHSM 2
SUBSYSTEM=="hidraw", KERNEL=="hidraw*", ATTRS{idVendor}=="1050", ATTRS{idProduct}=="0030", TAG+="uaccess"
SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_device", ATTR{idVendor}=="1050", ATTR{idProduct}=="0030", TAG+="uaccess"
...
LABEL="yubikey_linux_end"
```

* One generic rule covers every FIDO authenticator through the
  `ID_SECURITY_TOKEN` property set by udev's HID builtin.
* One `hidraw` rule per distinct VID (and PID when the entry has one) of the
  knowledge base, with the entry's vendor and model as a comment; 36 `uaccess`
  rules are generated in 1.0.0.
* An additional `usb_device` rule for entries whose interfaces include
  `vendor` or whose category is `hsm` (raw USB access for the vendor SDKs).
* `TAG+="uaccess"` lets systemd-logind grant an ACL to the user of the
  active local seat; no rule sets a world-writable `MODE`.

The same content is shipped pre-rendered in `data/udev/70-yubikey-linux.rules`
as a fallback for the installer.

### Coverage status

`UdevManager.status(db)` scans every `*.rules` file of `/etc/udev/rules.d`,
`/run/udev/rules.d`, `/usr/lib/udev/rules.d`, `/lib/udev/rules.d` and
`/usr/local/lib/udev/rules.d`:

* a file mentioning `ID_SECURITY_TOKEN` or `ID_FIDO_TOKEN` provides the
  generic FIDO rule;
* a vendor is covered when some file matches `idVendor}=="VID"` (either
  `ATTR` or `ATTRS`) for it;
* the own file is reported as installed, and as current when its content
  equals a fresh rendering.

`UdevStatus.ok` is true when a generic FIDO rule or the own file exists and
every knowledge-base vendor (10 in 1.0.0) is covered. Distribution rules
(`70-u2f.rules` from libfido2/libu2f-udev, `69-yubikey.rules` from ykpers)
count as coverage.

### Install and remove plans

`install_plan` is a regular `Plan` (usage id `udev`):
`FileContentChange(70-yubikey-linux.rules, 0644, root)`, then
`udevadm control --reload-rules` and
`udevadm trigger --subsystem-match=hidraw --subsystem-match=usb`.
`remove_plan` runs `rm -f` on the file then the same two reload commands.
Both go through the normal transaction, journal and elevation path
(`yubikey-linux udev install|remove`).

> **Note.** `remove_plan` deletes the file with a `CommandChange` that has no
> undo command: a failed later step does not restore the file. Re-run
> `udev install` in that case.

## Services

`init_system(runner)` returns `systemd` when `/run/systemd/system` exists,
`openrc` when `rc-service` or `/sbin/openrc-run` is present, else
`unknown` (typical of containers).

| Operation | systemd | OpenRC |
|---|---|---|
| `status(unit, openrc_name)` | `systemctl is-active --quiet UNIT`, `systemctl is-enabled --quiet UNIT` | `rc-service NAME status`, `NAME` listed by `rc-update show default` |
| `enable_changes(unit, openrc_name)` | `CommandChange(systemctl enable --now UNIT, undo: systemctl disable --now UNIT)` | `rc-update add NAME default` (undo `rc-update del`), `rc-service NAME start` (undo `stop`) |

With an unknown init system, `status` returns inactive and disabled, and
`enable_changes` returns no change. The OpenRC name defaults to the unit
name without its suffix.

## Privileges and elevation

| Function | Behavior |
|---|---|
| `is_root()` | Effective UID is 0 |
| `invoking_user()` | `SUDO_USER`, else the name of `PKEXEC_UID`, else the name of the real UID: the human operator even when elevated |
| `elevate_argv(argv, graphical=False)` | Unchanged when already root; `pkexec ARGV` when `graphical` and pkexec exists; `sudo ARGV` when sudo exists; `pkexec ARGV` as a last resort; `None` when no helper is installed |
| `root_command(args)` | argv that re-runs this CLI with `args` once prefixed by `sudo` or `pkexec`: `[PREFIX/bin/yubikey-linux-root, *args]` when the installed root launcher (the program of the polkit action) exists and is executable, else `["env", "PYTHONPATH=PKG_PARENT", "PYTHONDONTWRITEBYTECODE=1", sys.executable, "-B", "-m", "yubikey_linux", *args]`. Both forms survive the environment reset of `sudo` and `pkexec`, which drop `PYTHONPATH` |
| `self_command(*args)` | `[sys.executable, "-m", "yubikey_linux", *args]` |

`Cli._apply` elevates a root plan with
`elevate_argv(root_command(sys.argv[1:]))`, then `os.execvp`.

`UserInfo.current(name)` resolves the target account with `pwd.getpwnam`
(name, home, UID, GID, shell); usages always configure that account, never
root's, unless the operator passes `--user`.

The polkit policy `data/polkit/org.yubikey-linux.policy` declares the action
`org.yubikey-linux.configure` with `auth_admin` for active, inactive and any
sessions (no `auth_admin_keep`: every system change asks for
authentication) and `/opt/yubikey-linux/bin/yubikey-linux-root` as the
program. Since `root_command` re-executes that launcher, an elevation
through `pkexec` (on a host without `sudo`) matches the action and shows
its message; an elevation through `sudo` runs the same launcher.

## Library paths

`system/libpaths.py` computes the Debian multiarch library directory once:
`multiarch_triplet()` returns `sysconfig.get_config_var("MULTIARCH")`, or
`MACHINE-linux-gnu` from `platform.machine()` when the interpreter does not
define it, and `MULTIARCH_LIB` is `/usr/lib/TRIPLET` (for example
`/usr/lib/x86_64-linux-gnu` or `/usr/lib/aarch64-linux-gnu`). Every
PKCS#11 module candidate list (the PKCS#11 provider, the `pkcs11`, `ssh`,
`openvpn`, `ssh-ca` and `browser` usages, the module option defaults) puts
`MULTIARCH_LIB` first, then the `/usr/lib64` (RPM family) and `/usr/lib`
paths, so the modules are found on ARM64 as well as on x86-64.

## Autostart

`AutostartManager` manages the freedesktop autostart entry
`~/.config/autostart/yubikey-linux-tray.desktop`:

```ini
[Desktop Entry]
Type=Application
Name=YubiKey-Linux Configurator (tray)
Comment=Hardware security key status and configurator shortcut
Exec=yubikey-linux-tray
Icon=yubikey-linux
Terminal=false
Categories=Utility;Security;
X-GNOME-Autostart-enabled=true
X-GNOME-Autostart-Delay=5
```

`enabled()` is true when the file exists and contains neither `Hidden=true`
nor `X-GNOME-Autostart-enabled=false`; `enable()` writes it atomically with
mode 0644; `disable()` deletes it (idempotent). The CLI
`yubikey-linux autostart enable|disable|status` and the GUI settings tab
keep `Settings.autostart_tray` in sync; the installer calls the CLI as the
invoking user when the operator accepts the tray autostart.
