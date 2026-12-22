# Front Ends

Four front ends sit on the same `Application` facade: the CLI (with its
terminal wizard), the Qt GUI, the system tray and the HTTP API (chapter 9).
None of them contains business rules. They translate user input into
facade calls and render the returned domain objects. This chapter covers
the first three.

## Command-line interface

`cli/main.py` builds an `argparse` parser; `Cli.run` dispatches to
`cmd_COMMAND` (default `doctor`). `cli/render.py` provides the table
renderer, JSON output and colors.

![CLI command tree](diagrams/08-cli-tree.svg)

### Global options

| Option | Effect |
|---|---|
| `--version` | Print the version |
| `-v`, `-vv` | Log level INFO, DEBUG (on standard error; chapter 3) |
| `--json` | Machine-readable output for every command that emits data (`devices`, `device`, `audit`, `usages`, `usage show`, `usage plan`, `deps`, `journal`, `language`, `doctor`) |
| `--dry-run` | `Application(dry_run=True)`: `usage apply` executes nothing and writes nothing; the commands of the plan and its file changes (as `# DESCRIPTION` lines) are recorded and printed, no journal entry is created and no elevation happens (chapter 3) |
| `--lang CODE` | Interface language for this run |

### Commands

| Command | Facade calls | Output, exit status |
|---|---|---|
| `doctor` | `health()` | Platform, desktop, tray hint, dependency table, udev state, services, issues; exit 1 when a required dependency, the udev rules or pcscd is missing |
| `devices [--all] [--no-probe]` | `devices(probe, include_all)` | lsusb-like table (bus and device, VID:PID, vendor, model, category, firmware, serial, available capabilities); advisories in red |
| `devices --watch [--interval S]` | `monitor`, `bus` | Current devices, then `+ line` and `- line` as devices come and go, until Ctrl-C |
| `device ID` | `device(ID)` | Details, capabilities with state and source, objects (keys, slots, certificates), provider errors |
| `audit [--domain D] [--failed]` | `audit(domains, user)` | Score, grade, domain table, findings, top actions; exit 1 below 60 |
| `usages` | `usage_statuses()` | Id, group, title, state, details |
| `usage show ID` | `describe(ctx)` | Description, dependencies, capabilities, options with kind, default and choices |
| `usage plan ID [-o K=V]` | `plan` | Plan with diffs, without applying |
| `usage apply ID [-o K=V] [--yes] [--user U]` | `plan`, `apply`, then a hint | See chapter 6 |
| `usage test ID [-o K=V]` | `test` | One line per check (`ok`, `FAIL`, `skip`); exit 1 on a failure |
| `usage revert ID [--yes]` | `revert(usage=ID)` | Per transaction: reverted or the errors; exit 1 on errors |
| `wizard [ID] [--advanced]` | `TerminalWizard` | Guided configuration |
| `deps check` | `deps()` | Same table as `doctor` |
| `deps packages [--family F] [--group G] [--missing]` | `deps().packages_to_install` or the catalogue | Package names for a family |
| `deps resolve --family F --group G` | catalogue | Package list used by `install.sh` |
| `deps install [-y]` | `install_packages` | Installs missing packages with the distribution's package manager (root) |
| `udev status`, `install`, `remove`, `render` | `udev` manager | State, install or remove the generated rules (root), or print them |
| `autostart enable`, `disable`, `status` | `AutostartManager` | Tray autostart entry |
| `journal [--all] [--revert-all]` | `journal`, `revert()` | Active (or all) transactions; `--revert-all` reverts every active one |
| `language [CODE]` | translator, settings | List languages, or set and persist one |
| `api serve [--port N]`, `api token` | `ApiServer` | Chapter 9 |
| `gui [--advanced] [--page P]`, `tray` | `run_gui`, `run_tray` | Graphical front ends |

The `--page` help text of `gui` lists the page names the GUI accepts:
`dashboard` (the audit), `devices`, `usages`, `health`, `journal` and
`settings`. Unknown names are ignored.

### Exit codes

| Code | Meaning | Raised by |
|---|---|---|
| 0 | Success | |
| 1 | Generic error, failed test, failed audit threshold, unhealthy doctor | `YklError` and command logic |
| 2 | Invalid input | `ValidationError` |
| 3 | Missing dependency | `DependencyError` |
| 4 | External command failed | `CommandError` |
| 5 | Permission denied | `PermissionDeniedError` |
| 6 | Device error | `DeviceError` |
| 7 | Unsupported | `UnsupportedError` |
| 8 | Configuration error | `ConfigurationError` |
| 9 | Transaction rolled back | `TransactionError` |
| 10 | Refused by a safety guard | `SafetyError` |
| 130 | Interrupted (Ctrl-C) | `KeyboardInterrupt` |

`main()` catches every `YklError`, prints `yubikey-linux: MESSAGE` and an
optional `hint:` line on standard error, and returns the error's exit code;
scripts and the Docker bench rely on these values.

### Interaction rules

* **Confirmation.** `confirm` returns true immediately with `--yes`;
  without a TTY on standard input it raises `ValidationError` ("use --yes")
  instead of hanging; it accepts `y`, `yes` and the equivalent words in the
  supported languages (`o`, `oui`, `j`, `ja`, `s`, `si`).
* **Secrets.** Required `secret` options missing from `-o` are read from
  `YKL_NAME`, else prompted with `getpass`; a non-interactive run without
  the variable fails with `ValidationError` (exit 2). Optional secret
  options (OATH `uri` and `secret`) are read from `YKL_NAME` when set, else
  prompted (hidden, Enter skips) by interactive `usage plan` and
  `usage apply`. A secret passed with `-o` is accepted with a warning on
  standard error.
* **Elevation.** See chapter 6. The re-executed command is
  `root_command(sys.argv[1:])` (the root launcher, chapter 4) behind `sudo`
  or `pkexec`: a secret typed at a prompt is asked again by the elevated
  process.
* **Colors.** ANSI colors only when the stream is a TTY and `NO_COLOR` is
  unset.
* **JSON.** `--json` output goes through `dump_json` (indented,
  UTF-8 kept, `default=str`); logs go to standard error, so the data commands
  emit one JSON document on standard output that can be piped to `jq`.

> **Security.** Options given with `-o` are visible to other local users in
> `/proc/PID/cmdline` while the command runs, which is why the CLI warns
> when a secret option is passed this way. Prefer prompts or `YKL_NAME`
> environment variables for secrets.

### Terminal wizard

`TerminalWizard` follows the same steps as the GUI wizard, line by line:

1. pick a usage from the numbered list (with its state), unless an id was
   given;
2. show the status; on `missing_dependency` print the packages and the
   `deps install` command; on `no_device` ask whether to continue;
3. ask every visible option (`ask_option`): numbered choices, `[Y/n]`
   booleans, hidden input for secrets, empty input keeps the default;
   visibility is recomputed after each answer, so `depends_on` options
   appear when their condition becomes true;
4. build the plan and call `Cli._apply` (rendering, elevation,
   confirmation, apply);
5. run the usage's tests and print them.

A `YklError` during planning is printed with its hint and the wizard returns
the error's exit code.

## Graphical interface

The GUI is optional: `gui/qt.py` imports PyQt6, then PyQt5, and exposes
version-neutral helpers (`exec_`, `enum`, `icon` with theme fallbacks). The
core never imports Qt; only `cli/main.py` imports the GUI lazily for the
`gui` and `tray` commands, so a headless system without PyQt works fully.

![GUI classes (MVVM)](diagrams/08-gui-classes.svg)

### MVVM split

| Layer | Module | Content | Tested without Qt |
|---|---|---|---|
| View model | `gui/viewmodels.py` | `WizardModel` (option values, visibility, raw options, CLI arguments), `DashboardModel`, `device_rows`, `usage_rows`, `device_details` (HTML), color tables | yes |
| View | `gui/main_window.py`, `gui/wizard.py` | Widgets, signals, dialogs | no |
| Helper | `gui/terminal.py` | Terminal emulator selection | yes |

### Main window

| Tab | Content | Actions |
|---|---|---|
| Dashboard | Score (colored), grade, domain table, findings (failed and warned first) | Double-click a finding with a usage: open its wizard; refresh |
| Devices | Device table; "lsusb (all USB devices)" check box; HTML details of the selected device (capabilities, objects, advisories, notes) | Refresh (forces a new probe) |
| Usages | Usage table with state colors and details | Configure (wizard), Test (results dialog), Revert (runs the CLI revert in a terminal) |
| Health | Dependencies, udev rules, services, issues | Install missing dependencies (`yubikey-linux deps install`, which confirms in the terminal) and the udev rules (`udev install --yes`), both in a terminal |
| Journal | Transactions (id, usage, time, summary, state) | Refresh |
| Settings | Language, tray autostart, advanced mode, notifications, refresh interval (0.5 to 60 s) | Save (persists `Settings`, updates the monitor interval and the autostart entry) |

The window subscribes to `DEVICES_REFRESHED` on the event bus and re-emits
it through a Qt signal, so the device and usage tabs refresh in the GUI
thread when a key is plugged; it starts the `DeviceMonitor`.
`AdvancedSetupDialog` (menu, or `--advanced`) proposes the recommended
sequence `fido2`, `openpgp`, `pam`, `sudo-hardening`, `lock-on-removal`,
`ssh`, `git-signing`, `sshd-hardening`, `browser`, `sysctl-hardening`,
`audit-rules`, `usbguard`, preselects the first six that are ready, then
opens one wizard per selected usage.

### Usage wizard

`UsageWizard` (a `QWizard`) has four pages:

| Page | Content |
|---|---|
| Introduction | Title, description, state, missing dependencies, matching devices |
| Options | One widget per visible `OptionSpec` (line edit, password field, check box, combo box, checkable list, spin box); changing a choice or a boolean rebuilds the form so `depends_on` options appear or disappear; advanced options only in advanced mode |
| Plan | `Plan.render()`, unified diffs, warnings, manual steps, and a note when the plan needs root or a terminal |
| Result | Outcome, transaction id or error, test results |

`_apply` decides how the plan runs:

* **User-level, non-interactive plan:** in the GUI process through
  `Application.apply`, then `Application.test`.
* **Root or interactive plan:** `run_in_terminal` starts a terminal
  emulator running `yubikey-linux usage apply ID` with the options from
  `WizardModel.cli_args()` (values equal to defaults omitted, secrets never
  included); the CLI re-plans, elevates through `sudo` (re-executing the
  root launcher), prompts for the secrets and the confirmation, and
  applies. The GUI waits for the
  terminal and reports its exit status.

![GUI wizard applying a root plan](diagrams/08-gui-root-plan.svg)

This design keeps the GUI process unprivileged: there is no root helper
daemon, no D-Bus service and no polkit action in the GUI path; the operator
sees the exact plan again in the terminal and authenticates there (possibly
with the security key itself once PAM is configured).

`gui/terminal.py` tries, in order: `x-terminal-emulator`,
`gnome-terminal --wait`, `konsole --nofork`,
`xfce4-terminal --disable-server`, `mate-terminal`, `tilix`, `kitty`,
`alacritty`, `foot`, `xterm`. `hold(cmd)` wraps the shell-quoted command in `sh -c` so that the window
prints `[exit RC] Press Enter to close`, waits for Enter and exits with the
command's status: the output stays readable and the status reaches the GUI.
When no emulator is found the GUI shows the command to run by hand (status
127).

> **Limitation.** Some emulators (`x-terminal-emulator` pointing to a
> single-instance terminal) return before the command ends, in which case
> the GUI reports the exit status of the launcher, not of the CLI. The
> flags above (`--wait`, `--nofork`, `--disable-server`) avoid this for the
> common ones.

## System tray

`tray/tray.py` runs a `QSystemTrayIcon` in its own process
(`yubikey-linux tray`, started at login by the autostart entry written by
`AutostartManager` in `~/.config/autostart/`):

| Menu entry | Action |
|---|---|
| Open | Start the GUI (`python -m yubikey_linux gui`) in a new session (`Popen(start_new_session=True)`) |
| Advanced setup | Start the GUI with `--advanced` |
| Security dashboard | Start the GUI with `--page dashboard` |
| Devices | Submenu with the plugged security devices (`devices(probe=False)`: no tool spawned); an entry opens the devices page |
| Refresh | Rebuild the menu |
| Health | Start the GUI with `--page health` |
| Quit | Quit the tray |

A left click (activation `Trigger`) opens the GUI. The tray subscribes to
`device.added`, `device.removed` and `devices.refreshed`; the handlers run
in the monitor thread and only emit a Qt signal, so menu updates and
notifications (`showMessage`, when `Settings.notifications` is on) happen
in the GUI thread (chapter 5 sequence). When the session has no tray
(GNOME without the AppIndicator extension), the tray prints a warning and
the desktop-specific hint from `detect_desktop()`; `install.sh` installs the
extension on GNOME.

The tray never probes devices and never applies anything: it is a launcher
and a notifier, which keeps the resident process small and unprivileged.
