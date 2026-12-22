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
| `deps install [--usage ID] [--dep ID] [--group G] [-y]` | `install_dependencies` | Installs the base packages (`core`, `gui`), or only what the given usages, dependencies or groups need (`--group all` for everything), with the distribution's package manager (root) |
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

Widgets only render and forward events; every decision (what to show, in
which order, with which state and text) is in Qt-free modules that the unit
tests exercise without a display.

| Layer | Module | Content | Tested without Qt |
|---|---|---|---|
| Navigation | `gui/navigation.py` | `PAGES` (id, icon, sidebar flag), `ALIASES` of the old page names, `resolve_page`, `page_header` (title, subtitle, purpose, numbered "What you can do here" steps) | yes |
| Help content | `gui/helpcontent.py` | `help_html(context)` (what / why / how / risks per page and wizard step, falling back to the page), glossary, FAQ, getting started, documentation links | yes |
| Page view models | `gui/pagemodels.py` | `OverviewModel` (key cards, configured usages from the journal, readiness checklist, score and top 3 actions), `AddKeyModel` (selection, interfaces, system support, suggested usages), `NewDeviceModel` (USB choices, entry, validation, warnings, udev preview, JSON), `catalog` (categories, search, per-key compatibility badges), `prerequisites`, `option_problems`, `PlanReview`, `result_lines`, `audit_groups`, `ScoreHistory`, `history_rows`, badges (text + symbol + color) | yes |
| Usage view model | `gui/viewmodels.py` | `WizardModel` (option values, visibility, raw options, CLI arguments without secrets), `device_details` (HTML), color tables | yes |
| Widgets | `gui/widgets.py` | Theme-aware style sheet, `FlowLayout`, `BadgeLabel`/`BadgeRow`, `Card`, `CtaCard`, `PageHeaderWidget`, `HelpPanel`, `CheckList`, `StepBar`, `StepWizard`, `EmptyState` | no |
| Views | `gui/main_window.py`, `gui/pages.py`, `gui/wizards.py`, `gui/wizard.py` | Window, pages, page wizards, usage wizard dialog | no |
| Helper | `gui/terminal.py` | Terminal emulator selection | yes |

### Main window

`MainWindow` has a sidebar (icon, title, subtitle per page; `Alt+1`..`Alt+9`),
a stack of pages in a splitter with the collapsible contextual **help
panel** (toolbar **Help** button or **F1**), a **Refresh** action (**F5**) and
a status bar (keys, configured usages, score, readiness, last refresh).
Every page has the same header: title, purpose and a numbered guide. The
help panel follows the page and, inside wizards, the current step
(`help.<page>.<step>` with a fallback to `help.<page>`). Only the visible
page is refreshed after a probe.

| Page (`--page`) | Content | Actions |
|---|---|---|
| Overview (`overview`; aliases `dashboard`, `summary`, `home`) | Key cards with capability badges, configured usages, system readiness, score, grade and the top 3 actions, empty states | Add a key, add a usage, run the security check, fix the system; per-action **Fix** |
| Add a key (`add-key`) | Wizard: plug in, identify (interfaces, capabilities, legend), system support, suggested usages | **Fix** per missing tool / udev / pcscd (terminal); unknown key → New device support; configure the selected usages one after the other |
| New device support (`new-device`, alias `add-device`; not in the sidebar) | Wizard: pick a USB device, describe it, protocols, review (JSON + udev rule) | Save to `devices.d` and reload the knowledge base, export the definition, install the udev rules |
| Add a usage (`add-usage`; aliases `usages`, `catalog`) | Catalogue by category with search, "possible now" filter, requirements and per-key compatibility badges | **Set up...** (usage wizard), advanced guided setup |
| Installed usages (`installed`) | One card per configured usage (from the journal): date, change sets, keys, test command | Test, Details, Reconfigure, Revert (confirmation, then `usage revert ID --yes` in a terminal) |
| Keys (`keys`; alias `devices`) | Device list ("all USB devices" option), HTML details | Refresh (forces a new probe), add support for an unknown device |
| Security check (`audit`; alias `security`) | Score, grade, score history trend, findings grouped by domain (failed first), finding explanation | "Only problems" filter, run again, **Fix...** opens the usage that fixes the finding |
| System readiness (`system`; alias `health`) | Checklist of dependencies, udev rules, services, with the exact command | **Fix** per item (terminal) |
| History (`history`; alias `journal`) | Journal entries, newest first, with their changes as child rows | Show / hide reverted entries |
| Settings (`settings`) | Language, tray autostart, notifications, refresh interval, advanced mode, local API port and token (password field with **Reveal**), user device definitions and their errors | Save, create a token |
| Help (`help`) | Getting started, glossary, FAQ, about | - |

The window subscribes to `DEVICES_REFRESHED` on the event bus and re-emits
it through a Qt signal, so the pages refresh in the GUI thread when a key
is plugged; it starts the `DeviceMonitor`. Each security check run is
appended to the score history (`~/.local/state/yubikey-linux/score-history.json`,
mode 0600, last 60 runs). `AdvancedSetupDialog` (catalogue button, or
`--advanced`) proposes the recommended sequence `fido2`, `openpgp`, `pam`,
`sudo-hardening`, `lock-on-removal`, `ssh`, `git-signing`, `sshd-hardening`,
`browser`, `sysctl-hardening`, `audit-rules`, `usbguard`, preselects none
(opt-in), then opens one wizard per selected usage.

### User device definitions

`devices/userdefs.py` adds definitions without changing the package:
`~/.config/yubikey-linux/devices.d/*.json` (the invoking user's, even under
sudo or pkexec) and `/etc/yubikey-linux/devices.d/*.json`. A file holds one
entry or `{"devices": [...]}`; `KnowledgeBase.load_with_user` validates each
entry against the full schema (`validate_entry`), prepends new ids,
replaces a built-in entry with the same id, lets a later directory win and
reports invalid files in `user_errors` instead of failing.
`Application.reload_knowledge()` applies a new definition without a
restart. VID:PID entries with a `product_regex` are preferred to plain
VID:PID entries and only match when the product string matches; this is
how the `arduino-hsm` prototype on the shared `1209:0001` test PID wins
over the generic SE050 product rule.

An entry may set `udev_access` (`hidraw`, the default of the built-in
entries; `usb_device`; or `none`), which `render_rules` honours. The New
device wizard computes it in `NewDeviceModel.udev_access()`: `none` for FIDO
and CCID devices (generic security-token rule, `pcscd`), `usb_device` for
vendor-class devices, and `hidraw` only for safe devices that need it. A
device exposing a HID boot keyboard or mouse (class 03, subclass 01,
protocol 01/02), or no FIDO / CCID / vendor interface, is flagged by
`input_risk()`; its hidraw nodes are opened only after the explicit
confirmation (`allow_raw_hid`), because a `uaccess` rule on a keyboard lets
every process of the session read keystrokes.

### Translated content

Audit checks and usage options declare English texts in code (they also feed
the CLI, the API and the JSON reports). `i18n/content.py` translates them for
the GUI by derived keys: `audit.check.<id>.title` / `.fix`,
`opt.<usage>.<option>.label` / `.help` and `opt.<usage>.<option>.c.<value>`
(human labels of choice values; technical values such as `sudo` or `ECCP256`
have none and are shown as is). A text is translated only when the English
catalog still holds exactly the text found in the code, so a text built at
run time or changed later is never replaced by a stale translation. Booleans
are shown as the localized "enabled" / "disabled". Plural-sensitive messages
use `ngettext(key, count)` with `.one` / `.other` keys (Russian adds `.few` /
`.many`; `plural_form()` holds the rules of the 11 languages).

### Usage wizard

`UsageWizard` is a dialog built on `StepWizard` (step bar, Back / Next,
per-step validation) with its own help panel (**?** / **F1**):

| Step | Content |
|---|---|
| Introduction | Title, description, state, prerequisites checklist (distribution, tools, compatible key, each with **Fix**), main risk of the usage |
| Options | One widget per visible `OptionSpec` (line edit, password field for secrets, check box, combo box, checkable list, spin box) with help, default value and an inline error; changing a choice or a boolean rebuilds the form so `depends_on` options appear or disappear; advanced options only in advanced mode; Next is refused while a field is invalid |
| Review the changes | `PlanReview`: how it will run (directly or in a terminal, root or not), files with diffs, commands, manual steps, warnings, the rollback guarantee |
| Apply | Progress, then the outcome, transaction id or error |
| Test & finish | Test results, what changed, the test and revert commands, **Open history** |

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
| Overview | Start the GUI (`python -m yubikey_linux gui`) in a new session (`Popen(start_new_session=True)`) |
| Add a key / Add a usage / Installed usages | Start the GUI with `--page add-key`, `--page add-usage`, `--page installed` |
| Security check | Start the GUI with `--page audit` |
| Devices | Submenu with the plugged security devices (`devices(probe=False)`: no tool spawned); an entry opens the Keys page |
| System readiness | Start the GUI with `--page system` |
| Advanced setup | Start the GUI with `--advanced` |
| Refresh | Rebuild the menu |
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
