# Extending and Testing

This chapter is the maintainer's guide: where each kind of extension plugs
in, what it must respect, and how the code base is tested without hardware,
without root and without touching the developer's machine.

## Extension points

| Extension | Mechanism | Files to change | Chapter |
|---|---|---|---|
| Device provider | `DeviceProvider` subclass, registered built-in or through the `yubikey_linux.providers` entry point group | `devices/providers/`, or a separate distribution | 5 |
| Known device | Entry in the knowledge base | `data/devices.json` | 5 |
| Usage | `Usage` subclass registered in `default_usages()` | `usages/`, `usages/registry.py`, catalogs | 6 |
| Change type | `Change` subclass (apply, rollback, record, describe, preview) | `core/transaction.py` and `change_from_record` for the record type | 3 |
| Audit check | `Check` subclass or generic check instance in `default_checks()` | `audit/checks.py` | 7 |
| Dependency | Catalogue entry with probe and per-family packages | `data/dependencies.json` | 4 |
| Language | Catalog file and `LANGUAGES` entry | `i18n/` | 10 |
| Distribution family | Family mapping, package manager strategy, catalogue packages, installer | `system/distro.py`, `system/packages.py`, `data/dependencies.json`, `scripts/*.sh` | 4, 11 |
| API route | Handler in `build_router` | `api/server.py`, `docs/api/openapi.yaml` | 9 |

### Adding a provider as a plugin

A third-party distribution can add a provider without modifying the
package (chapter 5 shows the class):

```toml
# pyproject.toml of the plugin distribution
[project]
name = "ykl-acme"
version = "0.1.0"
dependencies = []

[project.entry-points."yubikey_linux.providers"]
acme = "ykl_acme.provider:AcmeProvider"
```

At start-up `Application` calls `ProviderRegistry.load_entry_points()`;
each entry point is loaded and registered under its class's `name` after
the built-in providers, so it probes last and sees their results through
the capability set (a plugin using a built-in name replaces that provider
in place). A plugin that fails to import, or whose class has no `name`, is
logged as a warning and skipped. The registry does not check that the
loaded object is a `DeviceProvider` subclass: that is the plugin author's
responsibility.

### Adding a usage

1. **Create the class** in `usages/` (a new module, or the module of its
   group):

   ```python
   from ..core.errors import ValidationError
   from ..core.fsutil import read_text
   from ..core.transaction import ManagedBlockChange, Plan
   from .base import CheckResult, OptionSpec, Usage


   class AcmeVpnUsage(Usage):
       id = "acme-vpn"
       title_key = "usage.acme-vpn.title"
       description_key = "usage.acme-vpn.description"
       group = "network"
       required_dependencies = ("acme-vpn",)
       required_capabilities = ("piv",)

       def options(self, ctx=None):
           return [
               OptionSpec("profile", "path", "Profile", "VPN profile to edit.", "~/acme.conf"),
               OptionSpec("slot", "choice", "PIV slot", "", "9a", ("9a", "9d"), advanced=True),
           ]

       def validate(self, ctx, opts):
           if not ctx.exists(opts["profile"]):
               raise ValidationError(f"{opts['profile']} does not exist")

       def build_plan(self, ctx, opts):
           plan = Plan(self.id, "token-backed Acme VPN profile")
           plan.changes.append(ManagedBlockChange(opts["profile"], "acme-pkcs11",
                                                  f"pkcs11-slot {opts['slot']}\n", mode=0o600))
           plan.manual_steps.append("Restart the Acme VPN client.")
           return plan

       def tests(self, ctx, opts):
           return [CheckResult("profile references the token",
                               "pkcs11-slot" in (read_text(opts["profile"]) or ""))]
   ```

2. **Use the existing change types** (`FileContentChange`,
   `ManagedBlockChange`, `CommandChange` with `undo`, `CaptureToFileChange`)
   so that apply, rollback, journal and revert come for free. Flag commands
   that prompt (`interactive=True`) and system paths
   (`requires_root=True`); register secrets (`secrets=[...]`) and pass them
   with `input_text`.
3. **Add guards** for anything that could lock the operator out or destroy
   data (`SafetyError`, with a `force` advanced option when an override is
   legitimate).
4. **Register** the class in `usages/registry.py` (`default_usages()`): the
   position is the display order.
5. **Translate** the title and description keys in all eleven catalogs and
   run `scripts/check-i18n.py`.
6. **Declare dependencies** in `data/dependencies.json` if the tool is new,
   with packages for every family.
7. **Link the audit**: set `usage="acme-vpn"` on the checks it remediates.
8. **Test** with `helpers_usages.ctx` and a `ScriptedRunner` (below):
   option parsing, validation errors, plan content, guards, `tests`, and a
   real transaction with rollback in `tmp_path`.

No front-end change is needed: the CLI, the wizards, the GUI and the API
discover the usage through the registry and render its option
specifications.

### Adding a distribution family

1. Map the `ID` and `ID_LIKE` tokens to the new family in
   `system/distro.py` (`_ID_TO_FAMILY`, `FAMILIES`).
2. Add a `PackageManager` strategy (`is_installed`, `install_command`,
   `remove_command`, `refresh_command`) and register it for the family in
   `system/packages.py`.
3. Add the family's package names to every entry of
   `data/dependencies.json` (an empty list documents "not packaged").
4. Extend `install.sh` (`detect_distro`, `pm_refresh`, `pm_install`,
   `pm_installed`) and `uninstall.sh` (package removal).
5. Review the distribution-specific branches in usages (PAM files of the
   display managers, `sshd` unit name, initramfs notes for LUKS).
6. Add a target to `tests/docker/targets.conf`.

## Test architecture

### Principles

* **No hardware, no root, no network.** Every external effect goes through
  an injectable seam: the `CommandRunner` for processes, path parameters for
  sysfs and `/etc` files, `AuditEnv` callables for audit reads,
  `SettingsStore` and `journal_path` for state.
* **No writes outside `tmp_path`.** Tests that apply transactions do so on
  files under pytest's temporary directory.
* **No bytecode.** `tests/conftest.py` sets `sys.dont_write_bytecode`; the
  documented command lines use `python3 -B` and `-p no:cacheprovider`, so a
  test run leaves the tree unchanged.
* **Real tool output.** Parsers are tested against captured outputs of the
  real tools in `tests/fixtures/tools/` (`ykman info` for a YubiKey 5C 5.7.1,
  5 NFC 5.4.3, Security Key 5.1.2 and YubiKey 4 4.3.4; `ykman piv info`;
  `fido2-token -I` with and without PIN; `fido2-token -L`;
  `gpg --card-status --with-colons`; `pkcs11-tool -L`; yubihsm-connector
  status OK and without device).

### Seams and fakes

| Fake | Module | Replaces |
|---|---|---|
| `ScriptedRunner` | `core/runner.py` | Any external command: responses selected by the longest matching argv prefix; `which` answers for the registered programs; `calls` records every `CommandSpec` (to assert on argv, `input_text`, timeouts and secrets) |
| `DryRunRunner` | `core/runner.py` | Records commands, returns success |
| fake sysfs | `helpers_core.sysfs_device`, `write_tree` | `/sys/bus/usb/devices` and `/sys/class/tpm` trees with attributes, interfaces, HID report descriptors and hidraw children |
| `FakeFS` | `helpers_core.py` | `read` and `exists` callables for `AuditEnv`, with glob support |
| builders | `helpers_core.usb`, `security_device`, `iface`; `helpers_usages.device`, `user`, `ctx`, `distro`, `deps` | Domain objects in one line |
| `gpg_runner` | `helpers_usages.py` | A scripted GnuPG with or without keys on the card |
| `FakeApp`, `FakeArgs` | `helpers_usages.py` | Facade and parsed arguments for CLI tests |
| HID descriptors | `FIDO_DESCRIPTOR`, `KEYBOARD_DESCRIPTOR` | Minimal report descriptors |

Example: probing a YubiKey with captured output.

```python
from helpers_core import security_device, tool_output
from yubikey_linux.core.runner import ScriptedRunner
from yubikey_linux.devices.providers.ykman import YkmanProvider


def test_ykman_reports_disabled_otp():
    runner = (ScriptedRunner()
              .add(["ykman", "list", "--serials"], "23456789\n")
              .add(["ykman", "--device", "23456789", "info"], tool_output("ykman_info_5c_571.txt")))
    rep = YkmanProvider(runner).probe(security_device())
    assert rep.properties["firmware"] == "5.7.1"
    assert rep.capabilities.state("otp_yubico").value == "unavailable"
    assert not rep.errors
```

Example: a whole `Application` on a fake system.

```python
app = Application(runner=ScriptedRunner(), settings_store=SettingsStore(tmp_path / "settings.json"),
                  sysfs_usb=str(tmp_path / "sys" / "usb"), sysfs_tpm=str(tmp_path / "sys" / "tpm"),
                  os_release=str(tmp_path / "os-release"), journal_path=tmp_path / "journal.json")
```

### Test suite

`tests/unit/` holds 55 test modules, roughly one per source module (named
`test_PACKAGE_MODULE.py`) plus the two helper modules. At the time of
writing the suite contains about 2,600 tests (`make test`), including
regression tests for the root launcher command line, operator ownership
and `run_as` (`test_core_privileges_root.py`) and for revert failures and
mementos (`test_core_transaction_memento.py`):

```bash
cd yubikey-linux
make test
# equivalent to:
PYTHONPATH=src python3 -B -m pytest -q -p no:cacheprovider tests/unit
```

| Area | Modules | Focus |
|---|---|---|
| Core | `test_core_*` (10) | Capability merge, errors, events, file helpers, logging redaction, managed blocks, runner (timeouts, redaction, missing programs), settings validation, transactions, mementos and rollback |
| Devices | `test_devices_*` (13) | HID parsing, sysfs enumeration, knowledge-base validation, identification chain, inventory cache and monitor, each provider against captured outputs, TPM |
| System | `test_system_*` (9) | Distribution detection, desktops, package managers, dependency catalogue, data files, udev rendering, services, privileges, autostart |
| Usages | `test_usage_*` (13) | Option parsing, validation, plans and guards for every usage, real transactions with rollback |
| Audit | `test_audit_*` (3) | Scoring, grades, each check's pass, warn, fail and not-applicable paths |
| Front ends | `test_cli_*`, `test_api`, `test_gui_viewmodels`, `test_app`, `test_i18n` | CLI commands and exit codes, the API over a real loopback socket (token, Origin, Host, limits, error mapping), view models without Qt, the facade, translations |

### Other test layers

| Layer | Command | What it adds |
|---|---|---|
| Lint | `make lint` | `ruff`, syntax check of every module, `bash -n` on scripts |
| CTest | `cmake -S . -B build && ctest --test-dir build` | Unit tests plus CLI smoke tests (`--version`, `udev render`, package resolution for every family) |
| Docker bench | `make docker-test` or `tests/docker/run.sh [target...]` | Installer, CLI, real transactions and uninstaller on seven distributions (chapter 11) |
| Manual | on hardware | Enrollment, PIN and touch prompts, PAM logins, SSH with FIDO keys, hot-plug, GUI terminal flows |

## Contribution checklist

| Check | Command |
|---|---|
| Unit tests pass | `make test` |
| Lint passes | `make lint` |
| Translations consistent | `python3 -B scripts/check-i18n.py` |
| No bytecode in the tree | `find . -name __pycache__` prints nothing |
| Installer still works | `tests/docker/run.sh debian12 fedora42` (at least one Debian and one RPM target) |
| Documentation updated | Bible, architecture chapters, `docs/api/openapi.yaml` for API changes; `make docs` |
