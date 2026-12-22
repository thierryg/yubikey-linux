# Design Patterns

The code base is small (about 9,700 lines of Python) but has many variation
points: five device families, four distribution families, two init systems,
29 usages, 54 audit checks, four front ends and eleven languages. Each
variation point is isolated behind a well-known pattern so that adding a
case never touches the generic code. This chapter lists every pattern that
is really used, where, and why.

## Pattern map

| Pattern | Classes and functions | Why |
|---|---|---|
| Facade and composition root | `app.Application` | One object wires every service and exposes the operations of the front ends; front ends stay thin and consistent |
| Strategy | `core.runner.CommandRunner` (`SubprocessRunner`, `DryRunRunner`, `ScriptedRunner`); `system.packages.PackageManager` (`AptManager`, `DnfManager`, `RhelDnfManager`, `EmergeManager`); `devices.providers.base.DeviceProvider`; `audit.model.Check` | Interchangeable algorithms behind one interface: real versus simulated execution, one package manager per family, one probe per tool, one rule per check |
| Template Method | `usages.base.Usage.plan` and `Usage.status`; `audit.model.Check.run`; `devices.providers.base.DeviceProvider.safe_probe` | The invariant workflow (parse, validate, build, sanitize; evaluate and convert errors) lives in the base class; subclasses fill hooks |
| Command | `core.transaction.Change` and its subclasses | Every modification is an object that can be described, previewed, applied and rolled back |
| Memento | `Change.to_record`, `change_from_record`, `Journal` | The undo data is serialized so another process can revert later |
| Unit of Work | `core.transaction.Transaction`, `Plan` | All changes of a plan succeed or are rolled back in reverse order |
| Chain of Responsibility | `devices.identify.Identifier` subclasses in `IdentificationChain` | Identification rules from the most to the least precise; new rules are inserted without touching the others |
| Observer (publish/subscribe) | `core.events.EventBus`, `devices.inventory.DeviceMonitor` | Producers (monitor, transactions) do not know consumers (tray, GUI, CLI watch) |
| Registry and plugin | `ProviderRegistry` (plus the `yubikey_linux.providers` entry-point group), `UsageRegistry`, `default_checks()` | Discoverable, ordered sets of extensions; third-party providers load without code changes |
| Repository | `devices.knowledge.KnowledgeBase`, `system.dependencies.DependencyCatalog`, `core.settings.SettingsStore`, `Journal` | Typed, validated access to JSON data; the rest of the code never parses JSON files |
| Adapter | `YkmanProvider`, `GpgCardProvider`, `Fido2Provider`, `Pkcs11Provider`, `YubiHsmProvider`; `gui.qt` shim | Turn the text output of external tools (or an HTTP status page) into the domain model; hide PyQt5/PyQt6 differences |
| Factory | `system.packages.package_manager_for`, `devices.providers.base.default_registry`, `usages.registry.default_usages`, `ProviderRegistry.create`, `change_from_record` | Centralize the choice of concrete classes |
| Null object and dry run | `core.runner.DryRunRunner` | Record commands instead of running them while keeping the same interface |
| Composite (aggregate) | `devices.model.SecurityDevice` with its `ProviderReport` list and `CapabilitySet` | One device view aggregating the facts of sysfs, the knowledge base and every provider |
| Model-View-ViewModel | `gui.viewmodels` (`DeviceRow`, `UsageRow`, `WizardModel`, `DashboardModel`) | Presentation logic in plain Python, unit-testable without Qt |
| Declarative specification | `usages.base.OptionSpec` | Front ends render options generically (CLI flags, terminal prompts, Qt widgets, JSON) |
| Managed block | `core.managed_block` with `ManagedBlockChange` | Own a delimited region of a file the tool does not own, never the whole file |
| Pure function core | `managed_block`, `pam.module_line`, `pam.control_for`, `openpgp.card_edit_script`, `udev.render_rules`, every `parse_*` | Text-in, text-out logic is exhaustively unit-tested without I/O |

The rest of the chapter gives the essential excerpt of each pattern.

## Facade and composition root

`Application.__init__` is the only place where concrete services are chosen
and wired. Everything can be injected, which is what the tests do.

```python
class Application:
    def __init__(self, runner=None, settings_store=None,
                 sysfs_usb="/sys/bus/usb/devices", sysfs_tpm="/sys/class/tpm",
                 os_release=None, usages=None, providers=None,
                 journal_path=None, dry_run=False):
        real = runner or SubprocessRunner()
        self.runner = DryRunRunner(real) if dry_run else real
        self.probe_runner = real          # probes always see the real system
        ...
        reg = providers or default_registry()
        reg.load_entry_points()
        self.inventory = DeviceInventory(self.enumerator, self.kb, reg.create(real),
                                         TpmDetector(sysfs_tpm), IdentificationChain(self.kb))
```

The facade exposes `health`, `devices`, `device`, `context`, `usage`, `plan`,
`apply`, `test`, `revert`, `audit` and `save_settings`. Note the two runners:
`runner` (possibly a `DryRunRunner`) is used to apply changes, while
`probe_runner` is always the real runner so that a dry run still reads the
real state of the host.

## Strategy

### Command runner

```python
class CommandRunner(abc.ABC):
    @abc.abstractmethod
    def run(self, spec: CommandSpec) -> CommandResult: ...
    @abc.abstractmethod
    def which(self, program: str) -> Optional[str]: ...
```

`SubprocessRunner` executes for real, `DryRunRunner` records, and
`ScriptedRunner` answers from a table keyed by the longest matching argv
prefix. Every module that talks to an external tool receives a runner, never
calls `subprocess` itself. This is the single seam that makes the whole
package testable on any machine.

### Package managers

`PackageManager` declares `is_installed`, `install_command`,
`remove_command`, `refresh_command`, `is_available`, and implements
`resolve` and `missing` on top of them. The family-specific subclasses only
differ in the commands they run (chapter 4).

### Providers and checks

`DeviceProvider.applies_to` / `probe` and `Check.evaluate` are strategies
selected at run time by the device or by the domain filter.

## Template Method

### Usage workflow

```python
def plan(self, ctx, raw):
    opts = self.parse_options(ctx, raw)          # coerce + defaults + required
    self.validate(ctx, opts)                     # hook
    plan = self.build_plan(ctx, opts)            # hook (abstract)
    plan.options = {k: v for k, v in opts.items()
                    if not any(s.name == k and s.kind == "secret"
                               for s in self.options(ctx))}
    return plan
```

`Usage.status` is a second template method: it checks the distribution
family, the dependencies, the devices and calls the `is_configured` hook, and
returns one of five states (chapter 6).

### Safe execution wrappers

`Check.run` calls `evaluate` and converts any exception into a finding with
status `error`; `DeviceProvider.safe_probe` calls `probe` and converts any
exception into a report error. A broken check or provider never breaks the
dashboard or the device list.

## Command, Memento and Unit of Work

```python
class Change(abc.ABC):
    requires_root: bool = False
    def describe(self) -> str: ...          # one line
    def preview(self) -> str: ...           # unified diff for files
    def apply(self, runner) -> None: ...    # must store what rollback needs
    def rollback(self, runner) -> None: ... # idempotent
    def to_record(self) -> dict: ...        # memento for the journal
```

A `Plan` is an ordered list of changes plus warnings and manual steps. A
`Transaction` applies them; on the first failure it rolls back what was
applied, newest first, and raises `TransactionError(rolled_back=...)`. On
success it appends one entry with the mementos to the `Journal`.
`change_from_record` is the inverse factory used by `revert_entry`. The
details, the journal format and the sequence diagram are in chapter 3.

## Chain of Responsibility

```python
class IdentificationChain:
    def __init__(self, kb, identifiers=None):
        self.identifiers = list(identifiers) if identifiers is not None else [
            VidPidIdentifier(), ProductStringIdentifier(),
            VendorIdentifier(), InterfaceClassIdentifier()]

    def identify(self, dev):
        for ident in self.identifiers:
            result = ident.identify(dev, self.kb)
            if result is not None:
                return result
        return Identification(vendor, model, "unknown", "none")
```

`add(identifier, index=None)` inserts a custom link, by default just before
the generic interface-class rule.

## Observer

`EventBus.subscribe(topic, handler)` returns an unsubscribe function;
`publish(topic, **payload)` delivers synchronously to the subscribers of the
topic and of `"*"`, isolating failures (a raising handler is logged and the
others still run). `DeviceMonitor` is the main producer; the tray, the main
window and `devices --watch` are consumers. Because delivery happens in the
monitor thread, Qt consumers re-emit the event through a Qt signal:

```python
self.devices_changed.connect(self.refresh_devices)      # queued into the GUI thread
app.bus.subscribe(DEVICES_REFRESHED, lambda e: self.devices_changed.emit())
```

## Registry and plugin

* `ProviderRegistry.register` (usable as a class decorator), `names`,
  `create(runner, only=None)` and `load_entry_points(group="yubikey_linux.providers")`.
  `pyproject.toml` declares the group so that a third-party distribution can
  add `acme = "acme_ykl.provider:AcmeProvider"`.
* `UsageRegistry` keeps registration order (the order shown to the
  operator) and rejects duplicated or empty ids.
* `Auditor` rejects duplicated check ids at construction time.

## Repository

`KnowledgeBase.load` validates `devices.json` (unique ids, known categories,
known capability names, compilable regular expressions) and offers
`by_vid_pid`, `by_vendor`, `by_product`, `by_atr`, `vendor_name`, `get`.
`DependencyCatalog` offers `get`, `groups`, `all_packages`. `SettingsStore`
and `Journal` hide their JSON files and tolerate corruption (defaults or an
empty list plus a warning).

## Adapter

Each provider adapts one tool's output format:

| Adapter | Source format | Parser |
|---|---|---|
| `YkmanProvider` | `ykman info`, `ykman list --serials`, `ykman piv info` (text) | `parse_info`, `parse_piv_info` |
| `GpgCardProvider` | `gpg --card-status --with-colons` (colon records) | `parse_card_status` |
| `Fido2Provider` | `fido2-token -I /dev/hidrawN` (key: value) | `parse_info`, `pin_state` |
| `Pkcs11Provider` | `pkcs11-tool -L` (indented text) | `parse_slots` |
| `YubiHsmProvider` | `GET http://127.0.0.1:12345/connector/status` (key=value) | `parse_status` |

`gui/qt.py` adapts two bindings: it imports PyQt6 first then PyQt5, exposes
`QtCore`, `QtGui`, `QtWidgets`, `Signal`, `QT_API`, and provides `exec_` and
`enum` helpers that hide the Qt 5 and Qt 6 enum scoping differences.

## Factory

```python
_REGISTRY = {"debian": AptManager, "fedora": DnfManager,
             "rhel": RhelDnfManager, "gentoo": EmergeManager}

def package_manager_for(distro, runner):
    cls = _REGISTRY.get(distro.family)
    if cls is None:
        raise UnsupportedError(f"unsupported distribution: {distro.pretty_name}", ...)
    return cls(runner)
```

`default_registry()`, `default_usages()` and `default_checks()` are the
factories of the built-in extension sets; `change_from_record` rebuilds a
change of the right class from its memento.

## Null object and dry run

```python
class DryRunRunner(CommandRunner):
    def run(self, spec):
        self.recorded.append(redact(spec.argv, spec.secrets))
        return CommandResult(tuple(redact(spec.argv, spec.secrets)), 0, "", "")
```

The dry run is a property of the whole apply, not only of the runner:
in dry-run mode `Application.apply` does not create a `Transaction`. It
sends every change that carries an argument vector (`argv`, the command
changes) to the `DryRunRunner` and records every other change (file and
block changes, domain changes) as the pseudo-command `["#", describe()]`.
Nothing is executed, no file is written and no journal entry is created;
`yubikey-linux --dry-run usage apply ...` prints the recorded list. Change
`apply` methods are never called, so a change that parses a command's
output (such as `CaptureToFileChange`) cannot fail on the empty output of
the null runner.

## Model-View-ViewModel

`gui/viewmodels.py` imports nothing from Qt. `WizardModel` keeps the option
values, computes `visible()` options from `OptionSpec.visible` and the
advanced flag, and produces `raw()` values and `cli_args()` for the terminal
fallback. `DashboardModel.from_report` turns an `AuditReport` into rows with
colors. The widgets in `main_window.py` and `wizard.py` only bind those
values to Qt objects (chapter 8).

## Declarative option specification

`OptionSpec(name, kind, label, help, default, choices, required, advanced,
depends_on)` drives four renderings without any usage-specific front-end
code: CLI `-o key=value` coercion (`coerce`), the terminal wizard prompts,
the Qt widgets (`_widget_for`) and the JSON returned by the API
(`OptionSpec.to_dict`).

## Managed blocks in foreign files

The tool owns *regions*, not files, whenever a file belongs to the
distribution or the user (`/etc/pam.d/sudo`, `~/.ssh/config`,
`~/.gnupg/gpg-agent.conf`, `.sops.yaml`, `~/.rpmmacros`...):

```text
# BEGIN yubikey-linux:pam-u2f
# key_and_password, fallback=yes -- managed by yubikey-linux
auth required pam_u2f.so authfile=/etc/Yubico/u2f_keys origin=pam://yubikey-linux appid=pam://yubikey-linux cue nouserok
# END yubikey-linux:pam-u2f
```

Files the tool creates from scratch (drop-ins such as
`/etc/sudoers.d/50-yubikey-linux`, `/etc/sysctl.d/90-yubikey-linux-hardening.conf`,
generated udev rules) are written whole with `FileContentChange`. Chapter 3
details the block format and its corruption handling.
