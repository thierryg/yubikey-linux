"""``yubikey-linux`` command-line interface.

Sub-commands (``yubikey-linux COMMAND --help`` for details)::

    doctor                       start-up self check (dependencies, udev, pcscd)
    devices [--all] [--watch]    detected devices (lsusb-like), live refresh
    device ID                    details, capabilities and objects of one device
    audit [--domain D]           security posture dashboard with score
    usages                       configurable usages and their state
    usage show|plan|apply|test|revert ID [-o key=value ...]
    wizard [ID]                  interactive guided configuration (terminal)
    deps check|packages|install  dependency management (install: base packages only;
                                 --usage ID, --dep ID or --group G for the rest)
    udev status|install|remove   udev rules
    autostart enable|disable|status
    journal                      applied change sets
    language [CODE]              list or set the interface language
    api serve                    local HTTP API (127.0.0.1)
    gui [--advanced] / tray      graphical front ends

Exit codes: 0 success, 1 generic error, 2 invalid input, 3 missing dependency,
4 command failure, 5 permission denied, 6 device error, 7 unsupported,
8 configuration error, 9 transaction rolled back, 10 refused by a safety guard,
130 interrupted.
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
import time
from typing import Any, Dict, List, Optional, Sequence

from .. import APP_NAME, __version__
from ..core.capability import CapabilityState
from ..core.errors import PermissionDeniedError, ValidationError, YklError
from ..core.events import DEVICE_ADDED, DEVICE_REMOVED
from ..core.logsetup import setup_logging
from ..i18n import LANGUAGES, _
from ..system.privileges import elevate_argv, is_root, root_command
from .render import color, dump_json, table, use_color


def parse_kv(items: Optional[Sequence[str]]) -> Dict[str, str]:
    """``["a=1", "b=x,y"]`` -> ``{"a": "1", "b": "x,y"}``."""
    out: Dict[str, str] = {}
    for it in items or []:
        if "=" not in it:
            raise ValidationError(f"option '{it}' must be key=value")
        k, v = it.split("=", 1)
        out[k.strip()] = v
    return out


def build_parser() -> argparse.ArgumentParser:
    """Argument parser (exposed for tests and man-page generation)."""
    p = argparse.ArgumentParser(prog="yubikey-linux", description=APP_NAME)
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("-v", "--verbose", action="count", default=0, help="-v info, -vv debug")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--dry-run", action="store_true", help="show commands instead of running them")
    p.add_argument("--lang", help="interface language for this run")
    sub = p.add_subparsers(dest="command", metavar="COMMAND")

    sub.add_parser("doctor", help="check dependencies, udev rules and services")
    d = sub.add_parser("devices", help="list devices")
    d.add_argument("--all", action="store_true", help="every USB device (lsusb view)")
    d.add_argument("--watch", action="store_true", help="refresh on plug/unplug (Ctrl-C to stop)")
    d.add_argument("--no-probe", action="store_true", help="skip tool probes (fast)")
    d.add_argument("--interval", type=float, default=None, help="poll interval for --watch")
    dv = sub.add_parser("device", help="show one device")
    dv.add_argument("id", help="device id, serial or prefix")

    a = sub.add_parser("audit", help="security posture dashboard")
    a.add_argument("--domain", action="append", help="restrict to a domain (repeatable)")
    a.add_argument("--failed", action="store_true", help="only failed/warned checks")

    sub.add_parser("usages", help="list usages and their state")
    u = sub.add_parser("usage", help="work with one usage")
    u.add_argument("action", choices=["show", "plan", "apply", "test", "revert"])
    u.add_argument("id")
    u.add_argument("-o", "--opt", action="append", metavar="KEY=VALUE", help="usage option (repeatable)")
    u.add_argument("-y", "--yes", action="store_true", help="do not ask for confirmation")
    u.add_argument("--user", help="target user (default: invoking user)")
    w = sub.add_parser("wizard", help="interactive guided configuration")
    w.add_argument("id", nargs="?")
    w.add_argument("--advanced", action="store_true", help="show advanced options")

    dp = sub.add_parser("deps", help="dependencies")
    dp.add_argument("action", choices=["check", "packages", "resolve", "install"])
    dp.add_argument("--family", help="override the distribution family (packages)")
    dp.add_argument("--group", action="append", help="restrict to a group (repeatable; install: 'all' for every group)")
    dp.add_argument("--usage", action="append", help="install: only what this usage needs (repeatable)")
    dp.add_argument("--dep", action="append", help="install: only this dependency (repeatable)")
    dp.add_argument("--missing", action="store_true", help="packages: only missing ones")
    dp.add_argument("-y", "--yes", action="store_true")

    ud = sub.add_parser("udev", help="udev rules")
    ud.add_argument("action", choices=["status", "install", "remove", "render"])
    ud.add_argument("-y", "--yes", action="store_true")
    au = sub.add_parser("autostart", help="tray icon at login")
    au.add_argument("action", choices=["enable", "disable", "status"])
    j = sub.add_parser("journal", help="applied change sets")
    j.add_argument("--all", action="store_true", help="include reverted entries")
    j.add_argument("--revert-all", action="store_true", help="revert every active change set")
    lg = sub.add_parser("language", help="list or set the language")
    lg.add_argument("code", nargs="?")
    ap = sub.add_parser("api", help="local HTTP API")
    ap.add_argument("action", choices=["serve", "token"])
    ap.add_argument("--port", type=int)
    g = sub.add_parser("gui", help="graphical configurator")
    g.add_argument("--advanced", action="store_true", help="advanced guided mode")
    g.add_argument("--page", help="open a page: overview, add-key, add-usage, installed, keys, audit, system, "
                   "history, settings, help, new-device (old names dashboard, devices, usages, health, "
                   "journal still work)")
    sub.add_parser("tray", help="system tray icon")
    return p


#: Harmless groups installed by a bare ``deps install``; everything else is on demand.
BASE_GROUPS = ("core", "gui")


class Cli:
    """Command implementations (one method per sub-command)."""

    def __init__(self, args: argparse.Namespace, app=None, out=sys.stdout, err=sys.stderr,
                 input_fn=input, secret_fn=getpass.getpass) -> None:
        self.args = args
        self.out, self.err = out, err
        self.input, self.secret = input_fn, secret_fn
        self.colors = use_color(out) and not args.json
        if app is None:
            from ..app import Application
            app = Application(dry_run=args.dry_run)
        self.app = app
        if args.lang:
            self.app.translator.set_language(args.lang)

    # ---- helpers ---------------------------------------------------------
    def p(self, text: str = "") -> None:
        print(text, file=self.out)

    def c(self, text: str, key: str) -> str:
        return color(text, key, self.colors)

    def emit(self, data: Any, text: str) -> None:
        self.p(dump_json(data) if self.args.json else text)

    def confirm(self, question: str) -> bool:
        if getattr(self.args, "yes", False):
            return True
        if not sys.stdin.isatty() and self.input is input:
            raise ValidationError("confirmation required: re-run with --yes")
        return self.input(f"{question} [y/N] ").strip().lower() in ("y", "yes", "o", "oui", "j", "ja", "s", "si", "sí")

    def run(self) -> int:
        cmd = self.args.command or "doctor"
        return getattr(self, "cmd_" + cmd.replace("-", "_"))()

    # ---- doctor ----------------------------------------------------------
    def cmd_doctor(self) -> int:
        h = self.app.health()
        if self.args.json:
            self.p(dump_json(h.to_dict()))
            return 0 if h.ok else 1
        self.p(f"{APP_NAME} {__version__}")
        self.p(_("doctor.platform", distro=h.distro.pretty_name, family=h.distro.family,
                 desktop=h.desktop.name, session=h.desktop.session_type))
        if h.desktop.tray_hint:
            self.p("  " + self.c(h.desktop.tray_hint, "warn"))
        rows = [(s.dependency.id, self.c(_("state.present") if s.present else _("state.missing"),
                                         "ok" if s.present else ("fail" if s.dependency.required else "warn")),
                 s.dependency.group, s.location or ", ".join(s.dependency.used_by)) for s in h.deps.statuses]
        self.p("\n" + table([_("col.dependency"), _("col.state"), _("col.group"), _("col.detail")], rows))
        self.p("\n" + _("doctor.udev", state=self.c(_("state.ok") if h.udev.ok else _("state.missing"),
                                                       "ok" if h.udev.ok else "fail")))
        for s in h.services:
            self.p(_("doctor.service", name=s["name"], active=s["active"], enabled=s["enabled"]))
        if h.issues:
            self.p("\n" + _("doctor.issues"))
            for i in h.issues:
                self.p("  - " + self.c(i, "fail"))
            missing = h.deps.packages_to_install(h.distro.family)
            if missing:
                self.p(_("doctor.fix_hint"))
        else:
            self.p("\n" + self.c(_("doctor.all_good"), "ok"))
        return 0 if h.ok else 1

    # ---- devices ---------------------------------------------------------
    def _device_rows(self, devs) -> List[List[str]]:
        rows = []
        for d in devs:
            caps = [c.name for c in d.capabilities.items.values() if c.state is CapabilityState.AVAILABLE]
            line = f"{d.usb.busnum:03d}:{d.usb.devnum:03d}" if d.usb else d.transport
            rows.append([line, f"{d.usb.vid}:{d.usb.pid}" if d.usb else "-", d.vendor, d.model,
                         _("category." + d.category), d.firmware, d.serial, ",".join(caps)])
        return rows

    def cmd_devices(self) -> int:
        args = self.args
        if args.watch:
            return self._watch()
        devs = self.app.devices(probe=not args.no_probe, include_all=args.all)
        if args.json:
            self.p(dump_json([d.to_dict(full=not args.no_probe) for d in devs]))
            return 0
        if not devs:
            self.p(_("devices.none"))
            return 0
        self.p(table([_("col.bus"), "ID", _("col.vendor"), _("col.model"), _("col.category"), _("col.firmware"),
                      _("col.serial"), _("col.capabilities")], self._device_rows(devs)))
        for d in devs:
            for r in d.reports:
                for adv in r.properties.get("advisories", []):
                    self.p(self.c(f"! {d.model}: {adv['id']} -- {adv['title']}", "fail"))
        return 0

    def _watch(self) -> int:
        bus, mon = self.app.bus, self.app.monitor
        if self.args.interval:
            mon.interval = self.args.interval
        bus.subscribe(DEVICE_ADDED, lambda e: self.p(self.c("+ " + e.payload["line"], "ok")))
        bus.subscribe(DEVICE_REMOVED, lambda e: self.p(self.c("- " + e.payload["line"], "warn")))
        for d in self.app.devices(probe=False):
            self.p("  " + (d.usb.lsusb_line() if d.usb else d.model))
        self.p(_("devices.watching"))
        mon.start()
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            mon.stop()
        return 0

    def cmd_device(self) -> int:
        d = self.app.device(self.args.id)
        if d is None:
            raise ValidationError(f"device not found: {self.args.id}", hint="yubikey-linux devices --all")
        if self.args.json:
            self.p(dump_json(d.to_dict()))
            return 0
        self.p(f"{d.vendor} {d.model}  [{_('category.' + d.category)}]")
        self.p(f"  id: {d.id}\n  firmware: {d.firmware or '-'}  serial: {d.serial or '-'}  "
               f"identified by: {d.confidence}")
        if d.usb:
            self.p(f"  {d.usb.lsusb_line()}\n  interfaces: {', '.join(d.usb.interface_kinds)}  "
                   f"hidraw: {', '.join(d.usb.hidraw) or '-'}")
        if d.notes:
            self.p(f"  notes: {d.notes}")
        self.p("\n" + table([_("col.capability"), _("col.state"), _("col.source"), _("col.detail")],
                            [[c.name, self.c(_("capstate." + c.state.value), c.state.value), c.source, c.detail]
                             for c in d.capabilities.items.values()]))
        objs = d.objects
        if objs:
            self.p("\n" + _("device.objects"))
            for o in objs:
                self.p("  - " + ", ".join(f"{k}={v}" for k, v in o.items() if v))
        for r in d.reports:
            for e in r.errors:
                self.p(self.c(f"  [{r.provider}] {e}", "warn"))
        return 0

    # ---- audit -----------------------------------------------------------
    def cmd_audit(self) -> int:
        rep = self.app.audit(self.args.domain)
        if self.args.json:
            self.p(dump_json(rep.to_dict()))
            return 0 if (rep.score or 0) >= 60 else 1
        self.p(_("audit.score", score=rep.score if rep.score is not None else "-", grade=rep.grade))
        self.p(table([_("col.domain"), _("col.score"), "pass", "warn", "fail"],
                     [[_("domain." + d.domain), f"{d.score}%" if d.score is not None else "-", d.passed, d.warned,
                       d.failed] for d in rep.domains()]))
        findings = rep.failed() if self.args.failed else rep.findings
        self.p("")
        self.p(table([_("col.state"), _("col.severity"), _("col.check"), _("col.detail"), _("col.fix")],
                     [[self.c(f.status.value, f.status.value), f.severity.value, f.title, f.evidence,
                       ("usage " + f.usage) if f.usage and f.status.value in ("fail", "warn") else ""]
                      for f in findings], max_col=56))
        bad = rep.failed()
        if bad:
            self.p("\n" + _("audit.top"))
            for f in bad[:8]:
                hint = f" -> yubikey-linux wizard {f.usage}" if f.usage else ""
                self.p(f"  [{f.severity.value}] {f.title}: {f.remediation}{hint}")
        return 0 if (rep.score or 0) >= 60 else 1

    # ---- usages ----------------------------------------------------------
    def cmd_usages(self) -> int:
        ctx = self.app.context()
        rows, data = [], []
        for u in self.app.usages.all():
            st = u.status(ctx)
            data.append({**u.describe(ctx), "status": st.to_dict()})
            detail = ", ".join(st.missing) if st.missing else "; ".join(st.details)
            rows.append([u.id, _(u.title_key), self.c(_("ustate." + st.state.value), st.state.value), detail])
        self.emit(data, table(["ID", _("col.usage"), _("col.state"), _("col.detail")], rows, max_col=70))
        return 0

    def cmd_usage(self) -> int:
        args = self.args
        usage = self.app.usage(args.id)
        raw = parse_kv(args.opt)
        ctx = self.app.context(user=args.user)
        if args.action == "show":
            st = usage.status(ctx)
            if args.json:
                self.p(dump_json({**usage.describe(ctx), "status": st.to_dict()}))
                return 0
            self.p(f"{usage.id}: {_(usage.title_key)}\n{_(usage.description_key)}\n")
            self.p(_("usage.state", state=_("ustate." + st.state.value)))
            for line in st.details + [f"missing: {m}" for m in st.missing]:
                self.p("  " + line)
            self.p("\n" + table([_("col.option"), _("col.type"), _("col.default"), _("col.help")],
                                [[o.name + (" *" if o.required else ""), o.kind + (" (adv.)" if o.advanced else ""),
                                  "" if o.kind == "secret" else o.default, o.help or o.label] for o in usage.options(ctx)],
                                max_col=70))
            return 0
        if args.action == "test":
            res = self.app.test(args.id, self._ask_secrets(usage, ctx, raw), ctx)
            self.emit([r.to_dict() for r in res], table([_("col.check"), _("col.state"), _("col.detail")],
                      [[r.name, self.c("skip" if r.skipped else ("pass" if r.ok else "fail"),
                                       "n/a" if r.skipped else ("pass" if r.ok else "fail")), r.detail] for r in res]))
            return 0 if all(r.ok or r.skipped for r in res) else 1
        if args.action == "revert":
            if not self.confirm(_("usage.confirm_revert", id=args.id)):
                return 1
            res = self.app.revert(args.id)
            self._show_dry_run()
            self.emit(res, "\n".join(f"{k}: {'ok' if not v else '; '.join(v)}" for k, v in res.items())
                      or _("usage.nothing_to_revert"))
            return 0 if all(not v for v in res.values()) else 1
        plan = self.app.plan(args.id, self._ask_secrets(usage, ctx, raw), ctx)
        if args.action == "plan":
            self.emit(plan.to_dict(), self._plan_text(plan, preview=True))
            return 0
        return self._apply(plan)

    def _ask_secrets(self, usage, ctx, raw: Dict[str, str]) -> Dict[str, str]:
        """Prompt (hidden) for required secret options not given on the command line."""
        interactive = not (self.secret is getpass.getpass and not sys.stdin.isatty())
        for o in usage.options(ctx):
            if o.kind != "secret":
                continue
            if raw.get(o.name):
                print(f"yubikey-linux: warning: '{o.name}' given with -o is visible in the process list; "
                      f"prefer the prompt or YKL_{o.name.upper()}", file=self.err)
                continue
            if not o.required:
                env = os.environ.get("YKL_" + o.name.upper())
                if env:
                    raw[o.name] = env
                elif interactive and self.args.action in ("plan", "apply"):
                    try:
                        value = self.secret(f"{o.label} (optional, Enter to skip): ")
                    except EOFError:
                        value = ""
                    if value:
                        raw[o.name] = value
                continue
            if self.args.action != "test":
                env = os.environ.get("YKL_" + o.name.upper())
                if env:
                    raw[o.name] = env
                    continue
                if self.secret is getpass.getpass and not sys.stdin.isatty():
                    raise ValidationError(f"secret option '{o.name}' required",
                                          hint=f"run interactively or set YKL_{o.name.upper()} in the environment")
                try:
                    raw[o.name] = self.secret(f"{o.label}: ")
                except EOFError as exc:
                    raise ValidationError(f"secret option '{o.name}' required") from exc
        return raw

    def _plan_text(self, plan, preview: bool = False) -> str:
        text = plan.render()
        if preview:
            for c in plan.changes:
                pv = c.preview()
                if pv != c.describe():
                    text += "\n" + pv
        return text

    def _apply(self, plan) -> int:
        self.p(self._plan_text(plan, preview=not self.args.json))
        if plan.empty:
            self.p(_("usage.nothing_to_apply"))
            return 0
        if plan.requires_root and not is_root() and not self.app.dry_run:
            argv = elevate_argv(root_command(sys.argv[1:]))
            if argv is None:
                raise PermissionDeniedError("root privileges required", hint="run with sudo")
            self.p(_("usage.elevating"))
            os.execvp(argv[0], argv)
        if not self.confirm(_("usage.confirm_apply")):
            self.p(_("usage.aborted"))
            return 1
        tx = self.app.apply(plan)
        self._show_dry_run()
        self.p(self.c(_("usage.applied", id=tx), "ok"))
        self.p(_("usage.test_hint", id=plan.usage_id))
        return 0

    def _show_dry_run(self) -> None:
        """In --dry-run, list what would have been executed or written."""
        if self.app.dry_run and not self.args.json:
            self.p(_("usage.dry_run_commands"))
            for c in self.app.runner.recorded:
                self.p(("  " if c[:1] == ["#"] else "  $ ") + " ".join(c))

    def cmd_wizard(self) -> int:
        from .wizard import TerminalWizard
        return TerminalWizard(self, advanced=self.args.advanced).run(self.args.id)

    # ---- deps / udev / autostart / journal / language --------------------
    def cmd_deps(self) -> int:
        from ..system.packages import package_manager_for
        a = self.args
        rep = self.app.dependencies(refresh=True)
        family = a.family or self.app.distro.family
        if a.action == "check":
            self.emit(rep.to_list(), "\n".join(f"{'ok ' if s.present else 'MISSING'} {s.dependency.id}"
                                               for s in rep.statuses))
            return 0 if rep.ok else 1
        if a.action == "install":
            return self._deps_install(rep, family)
        pkgs = rep.packages_to_install(family, a.group) if a.missing \
            else self.app.catalog.all_packages(family, a.group)
        if a.action == "packages":
            self.p(dump_json(pkgs) if a.json else "\n".join(pkgs))
            return 0
        if a.action == "resolve":
            # Installer helper: missing packages that the repositories actually provide.
            pm = package_manager_for(self.app.distro, self.app.probe_runner)
            ok, skipped = [], []
            for spec in rep.packages_to_install(family, a.group):
                alts = pm.alternatives(spec)
                if any(pm.is_installed(x) for x in alts):
                    continue
                pick = next((x for x in alts if pm.is_available(x)), None)
                (ok if pick else skipped).append(pick or spec)
            for sk in skipped:
                print(f"yubikey-linux: not available in the configured repositories: {sk}", file=self.err)
            self._print_cautions([s.dependency for s in rep.missing
                                  if a.group is None or s.dependency.group in a.group])
            self.p(dump_json({"install": ok, "unavailable": skipped}) if a.json else "\n".join(ok))
            return 0
        return 0

    def _deps_install(self, rep, family: str) -> int:
        """``deps install``: base packages, or exactly the usages/dependencies/groups asked for."""
        a = self.args
        if a.usage or a.dep:
            ids = list(a.dep or [])
            for i in ids:
                if rep.by_id(i) is None:
                    raise ValidationError(f"unknown dependency: {i}")
            for uid in a.usage or []:
                ids.extend(self.app.usage(uid).required_dependencies)
            wanted = rep.missing_among(ids)
        else:
            groups = set(a.group or BASE_GROUPS)
            wanted = [s for s in rep.missing
                      if "all" in groups or s.dependency.group in groups or s.dependency.required]
            if not a.group:
                self.p(_("deps.on_demand"))
        return self.install_dependencies([s.dependency for s in wanted], family)

    def install_dependencies(self, deps, family: str) -> int:
        """Show, confirm and install the packages of ``deps``; 0 on success or nothing to do."""
        from ..core.runner import CommandSpec
        from ..system.packages import package_manager_for
        specs = list(dict.fromkeys(p for d in deps for p in d.packages_for(family)))
        if not specs:
            unpackaged = [d.id for d in deps]
            if unpackaged:
                print(f"yubikey-linux: no package known for: {', '.join(unpackaged)}", file=self.err)
                return 1
            self.p(_("deps.nothing"))
            return 0
        self._print_cautions(deps)
        pm = package_manager_for(self.app.distro, self.app.runner)
        cmds = [pm.install_command([pm.resolve(p) for p in specs], assume_yes=self.args.yes)]
        if any(d.id == "pcscd" for d in deps) and self.app.services.status("pcscd.socket", "pcscd").init == "systemd":
            cmds.append(["systemctl", "enable", "--now", "pcscd.socket"])
        for cmd in cmds:
            self.p("$ " + " ".join(cmd))
        if not self.confirm(_("deps.confirm", n=len(specs))):
            return 1
        for cmd in cmds:
            if not is_root() and not self.app.dry_run:
                cmd = elevate_argv(cmd) or cmd
            r = self.app.runner.run(CommandSpec(cmd, interactive=True, timeout=3600))
            if r.returncode:
                return r.returncode
        return 0

    def _print_cautions(self, deps) -> None:
        for d in deps:
            if d.caution:
                print(f"yubikey-linux: warning: {d.id}: {d.caution}", file=self.err)

    def cmd_udev(self) -> int:
        from ..system.udev import render_rules
        a = self.args
        if a.action == "render":
            self.p(render_rules(self.app.kb.raw))
            return 0
        if a.action == "status":
            st = self.app.udev.status(self.app.kb.raw)
            self.emit(st.to_dict(), f"ok={st.ok} own_rules={st.own_rules_installed} generic_fido={st.generic_fido_rule}\n"
                      f"covered: {', '.join(st.covered_vendors)}\nuncovered: {', '.join(st.uncovered_vendors) or '-'}")
            return 0 if st.ok else 1
        plan = self.app.udev.install_plan(self.app.kb.raw) if a.action == "install" else self.app.udev.remove_plan()
        return self._apply(plan)

    def cmd_autostart(self) -> int:
        from ..system.autostart import AutostartManager
        m = AutostartManager()
        if self.args.action == "enable":
            m.enable()
        elif self.args.action == "disable":
            m.disable()
        self.app.settings.autostart_tray = m.enabled()
        self.app.save_settings()
        self.emit({"enabled": m.enabled(), "path": str(m.path)}, f"autostart: {m.enabled()} ({m.path})")
        return 0

    def cmd_journal(self) -> int:
        if self.args.revert_all:
            self.args.yes = getattr(self.args, "yes", False)
            res = self.app.revert()
            self._show_dry_run()
            self.emit(res, "\n".join(f"{k}: {'reverted' if not v else '; '.join(v)}" for k, v in res.items())
                      or _("usage.nothing_to_revert"))
            return 0 if all(not v for v in res.values()) else 1
        entries = self.app.journal.load() if self.args.all else self.app.journal.active()
        self.emit(entries, table(["ID", _("col.usage"), _("col.time"), _("col.summary"), _("col.state")],
                                 [[e["id"], e["usage"], e["time"], e.get("summary", ""),
                                   "reverted" if e.get("reverted") else "active"] for e in entries], max_col=60))
        return 0

    def cmd_language(self) -> int:
        if self.args.code:
            self.app.settings.language = self.app.translator.set_language(self.args.code)
            self.app.save_settings()
        cur = self.app.translator.language
        self.emit({"current": cur, "available": LANGUAGES},
                  "\n".join(f"{'*' if c == cur else ' '} {c:6} {n}" for c, n in LANGUAGES.items()))
        return 0

    # ---- front ends ------------------------------------------------------
    def cmd_api(self) -> int:
        from ..api.server import ApiServer, load_or_create_token
        if self.args.action == "token":
            self.p(load_or_create_token())
            return 0
        server = ApiServer(self.app, port=self.args.port or self.app.settings.api_port)
        self.p(_("api.listening", url=server.url))
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            server.shutdown()
        return 0

    def cmd_gui(self) -> int:
        from ..gui.main_window import run_gui
        return run_gui(self.app, advanced=self.args.advanced, page=self.args.page)

    def cmd_tray(self) -> int:
        from ..tray.tray import run_tray
        return run_tray(self.app)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Entry point of the ``yubikey-linux`` command."""
    parser = build_parser()
    args = parser.parse_args(argv)
    setup_logging(args.verbose)
    try:
        return Cli(args).run()
    except YklError as exc:
        print(f"yubikey-linux: {exc.message}", file=sys.stderr)
        if exc.hint:
            print(f"  hint: {exc.hint}", file=sys.stderr)
        return exc.exit_code
    except KeyboardInterrupt:
        return 130


def gui_main() -> int:
    """Entry point of ``yubikey-linux-gui``."""
    return main(["gui"] + sys.argv[1:])


def tray_main() -> int:
    """Entry point of ``yubikey-linux-tray``."""
    return main(["tray"] + sys.argv[1:])
