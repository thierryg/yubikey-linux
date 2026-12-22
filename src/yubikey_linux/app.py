"""Application facade.

:class:`Application` wires every service together (composition root) and
exposes the operations the front ends need. The CLI, the GUI, the tray icon
and the HTTP API all talk to this object only, which keeps them thin and
consistent.
"""

from __future__ import annotations

import logging
import os
import socket
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import APP_ID, __version__
from .audit.auditor import Auditor
from .audit.model import AuditEnv, AuditReport
from .core.events import EventBus
from .core.fsutil import xdg_dir
from .core.runner import CommandRunner, CommandSpec, DryRunRunner, SubprocessRunner
from .core.settings import Settings, SettingsStore
from .core.transaction import Journal, Plan, Transaction, revert_entry
from .devices.identify import IdentificationChain
from .devices.inventory import DeviceInventory, DeviceMonitor
from .devices.knowledge import KnowledgeBase
from .devices.model import SecurityDevice
from .devices.providers.base import ProviderRegistry, default_registry
from .devices.sysfs_usb import UsbEnumerator
from .devices.tpm import TpmDetector
from .i18n import Translator, set_translator
from .system.dependencies import DependencyCatalog, DependencyChecker, DependencyReport
from .system.desktop import DesktopInfo, detect_desktop
from .system.distro import DistroInfo, detect_distro
from .system.privileges import is_root
from .system.services import ServiceManager
from .system.udev import UdevManager, UdevStatus
from .usages.base import CheckResult, Usage, UsageContext, UsageRegistry, UserInfo
from .usages.registry import default_usages

log = logging.getLogger(__name__)

SYSTEM_STATE_DIR = Path("/var/lib") / APP_ID


@dataclass
class HealthReport:
    """Start-up self check: dependencies, udev rules, services, platform."""

    distro: DistroInfo
    desktop: DesktopInfo
    deps: DependencyReport
    udev: UdevStatus
    services: List[Dict[str, Any]] = field(default_factory=list)
    issues: List[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """``True`` when nothing blocks normal operation."""
        return not self.issues

    def to_dict(self) -> Dict[str, Any]:
        """JSON representation."""
        return {"ok": self.ok, "issues": self.issues, "distro": self.distro.to_dict(),
                "desktop": self.desktop.to_dict(), "dependencies": self.deps.to_list(),
                "udev": self.udev.to_dict(), "services": self.services}


class Application:
    """Composition root and facade."""

    def __init__(self, runner: Optional[CommandRunner] = None, settings_store: Optional[SettingsStore] = None,
                 sysfs_usb: str = "/sys/bus/usb/devices", sysfs_tpm: str = "/sys/class/tpm",
                 os_release: Optional[str] = None, usages: Optional[UsageRegistry] = None,
                 providers: Optional[ProviderRegistry] = None, journal_path: Optional[Path] = None,
                 dry_run: bool = False, user_device_dirs: Optional[List[Path]] = None) -> None:
        real = runner or SubprocessRunner()
        self.dry_run = dry_run
        self.runner: CommandRunner = DryRunRunner(real) if dry_run else real
        self.probe_runner = real                      # read-only probes always see the real system
        self.settings_store = settings_store or SettingsStore()
        self.settings: Settings = self.settings_store.load()
        self.translator = Translator(self.settings.language or None)
        set_translator(self.translator)
        self.bus = EventBus()
        self.distro = detect_distro(os_release)
        from .devices.userdefs import default_dirs
        self.user_device_dirs: List[Path] = list(user_device_dirs) if user_device_dirs is not None else default_dirs()
        self.kb = KnowledgeBase.load_with_user(self.user_device_dirs)
        self.enumerator = UsbEnumerator(sysfs_usb)
        reg = providers or default_registry()
        reg.load_entry_points()
        self.inventory = DeviceInventory(self.enumerator, self.kb, reg.create(real),
                                         TpmDetector(sysfs_tpm), IdentificationChain(self.kb))
        self.monitor = DeviceMonitor(self.enumerator, self.bus, self.settings.refresh_interval, self.inventory)
        self.catalog = DependencyCatalog()
        self.checker = DependencyChecker(real, self.catalog)
        self.udev = UdevManager(real)
        self.services = ServiceManager(real)
        self.usages = usages or default_usages()
        self.journal = Journal(journal_path or self.default_journal_path())
        self._deps: Optional[DependencyReport] = None

    # ---- environment -----------------------------------------------------
    @staticmethod
    def default_journal_path() -> Path:
        """Root journal under /var/lib, user journal under ~/.local/state."""
        if is_root():
            return SYSTEM_STATE_DIR / "journal.json"
        return xdg_dir("state") / APP_ID / "journal.json"

    def version(self) -> Dict[str, str]:
        """Version information."""
        return {"name": APP_ID, "version": __version__}

    def dependencies(self, refresh: bool = False) -> DependencyReport:
        """Cached dependency report."""
        if self._deps is None or refresh:
            self._deps = self.checker.check()
        return self._deps

    def health(self) -> HealthReport:
        """Start-up self-check (dependencies + udev rules + pcscd + platform)."""
        deps = self.dependencies(refresh=True)
        udev = self.udev.status(self.kb.raw)
        desktop = detect_desktop()
        issues = []
        if not self.distro.supported:
            issues.append(self.translator("health.distro_unsupported", name=self.distro.pretty_name))
        for s in deps.missing_required:
            issues.append(self.translator("health.missing_required", name=s.dependency.id))
        if not udev.ok:
            issues.append(self.translator("health.udev_missing"))
        services = []
        if deps.present("pcscd"):
            st = self.services.status("pcscd.socket", "pcscd")
            services.append(st.to_dict())
            if st.init == "systemd" and not (st.active or st.enabled):
                st2 = self.services.status("pcscd.service")
                services.append(st2.to_dict())
                if not st2.active:
                    issues.append(self.translator("health.pcscd_inactive"))
        return HealthReport(self.distro, desktop, deps, udev, services, issues)

    # ---- devices ---------------------------------------------------------
    def devices(self, probe: bool = True, include_all: bool = False, refresh: bool = False) -> List[SecurityDevice]:
        """Current devices."""
        return self.inventory.scan(probe=probe, include_all=include_all, refresh=refresh)

    def device(self, device_id: str) -> Optional[SecurityDevice]:
        """One device by id/serial."""
        return self.inventory.find(device_id)

    def device_store(self):
        """Writable store of the operator's own device definitions (last ``devices.d``)."""
        from .devices.userdefs import UserDeviceStore
        return UserDeviceStore(self.user_device_dirs[-1] if self.user_device_dirs else None)

    def reload_knowledge(self) -> KnowledgeBase:
        """Reload the knowledge base (after a user definition changed) and forget cached identifications."""
        self.kb = KnowledgeBase.load_with_user(self.user_device_dirs)
        self.inventory.kb = self.kb
        self.inventory.chain = IdentificationChain(self.kb)
        with self.inventory._lock:
            self.inventory._cache.clear()
        return self.kb

    # ---- usages ----------------------------------------------------------
    def context(self, devices: Optional[List[SecurityDevice]] = None, user: Optional[str] = None) -> UsageContext:
        """Usage context with fresh devices and the cached dependency report."""
        return UsageContext(runner=self.probe_runner, distro=self.distro, deps=self.dependencies(),
                            devices=devices if devices is not None else self.devices(),
                            settings=self.settings, user=UserInfo.current(user), journal=self.journal,
                            hostname=socket.gethostname())

    def usage(self, usage_id: str) -> Usage:
        """Usage by id."""
        return self.usages.get(usage_id)

    def plan(self, usage_id: str, options: Dict[str, Any], ctx: Optional[UsageContext] = None) -> Plan:
        """Build (but do not apply) a plan."""
        return self.usage(usage_id).plan(ctx or self.context(), options)

    def apply(self, plan: Plan) -> str:
        """Apply a plan as one transaction; return its id (``dry-run`` when simulated).

        In dry-run mode nothing is executed or written: commands are recorded
        by the :class:`DryRunRunner` and file changes are listed as comments.
        """
        if self.dry_run:
            for change in plan.changes:
                argv = getattr(change, "argv", None)
                if callable(argv):                       # e.g. U2fEnrollChange.argv()
                    argv = argv()
                if argv:
                    self.runner.run(CommandSpec(argv, secrets=getattr(change, "secrets", ())))
                else:
                    self.runner.recorded.append(["#", change.describe()])
            return "dry-run"
        tx = Transaction(plan, self.runner, None if self.dry_run else self.journal,
                         on_event=lambda topic, payload: self.bus.publish(topic, **payload))
        tx_id = tx.execute()
        return "dry-run" if self.dry_run else tx_id

    def test(self, usage_id: str, options: Dict[str, Any], ctx: Optional[UsageContext] = None) -> List[CheckResult]:
        """Run the functional checks of a usage."""
        u = self.usage(usage_id)
        ctx = ctx or self.context()
        return u.tests(ctx, u.parse_options(ctx, options))

    def revert(self, usage_id: Optional[str] = None, tx_id: Optional[str] = None) -> Dict[str, List[str]]:
        """Revert active journal entries (all, by usage, or one transaction), newest first."""
        results: Dict[str, List[str]] = {}
        for entry in reversed(self.journal.active(usage_id)):
            if tx_id and entry["id"] != tx_id:
                continue
            if self.dry_run:
                # Nothing is executed or written: list what the revert would undo.
                for rec in reversed(entry.get("changes", [])):
                    self.runner.recorded.append(["#", "revert", str(rec.get("type")),
                                                 str(rec.get("path") or " ".join(rec.get("undo") or rec.get("argv") or []))])
                results[entry["id"]] = []
                continue
            errors = revert_entry(entry, self.runner)
            if errors:
                self.journal.mark_revert_failed(entry["id"], errors)
            else:
                self.journal.mark_reverted(entry["id"])
            results[entry["id"]] = errors
        return results

    # ---- audit -------------------------------------------------------------
    def audit(self, domains: Optional[List[str]] = None, devices: Optional[List[SecurityDevice]] = None,
              user: Optional[str] = None) -> AuditReport:
        """Security posture dashboard (read-only checks)."""
        u = UserInfo.current(user)
        env = AuditEnv(self.probe_runner, devices=devices if devices is not None else self.devices(),
                       user_home=str(u.home), user_name=u.name, family=self.distro.family)
        return Auditor().run(env, domains)

    # ---- settings --------------------------------------------------------
    def save_settings(self) -> None:
        """Persist settings and apply the language."""
        self.settings_store.save(self.settings)
        self.translator.set_language(self.settings.language or "")


def running_in_graphical_session() -> bool:
    """``True`` when a display server is reachable."""
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
