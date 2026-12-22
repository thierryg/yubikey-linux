"""Service management for systemd and OpenRC (Gentoo)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import List, Optional

from ..core.runner import CommandRunner, CommandSpec
from ..core.transaction import CommandChange


def init_system(runner: CommandRunner) -> str:
    """``systemd``, ``openrc`` or ``unknown``."""
    if os.path.isdir("/run/systemd/system"):
        return "systemd"
    if runner.which("rc-service") or os.path.exists("/sbin/openrc-run"):
        return "openrc"
    return "unknown"


@dataclass
class ServiceStatus:
    """State of one service."""

    name: str
    active: bool
    enabled: bool
    init: str

    def to_dict(self) -> dict:
        """JSON representation."""
        return {"name": self.name, "active": self.active, "enabled": self.enabled, "init": self.init}


class ServiceManager:
    """Queries and changes services through the detected init system."""

    def __init__(self, runner: CommandRunner, init: Optional[str] = None) -> None:
        self.runner = runner
        self.init = init or init_system(runner)

    def status(self, unit: str, openrc_name: Optional[str] = None) -> ServiceStatus:
        """Return the state of ``unit`` (systemd) or ``openrc_name``."""
        if self.init == "systemd":
            active = self.runner.run(CommandSpec(["systemctl", "is-active", "--quiet", unit], timeout=10)).ok
            enabled = self.runner.run(CommandSpec(["systemctl", "is-enabled", "--quiet", unit], timeout=10)).ok
            return ServiceStatus(unit, active, enabled, self.init)
        if self.init == "openrc":
            name = openrc_name or unit.split(".")[0]
            active = self.runner.run(CommandSpec(["rc-service", name, "status"], timeout=10)).ok
            r = self.runner.run(CommandSpec(["rc-update", "show", "default"], timeout=10))
            enabled = r.ok and any(l.split("|")[0].strip() == name for l in r.stdout.splitlines())
            return ServiceStatus(name, active, enabled, self.init)
        return ServiceStatus(unit, False, False, self.init)

    def enable_changes(self, unit: str, openrc_name: Optional[str] = None) -> List[CommandChange]:
        """Reversible changes enabling and starting a service."""
        if self.init == "systemd":
            return [CommandChange(["systemctl", "enable", "--now", unit],
                                  undo=["systemctl", "disable", "--now", unit],
                                  description=f"enable {unit}", requires_root=True)]
        if self.init == "openrc":
            name = openrc_name or unit.split(".")[0]
            return [CommandChange(["rc-update", "add", name, "default"], undo=["rc-update", "del", name, "default"],
                                  description=f"enable {name}", requires_root=True),
                    CommandChange(["rc-service", name, "start"], undo=["rc-service", name, "stop"],
                                  description=f"start {name}", requires_root=True)]
        return []
