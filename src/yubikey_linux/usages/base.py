"""Usage framework (Template Method + Strategy).

A *usage* is one thing the operator wants a device to do (log in through PAM,
sign Git commits, hold an SSH key...). The framework fixes the workflow::

    status()  ->  options()  ->  plan(options)  ->  [review]  ->  apply  ->  test()

and every usage only fills the hooks. Front ends (CLI, GUI wizard, API) are
generic: they render :class:`OptionSpec` lists and :class:`Plan` objects,
so adding a usage needs no front-end code.
"""

from __future__ import annotations

import abc
import enum
import os
import pwd
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence

from ..core.capability import CapabilityState
from ..core.errors import ValidationError
from ..core.runner import CommandRunner
from ..core.settings import Settings
from ..core.transaction import Journal, Plan
from ..devices.model import SecurityDevice
from ..system.dependencies import DependencyReport
from ..system.distro import DistroInfo


class UsageState(str, enum.Enum):
    """Availability of a usage on this host."""

    CONFIGURED = "configured"
    READY = "ready"                         # can be configured now
    MISSING_DEPENDENCY = "missing_dependency"
    NO_DEVICE = "no_device"                 # no plugged device offers the capability
    UNSUPPORTED = "unsupported"             # distribution / init system not supported


@dataclass
class UsageStatus:
    """Result of :meth:`Usage.status`."""

    state: UsageState
    details: List[str] = field(default_factory=list)
    missing: List[str] = field(default_factory=list)
    devices: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """JSON representation."""
        return {"state": self.state.value, "details": self.details, "missing": self.missing,
                "devices": self.devices}


@dataclass(frozen=True)
class OptionSpec:
    """Declarative description of one usage option (drives CLI, GUI and API).

    :param kind: ``str``, ``bool``, ``int``, ``choice``, ``multichoice``,
        ``path``, ``secret`` (never logged, never stored).
    :param advanced: only shown in the advanced guided mode.
    :param depends_on: ``{"option": value}`` -- shown only when it matches.
    """

    name: str
    kind: str
    label: str
    help: str = ""
    default: Any = None
    choices: Sequence[str] = ()
    required: bool = False
    advanced: bool = False
    depends_on: Dict[str, Any] = field(default_factory=dict)

    def visible(self, values: Dict[str, Any]) -> bool:
        """``True`` when the dependencies of this option are satisfied."""
        for k, v in self.depends_on.items():
            cur = values.get(k)
            if isinstance(v, (list, tuple)):
                if cur not in v:
                    return False
            elif cur != v:
                return False
        return True

    def to_dict(self) -> Dict[str, Any]:
        """JSON representation."""
        return {"name": self.name, "kind": self.kind, "label": self.label, "help": self.help,
                "default": self.default, "choices": list(self.choices), "required": self.required,
                "advanced": self.advanced, "depends_on": self.depends_on}


def coerce(spec: OptionSpec, raw: Any) -> Any:
    """Convert a raw (string) value to the option type.

    :raises ValidationError: on an invalid value.
    """
    if raw is None:
        return spec.default
    if spec.kind == "bool":
        if isinstance(raw, bool):
            return raw
        s = str(raw).strip().lower()
        if s in ("1", "true", "yes", "y", "on"):
            return True
        if s in ("0", "false", "no", "n", "off"):
            return False
        raise ValidationError(f"option '{spec.name}' expects yes/no, got {raw!r}")
    if spec.kind == "int":
        try:
            return int(raw)
        except (TypeError, ValueError):
            raise ValidationError(f"option '{spec.name}' expects an integer, got {raw!r}") from None
    if spec.kind == "choice":
        if str(raw) not in spec.choices:
            raise ValidationError(f"option '{spec.name}' must be one of {', '.join(spec.choices)}")
        return str(raw)
    if spec.kind == "multichoice":
        items = raw if isinstance(raw, (list, tuple)) else [x for x in str(raw).split(",") if x.strip()]
        items = [str(x).strip() for x in items]
        bad = [x for x in items if spec.choices and x not in spec.choices]
        if bad:
            raise ValidationError(f"option '{spec.name}': invalid value(s) {', '.join(bad)}")
        return items
    if spec.kind == "path":
        return os.path.expanduser(str(raw))
    return str(raw)


@dataclass
class UserInfo:
    """The human operator (not root, even when elevated)."""

    name: str
    home: Path
    uid: int
    gid: int
    shell: str = "/bin/sh"

    @classmethod
    def current(cls, name: Optional[str] = None) -> "UserInfo":
        """Resolve ``name`` (default: the invoking user, even under sudo/pkexec)."""
        from ..system.privileges import invoking_user
        pw = pwd.getpwnam(name or invoking_user())
        return cls(pw.pw_name, Path(pw.pw_dir), pw.pw_uid, pw.pw_gid, pw.pw_shell or "/bin/sh")


@dataclass
class UsageContext:
    """Everything a usage may consult (no global state)."""

    runner: CommandRunner
    distro: DistroInfo
    deps: DependencyReport
    devices: List[SecurityDevice]
    settings: Settings
    user: UserInfo
    journal: Optional[Journal] = None
    hostname: str = "localhost"
    exists: Callable[[str], bool] = os.path.exists

    def devices_with(self, capabilities: Iterable[str]) -> List[SecurityDevice]:
        """Devices where at least one of ``capabilities`` is available."""
        caps = list(capabilities)
        return [d for d in self.devices if d.capabilities.any_available(caps)]


@dataclass
class CheckResult:
    """Outcome of one functional test."""

    name: str
    ok: bool
    detail: str = ""
    skipped: bool = False

    def to_dict(self) -> Dict[str, Any]:
        """JSON representation."""
        return {"name": self.name, "ok": self.ok, "detail": self.detail, "skipped": self.skipped}


class Usage(abc.ABC):
    """Base class of every usage (Template Method)."""

    #: Stable identifier used by the CLI and API (``pam``, ``git-signing``...).
    id: str = ""
    #: i18n keys of the title and description.
    title_key: str = ""
    description_key: str = ""
    #: Category for grouping in the GUI.
    group: str = "general"
    #: Dependency ids needed (all).
    required_dependencies: Sequence[str] = ()
    #: Device capabilities needed (any of them); empty = no device needed.
    required_capabilities: Sequence[str] = ()
    #: Distribution families supported (empty = all).
    families: Sequence[str] = ()

    # ---- hooks ------------------------------------------------------------
    @abc.abstractmethod
    def options(self, ctx: Optional[UsageContext] = None) -> List[OptionSpec]:
        """Options of the usage (may depend on the context, e.g. detected keys)."""

    @abc.abstractmethod
    def build_plan(self, ctx: UsageContext, opts: Dict[str, Any]) -> Plan:
        """Build the change plan from validated options."""

    def validate(self, ctx: UsageContext, opts: Dict[str, Any]) -> None:
        """Extra cross-option validation (raise :class:`ValidationError`)."""

    def is_configured(self, ctx: UsageContext) -> List[str]:
        """Evidence that the usage is configured (empty list = not configured)."""
        if ctx.journal and ctx.journal.active(self.id):
            return [f"{len(ctx.journal.active(self.id))} active change set(s) in the journal"]
        return []

    def tests(self, ctx: UsageContext, opts: Dict[str, Any]) -> List[CheckResult]:
        """Functional tests (non-destructive)."""
        return []

    # ---- template methods -------------------------------------------------
    def status(self, ctx: UsageContext) -> UsageStatus:
        """Compute availability from dependencies, devices and configuration."""
        if self.families and ctx.distro.family not in self.families:
            return UsageStatus(UsageState.UNSUPPORTED, [f"not supported on {ctx.distro.pretty_name}"])
        missing = [d for d in self.required_dependencies if not ctx.deps.present(d)]
        devices = [d.id for d in ctx.devices_with(self.required_capabilities)] if self.required_capabilities else []
        evidence = self.is_configured(ctx)
        if evidence:
            return UsageStatus(UsageState.CONFIGURED, evidence, missing, devices)
        if missing:
            return UsageStatus(UsageState.MISSING_DEPENDENCY, [], missing, devices)
        if self.required_capabilities and not devices:
            detail = self._capability_detail(ctx)
            return UsageStatus(UsageState.NO_DEVICE, detail, [], [])
        return UsageStatus(UsageState.READY, [], [], devices)

    def _capability_detail(self, ctx: UsageContext) -> List[str]:
        out = []
        for d in ctx.devices:
            for c in self.required_capabilities:
                cap = d.capabilities.get(c)
                if cap and cap.state is not CapabilityState.AVAILABLE:
                    out.append(f"{d.model}: {c} is {cap.state.value}" + (f" ({cap.detail})" if cap.detail else ""))
        return out or ["plug a device offering: " + ", ".join(self.required_capabilities)]

    def parse_options(self, ctx: Optional[UsageContext], raw: Dict[str, Any],
                      include_hidden: bool = False) -> Dict[str, Any]:
        """Coerce raw values, apply defaults and check required options."""
        specs = self.options(ctx)
        known = {s.name for s in specs}
        unknown = [k for k in raw if k not in known]
        if unknown:
            raise ValidationError(f"unknown option(s) for '{self.id}': {', '.join(unknown)}",
                                  hint="valid: " + ", ".join(sorted(known)))
        values: Dict[str, Any] = {}
        for s in specs:
            values[s.name] = coerce(s, raw.get(s.name))
        for s in specs:
            if s.required and s.visible(values) and values.get(s.name) in (None, "", []):
                raise ValidationError(f"option '{s.name}' is required for '{self.id}'")
        return values

    def plan(self, ctx: UsageContext, raw: Dict[str, Any]) -> Plan:
        """Parse, validate and build the plan (the template method)."""
        opts = self.parse_options(ctx, raw)
        self.validate(ctx, opts)
        plan = self.build_plan(ctx, opts)
        plan.options = {k: v for k, v in opts.items()
                        if not any(s.name == k and s.kind == "secret" for s in self.options(ctx))}
        return plan

    def describe(self, ctx: Optional[UsageContext] = None) -> Dict[str, Any]:
        """Metadata used by front ends."""
        return {"id": self.id, "title_key": self.title_key, "description_key": self.description_key,
                "group": self.group, "required_dependencies": list(self.required_dependencies),
                "required_capabilities": list(self.required_capabilities),
                "options": [o.to_dict() for o in self.options(ctx)]}


class UsageRegistry:
    """Ordered registry of usages."""

    def __init__(self, usages: Iterable[Usage] = ()) -> None:
        self._items: Dict[str, Usage] = {}
        for u in usages:
            self.register(u)

    def register(self, usage: Usage) -> None:
        """Add ``usage``; ids must be unique."""
        if not usage.id or usage.id in self._items:
            raise ValueError(f"invalid or duplicated usage id: {usage.id!r}")
        self._items[usage.id] = usage

    def get(self, usage_id: str) -> Usage:
        """Usage by id; raise :class:`ValidationError` when unknown."""
        try:
            return self._items[usage_id]
        except KeyError:
            raise ValidationError(f"unknown usage: {usage_id}",
                                  hint="available: " + ", ".join(self._items)) from None

    def all(self) -> List[Usage]:
        """Every usage in registration order."""
        return list(self._items.values())

    def ids(self) -> List[str]:
        """Every usage id."""
        return list(self._items)
