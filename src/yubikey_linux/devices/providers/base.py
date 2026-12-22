"""Provider interface and registry (Strategy + Registry/Plugin patterns)."""

from __future__ import annotations

import abc
import logging
from typing import Dict, Iterable, List, Optional, Type

from ...core.errors import YklError
from ...core.runner import CommandRunner
from ..model import ProviderReport, SecurityDevice

log = logging.getLogger(__name__)


class DeviceProvider(abc.ABC):
    """Probe for one family of devices or one protocol."""

    #: Unique provider name.
    name: str = ""
    #: Programs the provider needs (all must be present).
    programs: tuple = ()

    def __init__(self, runner: CommandRunner) -> None:
        self.runner = runner

    def available(self) -> bool:
        """``True`` when every required program is installed."""
        return all(self.runner.which(p) for p in self.programs)

    @abc.abstractmethod
    def applies_to(self, device: SecurityDevice) -> bool:
        """``True`` when the provider can say something about ``device``."""

    @abc.abstractmethod
    def probe(self, device: SecurityDevice) -> ProviderReport:
        """Query the device. Must not modify it and must not prompt."""

    def safe_probe(self, device: SecurityDevice) -> ProviderReport:
        """:meth:`probe` that converts every expected error into a report error."""
        try:
            return self.probe(device)
        except YklError as exc:
            log.info("%s probe failed on %s: %s", self.name, device.id, exc)
            return ProviderReport(self.name, errors=[str(exc)])
        except Exception as exc:  # noqa: BLE001 - a buggy probe must not break discovery
            log.exception("%s probe crashed on %s", self.name, device.id)
            return ProviderReport(self.name, errors=[f"internal error: {exc}"])


class ProviderRegistry:
    """Holds provider classes and instantiates them with a runner."""

    def __init__(self) -> None:
        self._classes: Dict[str, Type[DeviceProvider]] = {}

    def register(self, cls: Type[DeviceProvider]) -> Type[DeviceProvider]:
        """Register ``cls`` (usable as a class decorator)."""
        if not cls.name:
            raise ValueError(f"{cls.__name__} has no name")
        self._classes[cls.name] = cls
        return cls

    def names(self) -> List[str]:
        """Registered provider names."""
        return list(self._classes)

    def create(self, runner: CommandRunner, only: Optional[Iterable[str]] = None) -> List[DeviceProvider]:
        """Instantiate the registered providers (optionally a subset)."""
        wanted = set(only) if only else None
        return [cls(runner) for name, cls in self._classes.items() if wanted is None or name in wanted]

    def load_entry_points(self, group: str = "yubikey_linux.providers") -> List[str]:
        """Register third-party providers published as entry points."""
        loaded: List[str] = []
        try:
            from importlib.metadata import entry_points
        except ImportError:  # pragma: no cover - Python < 3.8
            return loaded
        try:
            eps = entry_points()
            selected = eps.select(group=group) if hasattr(eps, "select") else eps.get(group, [])
        except Exception:  # noqa: BLE001
            return loaded
        for ep in selected:
            try:
                self.register(ep.load())
                loaded.append(ep.name)
            except Exception as exc:  # noqa: BLE001
                log.warning("cannot load provider plugin %s: %s", ep.name, exc)
        return loaded


def default_registry() -> ProviderRegistry:
    """Registry with every built-in provider."""
    from .fido2 import Fido2Provider
    from .gpgcard import GpgCardProvider
    from .pkcs11 import Pkcs11Provider
    from .yubihsm import YubiHsmProvider
    from .ykman import YkmanProvider
    reg = ProviderRegistry()
    for cls in (YkmanProvider, GpgCardProvider, Fido2Provider, Pkcs11Provider, YubiHsmProvider):
        reg.register(cls)
    return reg
