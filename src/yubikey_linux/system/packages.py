"""Package managers (Strategy pattern) and their factory.

Each :class:`PackageManager` knows how to query and install packages for one
distribution family. The installer shell script delegates the *list* of
packages to Python (single source of truth: ``data/dependencies.json``) and
uses the commands produced here.
"""

from __future__ import annotations

import abc
import logging
from typing import Dict, List, Sequence, Type

from ..core.errors import UnsupportedError
from ..core.runner import CommandRunner, CommandSpec
from .distro import DistroInfo

log = logging.getLogger(__name__)


class PackageManager(abc.ABC):
    """Strategy for one package manager."""

    family: str = ""
    name: str = ""

    def __init__(self, runner: CommandRunner) -> None:
        self.runner = runner

    @abc.abstractmethod
    def is_installed(self, package: str) -> bool:
        """``True`` when ``package`` is installed."""

    @abc.abstractmethod
    def install_command(self, packages: Sequence[str], assume_yes: bool = False) -> List[str]:
        """argv installing ``packages`` (run as root)."""

    @abc.abstractmethod
    def remove_command(self, packages: Sequence[str], assume_yes: bool = False) -> List[str]:
        """argv removing ``packages`` (run as root)."""

    def refresh_command(self) -> List[str]:
        """argv refreshing the repository metadata (empty when not needed)."""
        return []

    @staticmethod
    def alternatives(spec: str) -> List[str]:
        """Split an ``a|b`` package specification."""
        return [p.strip() for p in spec.split("|") if p.strip()]

    def resolve(self, spec: str) -> str:
        """Pick the installed alternative, else the first one available, else the first."""
        alts = self.alternatives(spec)
        for p in alts:
            if self.is_installed(p):
                return p
        for p in alts:
            if self.is_available(p):
                return p
        return alts[0]

    def is_available(self, package: str) -> bool:
        """``True`` when the repositories know ``package`` (best effort)."""
        return True

    def missing(self, specs: Sequence[str]) -> List[str]:
        """Resolved package names among ``specs`` that are not installed."""
        out: List[str] = []
        for spec in specs:
            alts = self.alternatives(spec)
            if any(self.is_installed(p) for p in alts):
                continue
            pkg = self.resolve(spec)
            if pkg not in out:
                out.append(pkg)
        return out


class AptManager(PackageManager):
    """Debian, Ubuntu, Linux Mint (dpkg/apt)."""

    family, name = "debian", "apt"

    def is_installed(self, package: str) -> bool:
        r = self.runner.run(CommandSpec(["dpkg-query", "-W", "-f=${Status}", package], timeout=20))
        return r.ok and "install ok installed" in r.stdout

    def is_available(self, package: str) -> bool:
        r = self.runner.run(CommandSpec(["apt-cache", "show", "--no-all-versions", package], timeout=30))
        return r.ok and bool(r.stdout.strip())

    def refresh_command(self) -> List[str]:
        return ["apt-get", "update"]

    def install_command(self, packages, assume_yes=False):
        return ["apt-get", "install", "--no-install-recommends"] + (["-y"] if assume_yes else []) + list(packages)

    def remove_command(self, packages, assume_yes=False):
        return ["apt-get", "remove"] + (["-y"] if assume_yes else []) + list(packages)


class DnfManager(PackageManager):
    """Fedora (dnf / dnf5)."""

    family, name = "fedora", "dnf"

    def is_installed(self, package: str) -> bool:
        return self.runner.run(CommandSpec(["rpm", "-q", "--quiet", package], timeout=20)).ok

    def is_available(self, package: str) -> bool:
        r = self.runner.run(CommandSpec(["dnf", "-q", "list", "--available", package], timeout=90))
        return r.ok

    def install_command(self, packages, assume_yes=False):
        return ["dnf", "install"] + (["-y"] if assume_yes else []) + list(packages)

    def remove_command(self, packages, assume_yes=False):
        return ["dnf", "remove"] + (["-y"] if assume_yes else []) + list(packages)


class RhelDnfManager(DnfManager):
    """RHEL, Rocky, AlmaLinux, CentOS Stream (dnf + EPEL)."""

    family = "rhel"

    def repository_commands(self, distro: DistroInfo) -> List[List[str]]:
        """Commands enabling EPEL (and CRB on EL9+) before installing Yubico tools."""
        cmds = [["dnf", "install", "-y", "epel-release"]]
        if distro.major_version >= 9:
            cmds.insert(0, ["dnf", "config-manager", "--set-enabled", "crb"])
        elif distro.major_version == 8:
            cmds.insert(0, ["dnf", "config-manager", "--set-enabled", "powertools"])
        return cmds


class EmergeManager(PackageManager):
    """Gentoo (portage). Atoms are ``category/name``."""

    family, name = "gentoo", "emerge"

    def is_installed(self, package: str) -> bool:
        if self.runner.which("qlist"):
            r = self.runner.run(CommandSpec(["qlist", "-I", package], timeout=20))
            return r.ok and bool(r.stdout.strip())
        import glob
        return bool(glob.glob(f"/var/db/pkg/{package}-[0-9]*"))

    def install_command(self, packages, assume_yes=False):
        return ["emerge", "--noreplace"] + ([] if assume_yes else ["--ask"]) + list(packages)

    def remove_command(self, packages, assume_yes=False):
        return ["emerge", "--deselect"] + list(packages)


_REGISTRY: Dict[str, Type[PackageManager]] = {
    "debian": AptManager, "fedora": DnfManager, "rhel": RhelDnfManager, "gentoo": EmergeManager,
}


def package_manager_for(distro: DistroInfo, runner: CommandRunner) -> PackageManager:
    """Factory: package manager matching ``distro``.

    :raises UnsupportedError: on an unsupported family.
    """
    cls = _REGISTRY.get(distro.family)
    if cls is None:
        raise UnsupportedError(f"unsupported distribution: {distro.pretty_name}",
                               hint="supported: Debian, Ubuntu, Mint, Fedora, RHEL/Rocky/Alma, Gentoo")
    return cls(runner)
