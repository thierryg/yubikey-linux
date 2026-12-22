"""Dependency catalog and checker.

The catalog (``data/dependencies.json``) describes every external component
with how to *probe* it and which *package* provides it on each family. The
:class:`DependencyChecker` produces a :class:`DependencyReport` used at start
up, by ``yubikey-linux doctor`` and by usages to compute their availability.
"""

from __future__ import annotations

import glob
import importlib.util
import os
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Sequence

from ..core.runner import CommandRunner
from ..data import load_json

#: Directories searched for PAM modules (multiarch aware).
PAM_DIRS = ["/lib/security", "/lib64/security", "/usr/lib/security", "/usr/lib64/security",
            "/lib/*-linux-gnu*/security", "/usr/lib/*-linux-gnu*/security"]
#: Directories searched for shared libraries such as PKCS#11 modules.
LIB_DIRS = ["/usr/lib", "/usr/lib64", "/lib", "/lib64", "/usr/lib/*-linux-gnu*", "/usr/local/lib",
            "/usr/lib/pkcs11", "/usr/lib64/pkcs11", "/usr/lib/*-linux-gnu*/pkcs11"]


@dataclass(frozen=True)
class Dependency:
    """One external component."""

    id: str
    kind: str                     # binary | file | library | pam_module | python_module
    probe: Sequence[str]
    description: str
    packages: Dict[str, List[str]]
    required: bool = False
    group: str = "core"
    used_by: Sequence[str] = ()
    caution: str = ""             # side effect of merely installing the package

    def packages_for(self, family: str) -> List[str]:
        """Package specifications for ``family`` (may contain ``a|b`` alternatives)."""
        return list(self.packages.get(family, []))


@dataclass
class DependencyStatus:
    """Probe result for one dependency."""

    dependency: Dependency
    present: bool
    location: str = ""

    def to_dict(self) -> Dict[str, object]:
        """JSON representation."""
        d = self.dependency
        return {"id": d.id, "kind": d.kind, "present": self.present, "location": self.location,
                "required": d.required, "group": d.group, "used_by": list(d.used_by),
                "description": d.description}


@dataclass
class DependencyReport:
    """Result of a full dependency check."""

    statuses: List[DependencyStatus] = field(default_factory=list)

    def by_id(self, dep_id: str) -> Optional[DependencyStatus]:
        """Status of ``dep_id`` or ``None`` when unknown."""
        return next((s for s in self.statuses if s.dependency.id == dep_id), None)

    def present(self, dep_id: str) -> bool:
        """``True`` when ``dep_id`` is installed."""
        s = self.by_id(dep_id)
        return bool(s and s.present)

    @property
    def missing(self) -> List[DependencyStatus]:
        """Every absent dependency."""
        return [s for s in self.statuses if not s.present]

    @property
    def missing_required(self) -> List[DependencyStatus]:
        """Absent dependencies flagged ``required``."""
        return [s for s in self.missing if s.dependency.required]

    @property
    def ok(self) -> bool:
        """``True`` when every *required* dependency is present."""
        return not self.missing_required

    def missing_for(self, usage: str) -> List[DependencyStatus]:
        """Missing dependencies used by ``usage``."""
        return [s for s in self.missing if usage in s.dependency.used_by]

    def missing_among(self, ids: Iterable[str]) -> List[DependencyStatus]:
        """Missing dependencies among ``ids`` (exactly these, nothing implied)."""
        wanted = set(ids)
        return [s for s in self.missing if s.dependency.id in wanted]

    def packages_to_install(self, family: str, groups: Optional[Iterable[str]] = None) -> List[str]:
        """Package specifications covering missing dependencies (deduplicated)."""
        groups = set(groups) if groups else None
        out: List[str] = []
        for s in self.missing:
            if groups is not None and s.dependency.group not in groups and not s.dependency.required:
                continue
            for p in s.dependency.packages_for(family):
                if p not in out:
                    out.append(p)
        return out

    def to_list(self) -> List[Dict[str, object]]:
        """JSON representation."""
        return [s.to_dict() for s in self.statuses]


class DependencyCatalog:
    """Repository of :class:`Dependency` definitions."""

    def __init__(self, raw: Optional[dict] = None) -> None:
        raw = raw if raw is not None else load_json("dependencies.json")
        self.raw = raw
        self.dependencies: List[Dependency] = [
            Dependency(id=d["id"], kind=d["kind"], probe=tuple(d["probe"]),
                       description=d["description"], packages=d["packages"],
                       required=d.get("required", False), group=d.get("group", "core"),
                       used_by=tuple(d.get("used_by", ())), caution=d.get("caution", ""))
            for d in raw["dependencies"]]

    def get(self, dep_id: str) -> Dependency:
        """Return ``dep_id``; raise ``KeyError`` when unknown."""
        for d in self.dependencies:
            if d.id == dep_id:
                return d
        raise KeyError(dep_id)

    def groups(self) -> List[str]:
        """Distinct dependency groups in catalog order."""
        seen: List[str] = []
        for d in self.dependencies:
            if d.group not in seen:
                seen.append(d.group)
        return seen

    def all_packages(self, family: str, groups: Optional[Iterable[str]] = None) -> List[str]:
        """Every package for ``family`` (optionally restricted to ``groups``)."""
        groups = set(groups) if groups else None
        out: List[str] = []
        for d in self.dependencies:
            if groups is None or d.group in groups or d.required:
                for p in d.packages_for(family):
                    if p not in out:
                        out.append(p)
        return out


class DependencyChecker:
    """Probes the host for each catalog entry.

    File-system probes are injectable (``glob_fn``, ``exists_fn``,
    ``module_fn``) so the checker is fully unit-testable.
    """

    def __init__(self, runner: CommandRunner, catalog: Optional[DependencyCatalog] = None,
                 glob_fn: Callable[[str], List[str]] = glob.glob,
                 exists_fn: Callable[[str], bool] = os.path.exists,
                 module_fn: Optional[Callable[[str], bool]] = None) -> None:
        self.runner = runner
        self.catalog = catalog or DependencyCatalog()
        self._glob = glob_fn
        self._exists = exists_fn
        self._module = module_fn or (lambda m: importlib.util.find_spec(m) is not None)

    def check_one(self, dep: Dependency) -> DependencyStatus:
        """Probe one dependency."""
        if dep.kind == "binary":
            for prog in dep.probe:
                path = self.runner.which(prog)
                if path:
                    return DependencyStatus(dep, True, path)
            return DependencyStatus(dep, False)
        if dep.kind == "file":
            for p in dep.probe:
                if self._exists(p):
                    return DependencyStatus(dep, True, p)
            return DependencyStatus(dep, False)
        if dep.kind in ("pam_module", "library"):
            dirs = PAM_DIRS if dep.kind == "pam_module" else LIB_DIRS
            for name in dep.probe:
                for d in dirs:
                    hits = self._glob(os.path.join(d, name))
                    if hits:
                        return DependencyStatus(dep, True, sorted(hits)[0])
            return DependencyStatus(dep, False)
        if dep.kind == "python_module":
            for mod in dep.probe:
                try:
                    if self._module(mod):
                        return DependencyStatus(dep, True, mod)
                except (ImportError, ValueError):
                    continue
            return DependencyStatus(dep, False)
        raise ValueError(f"unknown dependency kind: {dep.kind}")

    def check(self, ids: Optional[Iterable[str]] = None) -> DependencyReport:
        """Probe every dependency (or only ``ids``)."""
        wanted = set(ids) if ids else None
        return DependencyReport([self.check_one(d) for d in self.catalog.dependencies
                                 if wanted is None or d.id in wanted])
