"""Runs the checks (optionally filtered) and builds the report."""

from __future__ import annotations

from typing import Iterable, List, Optional

from .checks import default_checks
from .model import AuditEnv, AuditReport, Check


class Auditor:
    """Executes a list of checks against an :class:`AuditEnv`."""

    def __init__(self, checks: Optional[List[Check]] = None) -> None:
        self.checks = checks if checks is not None else default_checks()
        ids = [c.id for c in self.checks]
        dup = {i for i in ids if ids.count(i) > 1}
        if dup:
            raise ValueError(f"duplicated check ids: {sorted(dup)}")

    def run(self, env: AuditEnv, domains: Optional[Iterable[str]] = None) -> AuditReport:
        """Run every check (or only those of ``domains``)."""
        wanted = set(domains) if domains else None
        return AuditReport([c.run(env) for c in self.checks if wanted is None or c.domain in wanted])
