"""Audit domain model: checks, findings, scores (Strategy + Registry patterns)."""

from __future__ import annotations

import abc
import enum
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from ..core.runner import CommandRunner, CommandSpec
from ..core.fsutil import read_text


class Status(str, enum.Enum):
    """Outcome of a check."""

    PASS = "pass"
    WARN = "warn"
    FAIL = "fail"
    NA = "n/a"          # not applicable on this host
    ERROR = "error"     # the check itself could not run


class Severity(str, enum.Enum):
    """Impact when the check fails; also its weight in the score."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


WEIGHTS = {Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 4, Severity.CRITICAL: 8}

DOMAINS = {
    "keys": "Hardware keys",
    "authentication": "Authentication (PAM, sudo, session)",
    "remote": "Remote access (SSH)",
    "platform": "Platform integrity (Secure Boot, TPM, disk)",
    "kernel": "Kernel hardening",
    "control": "Access control, audit and devices",
    "maintenance": "Updates and maintenance",
}


@dataclass
class Finding:
    """Result of one check."""

    check_id: str
    title: str
    domain: str
    severity: Severity
    status: Status
    evidence: str = ""
    remediation: str = ""
    usage: Optional[str] = None      # usage id that fixes it

    def to_dict(self) -> Dict[str, Any]:
        """JSON representation."""
        return {"id": self.check_id, "title": self.title, "domain": self.domain,
                "severity": self.severity.value, "status": self.status.value, "evidence": self.evidence,
                "remediation": self.remediation, "usage": self.usage}


@dataclass
class AuditEnv:
    """Injectable view of the host so every check is unit-testable."""

    runner: CommandRunner
    read: Callable[[str], Optional[str]] = read_text
    exists: Callable[[str], bool] = None  # type: ignore[assignment]
    devices: List[Any] = field(default_factory=list)
    user_home: str = "/root"
    user_name: str = "root"
    family: str = "debian"

    def __post_init__(self) -> None:
        if self.exists is None:
            import os
            self.exists = os.path.exists
        reader = self.read

        def safe_read(path: str) -> Optional[str]:
            try:
                return reader(path)
            except (PermissionError, IsADirectoryError):
                self.unreadable.append(path)
                return None
        self.read = safe_read  # type: ignore[assignment]

    unreadable: List[str] = field(default_factory=list)

    def sysctl(self, key: str) -> Optional[str]:
        """Value of a sysctl from /proc/sys (``None`` when absent)."""
        v = self.read("/proc/sys/" + key.replace(".", "/"))
        return v.strip() if v is not None else None

    def cmd(self, *argv: str, timeout: float = 15) -> Optional[str]:
        """stdout of a command when it succeeds and is installed, else ``None``."""
        if not self.runner.which(argv[0]):
            return None
        r = self.runner.run(CommandSpec(list(argv), timeout=timeout, input_text=""))
        return r.stdout if r.ok else None

    def cmd_status(self, *argv: str, timeout: float = 15) -> Optional[int]:
        """Exit status of a command (``None`` when not installed)."""
        if not self.runner.which(argv[0]):
            return None
        return self.runner.run(CommandSpec(list(argv), timeout=timeout, input_text="")).returncode


class Check(abc.ABC):
    """One audit rule."""

    id: str = ""
    title: str = ""
    domain: str = "control"
    severity: Severity = Severity.MEDIUM
    remediation: str = ""
    usage: Optional[str] = None

    @abc.abstractmethod
    def evaluate(self, env: AuditEnv) -> "tuple[Status, str]":
        """Return ``(status, evidence)``."""

    def run(self, env: AuditEnv) -> Finding:
        """Evaluate, converting unexpected errors into :attr:`Status.ERROR`."""
        try:
            status, evidence = self.evaluate(env)
        except Exception as exc:  # noqa: BLE001 - one broken check must not break the dashboard
            status, evidence = Status.ERROR, f"{type(exc).__name__}: {exc}"
        return Finding(self.id, self.title, self.domain, self.severity, status, evidence,
                       self.remediation if status in (Status.FAIL, Status.WARN) else "", self.usage)


@dataclass
class DomainScore:
    """Score of one domain (0-100, ``None`` when nothing applies)."""

    domain: str
    score: Optional[int]
    passed: int
    warned: int
    failed: int


@dataclass
class AuditReport:
    """All findings plus scores."""

    findings: List[Finding]

    @staticmethod
    def _score(findings: List[Finding]) -> Optional[int]:
        total = got = 0.0
        for f in findings:
            if f.status in (Status.NA, Status.ERROR):
                continue
            w = WEIGHTS[f.severity]
            total += w
            got += w if f.status is Status.PASS else w / 2 if f.status is Status.WARN else 0
        return round(100 * got / total) if total else None

    @property
    def score(self) -> Optional[int]:
        """Overall weighted score."""
        return self._score(self.findings)

    @property
    def grade(self) -> str:
        """Letter grade A-F."""
        s = self.score
        if s is None:
            return "-"
        return "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 60 else "D" if s >= 40 else "F"

    def domains(self) -> List[DomainScore]:
        """Score per domain in :data:`DOMAINS` order."""
        out = []
        for d in DOMAINS:
            fs = [f for f in self.findings if f.domain == d]
            if not fs:
                continue
            out.append(DomainScore(d, self._score(fs), sum(f.status is Status.PASS for f in fs),
                                   sum(f.status is Status.WARN for f in fs),
                                   sum(f.status is Status.FAIL for f in fs)))
        return out

    def failed(self) -> List[Finding]:
        """Failed and warned findings, most severe first."""
        order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]
        bad = [f for f in self.findings if f.status in (Status.FAIL, Status.WARN)]
        return sorted(bad, key=lambda f: (order.index(f.severity), f.status is not Status.FAIL))

    def to_dict(self) -> Dict[str, Any]:
        """JSON representation."""
        return {"score": self.score, "grade": self.grade,
                "domains": [{"domain": d.domain, "title": DOMAINS[d.domain], "score": d.score,
                             "pass": d.passed, "warn": d.warned, "fail": d.failed} for d in self.domains()],
                "findings": [f.to_dict() for f in self.findings]}
