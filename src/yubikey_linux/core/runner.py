"""External command execution.

All interaction with external tools (``ykman``, ``gpg``, ``ssh-keygen``,
``systemctl``...) goes through a :class:`CommandRunner`. This single seam
gives three properties:

* **Testability** -- unit tests inject a scripted runner instead of spawning
  processes.
* **Dry-run** -- :class:`DryRunRunner` records the commands a plan would run.
* **Safety** -- :class:`SubprocessRunner` never uses a shell, enforces a
  timeout, forces the C locale so parsers see stable output, and redacts
  secrets before anything is logged.
"""

from __future__ import annotations

import abc
import logging
import os
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Mapping, Optional, Sequence

from .errors import CommandError, DependencyError

log = logging.getLogger(__name__)

#: Placeholder written instead of a secret value in logs and journals.
REDACTED = "***"


@dataclass(frozen=True)
class CommandResult:
    """Outcome of one command."""

    argv: Sequence[str]
    returncode: int
    stdout: str = ""
    stderr: str = ""
    duration: float = 0.0

    @property
    def ok(self) -> bool:
        """``True`` when the command exited with status 0."""
        return self.returncode == 0


@dataclass
class CommandSpec:
    """Full description of a command to execute.

    :param argv: program and arguments, never interpreted by a shell.
    :param input_text: data written to standard input.
    :param secrets: values that must never appear in logs (PINs, seeds).
    :param timeout: seconds before the process is killed.
    :param env: extra environment variables.
    :param check: raise :class:`CommandError` on a non-zero status.
    :param interactive: inherit the terminal (stdin/stdout/stderr) so the tool
        can prompt the user (``gpg --card-edit``, touch prompts).
    """

    argv: Sequence[str]
    input_text: Optional[str] = None
    secrets: Sequence[str] = field(default_factory=tuple)
    timeout: float = 60.0
    env: Mapping[str, str] = field(default_factory=dict)
    check: bool = False
    interactive: bool = False
    cwd: Optional[str] = None
    #: run as this user when the configurator runs as root (user keyrings, user files)
    run_as: Optional[str] = None


def redact(argv: Iterable[str], secrets: Iterable[str]) -> List[str]:
    """Return ``argv`` with every occurrence of a secret replaced by ``***``.

    >>> redact(["ykman", "piv", "--pin", "123456"], ["123456"])
    ['ykman', 'piv', '--pin', '***']
    """
    secrets = [s for s in secrets if s]
    out = []
    for arg in argv:
        for s in secrets:
            arg = arg.replace(s, REDACTED)
        out.append(arg)
    return out


class CommandRunner(abc.ABC):
    """Strategy interface for running external commands."""

    @abc.abstractmethod
    def run(self, spec: CommandSpec) -> CommandResult:
        """Execute ``spec`` and return its result."""

    @abc.abstractmethod
    def which(self, program: str) -> Optional[str]:
        """Return the absolute path of ``program`` or ``None``."""

    # Convenience wrappers -------------------------------------------------
    def call(self, *argv: str, timeout: float = 60.0, check: bool = False,
             input_text: Optional[str] = None, secrets: Sequence[str] = (),
             env: Optional[Mapping[str, str]] = None, cwd: Optional[str] = None) -> CommandResult:
        """Shorthand for :meth:`run` with positional arguments."""
        return self.run(CommandSpec(list(argv), input_text=input_text, secrets=tuple(secrets),
                                    timeout=timeout, env=dict(env or {}), check=check, cwd=cwd))

    def output(self, *argv: str, timeout: float = 60.0) -> str:
        """Run a command that must succeed and return its standard output."""
        return self.call(*argv, timeout=timeout, check=True).stdout

    def require(self, program: str, package_hint: str = "") -> str:
        """Return the path of ``program`` or raise :class:`DependencyError`."""
        path = self.which(program)
        if not path:
            raise DependencyError(f"required program '{program}' is not installed",
                                  hint=package_hint or None)
        return path


class SubprocessRunner(CommandRunner):
    """Runs commands with :mod:`subprocess` (no shell, C locale, timeouts)."""

    #: Environment variables forced for every command so output is parseable.
    BASE_ENV = {"LC_ALL": "C", "LANG": "C"}

    def __init__(self, extra_path: Sequence[str] = ()) -> None:
        self._extra_path = list(extra_path)

    def which(self, program: str) -> Optional[str]:
        path = os.environ.get("PATH", "")
        extra = [p for p in self._extra_path + ["/usr/sbin", "/sbin"] if p not in path.split(":")]
        return shutil.which(program, path=":".join([path] + extra) if extra else path)

    def run(self, spec: CommandSpec) -> CommandResult:
        if not spec.argv:
            raise ValueError("empty command")
        shown = " ".join(redact(spec.argv, spec.secrets))
        exe = self.which(spec.argv[0]) if "/" not in spec.argv[0] else spec.argv[0]
        if not exe:
            raise DependencyError(f"program not found: {spec.argv[0]}")
        env = dict(os.environ)
        if not spec.interactive:
            env.update(self.BASE_ENV)
        env.update(spec.env)
        argv_tail = list(spec.argv[1:])
        if spec.run_as and spec.run_as != "root" and os.geteuid() == 0:
            # Drop to the operator for user-scoped tools (gpg keyring, agent socket, $HOME files).
            import pwd
            pw = pwd.getpwnam(spec.run_as)
            runuser = self.which("runuser") or "runuser"
            argv_tail = ["-u", spec.run_as, "--", "env", f"HOME={pw.pw_dir}", f"USER={pw.pw_name}",
                         f"LOGNAME={pw.pw_name}", exe] + argv_tail
            exe = runuser
        log.debug("exec: %s", shown)
        start = time.monotonic()
        try:
            if spec.interactive:
                proc = subprocess.run([exe] + argv_tail, env=env, cwd=spec.cwd,
                                      timeout=spec.timeout, check=False)
                stdout, stderr = "", ""
            else:
                proc = subprocess.run([exe] + argv_tail, env=env, cwd=spec.cwd,
                                      input=spec.input_text, capture_output=True,
                                      text=True, errors="replace",
                                      timeout=spec.timeout, check=False)
                stdout, stderr = proc.stdout, proc.stderr
        except subprocess.TimeoutExpired as exc:
            raise CommandError(f"command timed out after {spec.timeout:.0f}s: {shown}",
                               argv=redact(spec.argv, spec.secrets), returncode=None,
                               hint="the device may be waiting for a touch or a PIN") from exc
        except OSError as exc:
            raise CommandError(f"cannot execute {shown}: {exc}",
                               argv=redact(spec.argv, spec.secrets)) from exc
        result = CommandResult(tuple(redact(spec.argv, spec.secrets)), proc.returncode,
                               stdout, _scrub(stderr, spec.secrets), time.monotonic() - start)
        log.debug("exit %d in %.2fs: %s", result.returncode, result.duration, shown)
        if spec.check and not result.ok:
            raise CommandError(f"command failed ({result.returncode}): {shown}",
                               argv=result.argv, returncode=result.returncode,
                               stderr=result.stderr[-2000:])
        return result


class DryRunRunner(CommandRunner):
    """Records commands instead of running them.

    Read-only probes can be delegated to a real runner (``delegate``) so a dry
    run still sees the actual system state, while every command flagged as
    mutating is only recorded.
    """

    def __init__(self, delegate: Optional[CommandRunner] = None) -> None:
        self.delegate = delegate
        self.recorded: List[List[str]] = []

    def which(self, program: str) -> Optional[str]:
        return self.delegate.which(program) if self.delegate else f"/usr/bin/{program}"

    def run(self, spec: CommandSpec) -> CommandResult:
        self.recorded.append(redact(spec.argv, spec.secrets))
        return CommandResult(tuple(redact(spec.argv, spec.secrets)), 0, "", "")


class ScriptedRunner(CommandRunner):
    """Deterministic runner for tests and demos.

    Responses are looked up by the longest matching argv prefix::

        r = ScriptedRunner({("ykman", "list"): CommandResult(("ykman",), 0, "YubiKey 5")})
    """

    def __init__(self, responses: Optional[Dict[tuple, CommandResult]] = None,
                 programs: Iterable[str] = ()) -> None:
        self.responses: Dict[tuple, CommandResult] = dict(responses or {})
        self.programs = set(programs)
        self.calls: List[CommandSpec] = []

    def add(self, prefix: Sequence[str], stdout: str = "", returncode: int = 0,
            stderr: str = "") -> "ScriptedRunner":
        """Register a response for every command starting with ``prefix``."""
        self.responses[tuple(prefix)] = CommandResult(tuple(prefix), returncode, stdout, stderr)
        self.programs.add(prefix[0])
        return self

    def which(self, program: str) -> Optional[str]:
        return f"/usr/bin/{program}" if program in self.programs else None

    def run(self, spec: CommandSpec) -> CommandResult:
        self.calls.append(spec)
        argv = tuple(spec.argv)
        best = None
        for prefix in self.responses:
            if argv[:len(prefix)] == prefix and (best is None or len(prefix) > len(best)):
                best = prefix
        if best is None:
            result = CommandResult(argv, 127, "", f"{argv[0]}: not scripted")
        else:
            r = self.responses[best]
            result = CommandResult(argv, r.returncode, r.stdout, r.stderr)
        if spec.check and not result.ok:
            raise CommandError(f"command failed ({result.returncode}): {' '.join(argv)}",
                               argv=argv, returncode=result.returncode, stderr=result.stderr)
        return result

    def commands(self) -> List[List[str]]:
        """argv of every call received, in order."""
        return [list(c.argv) for c in self.calls]


def _scrub(text: str, secrets: Iterable[str]) -> str:
    for s in secrets:
        if s:
            text = text.replace(s, REDACTED)
    return text
