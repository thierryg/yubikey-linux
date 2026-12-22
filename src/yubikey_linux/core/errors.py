"""Exception hierarchy.

Every error raised on purpose by the package derives from :class:`YklError`,
so front ends can catch a single base class, print a translated message and
map the error to a stable process exit code (:attr:`YklError.exit_code`).
"""

from __future__ import annotations

from typing import Optional


class YklError(Exception):
    """Base class of all expected, user-reportable errors.

    :param message: human-readable message (US English, used in logs).
    :param hint: optional remediation advice shown to the operator.
    """

    exit_code = 1

    def __init__(self, message: str, hint: Optional[str] = None) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint

    def __str__(self) -> str:
        if self.hint:
            return f"{self.message} (hint: {self.hint})"
        return self.message


class ValidationError(YklError):
    """An input value (option, path, identifier) is invalid."""

    exit_code = 2


class DependencyError(YklError):
    """A required binary, library, PAM module or service is missing."""

    exit_code = 3


class CommandError(YklError):
    """An external command failed or timed out.

    :param argv: the command line (secrets already redacted).
    :param returncode: process exit status, ``None`` on timeout.
    :param stderr: captured standard error, truncated.
    """

    exit_code = 4

    def __init__(self, message: str, argv=None, returncode=None, stderr: str = "",
                 hint: Optional[str] = None) -> None:
        super().__init__(message, hint)
        self.argv = list(argv or [])
        self.returncode = returncode
        self.stderr = stderr


class PermissionDeniedError(YklError):
    """The operation needs privileges the current process does not hold."""

    exit_code = 5


class DeviceError(YklError):
    """A device is absent, busy, locked or answered unexpectedly."""

    exit_code = 6


class UnsupportedError(YklError):
    """The device, distribution or firmware does not support the request."""

    exit_code = 7


class ConfigurationError(YklError):
    """A configuration file is malformed or in an unexpected state."""

    exit_code = 8


class TransactionError(YklError):
    """Applying a change set failed; :attr:`rolled_back` tells whether the
    previous state was restored."""

    exit_code = 9

    def __init__(self, message: str, rolled_back: bool, hint: Optional[str] = None) -> None:
        super().__init__(message, hint)
        self.rolled_back = rolled_back


class SafetyError(YklError):
    """A safety guard refused a change that could lock the operator out."""

    exit_code = 10
