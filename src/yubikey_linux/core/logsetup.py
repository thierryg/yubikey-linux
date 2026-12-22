"""Logging configuration with secret redaction."""

from __future__ import annotations

import logging
import logging.handlers
import re
from pathlib import Path
from typing import Optional

from .. import APP_ID
from .fsutil import xdg_dir

#: Patterns whose captured value is masked in every log record.
SECRET_PATTERNS = [
    re.compile(r"(?i)(pin|puk|password|passphrase|secret|token|management[-_ ]key)(\s*[=:]\s*|\s+)(\S+)"),
]


class RedactingFilter(logging.Filter):
    """Masks values that look like secrets (``pin=123456`` -> ``pin=***``)."""

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        for rx in SECRET_PATTERNS:
            msg = rx.sub(lambda m: f"{m.group(1)}{m.group(2)}***", msg)
        record.msg, record.args = msg, ()
        return True


def setup_logging(verbosity: int = 0, log_file: Optional[Path] = None) -> None:
    """Configure the root logger.

    :param verbosity: 0 = warnings, 1 = info, 2+ = debug.
    :param log_file: rotating log file; defaults to
        ``~/.local/state/yubikey-linux/yubikey-linux.log``.
    """
    level = logging.WARNING if verbosity <= 0 else logging.INFO if verbosity == 1 else logging.DEBUG
    root = logging.getLogger()
    root.setLevel(logging.DEBUG)
    for h in list(root.handlers):
        root.removeHandler(h)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    console = logging.StreamHandler()
    console.setLevel(level)
    console.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
    console.addFilter(RedactingFilter())
    root.addHandler(console)
    path = log_file or xdg_dir("state") / APP_ID / f"{APP_ID}.log"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fh = logging.handlers.RotatingFileHandler(path, maxBytes=1_000_000, backupCount=3)
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(fmt)
        fh.addFilter(RedactingFilter())
        root.addHandler(fh)
    except OSError:
        root.debug("file logging disabled: cannot write %s", path)
