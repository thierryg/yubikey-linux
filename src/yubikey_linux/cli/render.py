"""Plain-text rendering helpers for the CLI (tables, colors, JSON)."""

from __future__ import annotations

import json
import os
import sys
import unicodedata
from typing import Any, Iterable, List, Sequence

COLORS = {"pass": "32", "ready": "32", "configured": "36", "available": "32", "ok": "32",
          "warn": "33", "missing_dependency": "33", "no_device": "33", "unavailable": "33",
          "requires_firmware": "33", "fail": "31", "error": "31", "unsupported": "90", "n/a": "90",
          "unknown": "90"}


def use_color(stream=sys.stdout) -> bool:
    """Color only on a TTY and when NO_COLOR is unset (https://no-color.org)."""
    return stream.isatty() and "NO_COLOR" not in os.environ


def color(text: str, key: str, enabled: bool) -> str:
    """Wrap ``text`` in the ANSI color mapped to ``key``."""
    code = COLORS.get(key.lower())
    return f"\033[{code}m{text}\033[0m" if enabled and code else text


def width(s: str) -> int:
    """Display width (CJK characters count double, ANSI escapes count zero)."""
    import re
    s = re.sub(r"\033\[[0-9;]*m", "", s)
    return sum(2 if unicodedata.east_asian_width(c) in ("W", "F") else 1 for c in s)


def table(headers: Sequence[str], rows: Iterable[Sequence[Any]], max_col: int = 60) -> str:
    """Fixed-width table (no external dependency)."""
    rows = [[("" if v is None else str(v)) for v in r] for r in rows]
    rows = [[v if width(v) <= max_col else v[:max_col - 1] + "…" for v in r] for r in rows]
    widths = [max([width(h)] + [width(r[i]) for r in rows]) for i, h in enumerate(headers)]

    def line(cells: List[str]) -> str:
        return "  ".join(c + " " * (widths[i] - width(c)) for i, c in enumerate(cells)).rstrip()
    out = [line(list(headers)), line(["-" * w for w in widths])]
    out += [line(r) for r in rows]
    return "\n".join(out)


def dump_json(data: Any) -> str:
    """Pretty JSON (UTF-8 kept readable)."""
    return json.dumps(data, indent=2, ensure_ascii=False, default=str)
