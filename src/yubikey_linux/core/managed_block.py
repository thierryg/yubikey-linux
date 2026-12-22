"""Managed blocks inside foreign configuration files.

The configurator never rewrites a whole user file it does not own. It
inserts, replaces or removes a *managed block* delimited by marker comments::

    # BEGIN yubikey-linux:pam-u2f
    auth sufficient pam_u2f.so cue
    # END yubikey-linux:pam-u2f

These functions are pure (text in, text out) so they are exhaustively unit
tested; :mod:`yubikey_linux.core.transaction` handles the file I/O.
"""

from __future__ import annotations

import re
from typing import List, Optional, Tuple

from .errors import ConfigurationError

MARKER_PREFIX = "yubikey-linux"


def markers(block_id: str, comment: str = "#") -> Tuple[str, str]:
    """Return the BEGIN/END marker lines for ``block_id``."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", block_id):
        raise ValueError(f"invalid block id: {block_id!r}")
    return (f"{comment} BEGIN {MARKER_PREFIX}:{block_id}",
            f"{comment} END {MARKER_PREFIX}:{block_id}")


def find_block(text: str, block_id: str, comment: str = "#") -> Optional[Tuple[int, int]]:
    """Return ``(begin_line, end_line)`` indexes of the block, or ``None``.

    :raises ConfigurationError: on an unterminated or duplicated block.
    """
    begin, end = markers(block_id, comment)
    lines = text.splitlines()
    starts = [i for i, l in enumerate(lines) if l.strip() == begin]
    ends = [i for i, l in enumerate(lines) if l.strip() == end]
    if not starts and not ends:
        return None
    if len(starts) != 1 or len(ends) != 1 or ends[0] < starts[0]:
        raise ConfigurationError(f"corrupted managed block '{block_id}' "
                                 f"({len(starts)} begin / {len(ends)} end markers)",
                                 hint="remove the yubikey-linux markers manually")
    return starts[0], ends[0]


def get_block(text: str, block_id: str, comment: str = "#") -> Optional[str]:
    """Return the body of the block (without markers) or ``None``."""
    pos = find_block(text, block_id, comment)
    if pos is None:
        return None
    lines = text.splitlines()
    return "\n".join(lines[pos[0] + 1:pos[1]])


def upsert_block(text: str, block_id: str, body: str, comment: str = "#",
                 position: str = "end", anchor: Optional[str] = None) -> str:
    """Insert or replace the managed block.

    :param position: where a *new* block goes: ``"end"``, ``"start"``,
        ``"before"`` / ``"after"`` the first line matching ``anchor`` (regex),
        or ``"after_last"`` the last matching line. When the anchor is not
        found the block is appended.
    :returns: the new text, always ending with a newline.
    """
    begin, end = markers(block_id, comment)
    block = [begin] + body.rstrip("\n").splitlines() + [end]
    lines = text.splitlines()
    pos = find_block(text, block_id, comment)
    if pos is not None:
        lines[pos[0]:pos[1] + 1] = block
        return "\n".join(lines) + "\n"
    if position == "start":
        idx = _after_leading_comments(lines)
    elif position in ("before", "after", "after_last") and anchor:
        rx = re.compile(anchor)
        hits = [i for i, l in enumerate(lines) if rx.search(l)]
        if not hits:
            idx = len(lines)
        elif position == "before":
            idx = hits[0]
        elif position == "after":
            idx = hits[0] + 1
        else:
            idx = hits[-1] + 1
    else:
        idx = len(lines)
    lines[idx:idx] = block
    return "\n".join(lines) + "\n"


def remove_block(text: str, block_id: str, comment: str = "#") -> str:
    """Remove the managed block if present; otherwise return ``text`` unchanged."""
    pos = find_block(text, block_id, comment)
    if pos is None:
        return text
    lines = text.splitlines()
    del lines[pos[0]:pos[1] + 1]
    return ("\n".join(lines) + "\n") if lines else ""


def list_blocks(text: str, comment: str = "#") -> List[str]:
    """Identifiers of every managed block present in ``text``."""
    rx = re.compile(rf"^\s*{re.escape(comment)} BEGIN {MARKER_PREFIX}:([A-Za-z0-9_.-]+)\s*$")
    return [m.group(1) for m in (rx.match(l) for l in text.splitlines()) if m]


def _after_leading_comments(lines: List[str]) -> int:
    """Index after an initial run of comment/blank lines (keeps shebangs and headers)."""
    i = 0
    while i < len(lines) and (not lines[i].strip() or lines[i].lstrip().startswith("#")):
        i += 1
    return i
