"""Minimal HID report-descriptor parser.

Only what is needed to recognise a FIDO authenticator: the CTAPHID
specification requires usage page ``0xF1D0`` (FIDO Alliance) and usage
``0x01`` (CTAPHID) on the top-level collection.
"""

from __future__ import annotations

from typing import Iterator, List, Tuple

FIDO_USAGE_PAGE = 0xF1D0
FIDO_USAGE_CTAPHID = 0x01

# Global item tag for Usage Page (bTag=0, bType=1 -> 0x04) and local Usage (0x08).
_TAG_USAGE_PAGE = 0x04
_TAG_USAGE = 0x08
_TAG_COLLECTION = 0xA0


def iter_items(desc: bytes) -> Iterator[Tuple[int, int]]:
    """Yield ``(tag_and_type, value)`` for each short item of ``desc``.

    Long items (prefix ``0xFE``) are skipped. A truncated item terminates the
    iteration instead of raising, because sysfs may expose partial data.
    """
    i, n = 0, len(desc)
    while i < n:
        prefix = desc[i]
        if prefix == 0xFE:                      # long item: 0xFE, size, tag, data...
            if i + 1 >= n:
                return
            i += 3 + desc[i + 1]
            continue
        size = (0, 1, 2, 4)[prefix & 0x03]
        if i + 1 + size > n:
            return
        value = int.from_bytes(desc[i + 1:i + 1 + size], "little") if size else 0
        yield prefix & 0xFC, value
        i += 1 + size


def usage_pages(desc: bytes) -> List[int]:
    """All usage pages declared in ``desc`` (in order, duplicates removed)."""
    out: List[int] = []
    for tag, value in iter_items(desc):
        if tag == _TAG_USAGE_PAGE and value not in out:
            out.append(value)
    return out


def is_fido(desc: bytes) -> bool:
    """``True`` when the descriptor declares the FIDO usage page."""
    return FIDO_USAGE_PAGE in usage_pages(desc)
