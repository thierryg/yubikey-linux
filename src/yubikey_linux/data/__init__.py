"""Static data files shipped with the package (device knowledge base, dependency catalog)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

DATA_DIR = Path(__file__).resolve().parent


def load_json(name: str) -> Any:
    """Load ``name`` (e.g. ``devices.json``) from the package data directory."""
    with open(DATA_DIR / name, encoding="utf-8") as fh:
        return json.load(fh)
