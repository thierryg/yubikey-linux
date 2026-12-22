"""Internationalization.

Catalogs are flat JSON dictionaries (``locales/<code>.json``) mapping a key to
a ``str.format`` template. English is the reference and the fallback: a key
missing in a catalog falls back to English, and a key missing everywhere is
returned as-is (visible, never a crash). Placeholders use named fields
(``{count}``); a template whose placeholders do not match the arguments falls
back to English as well.

Supported languages: English (default), French, German, Dutch, Spanish,
Portuguese, Indonesian, Traditional Chinese, Japanese, Russian, Korean.
"""

from __future__ import annotations

import json
import locale
import logging
import os
import threading
from pathlib import Path
from typing import Dict, List, Mapping, Optional

log = logging.getLogger(__name__)

LOCALE_DIR = Path(__file__).resolve().parent / "locales"
DEFAULT = "en"

#: Supported language codes -> native name.
LANGUAGES: Dict[str, str] = {
    "en": "English", "fr": "Français", "de": "Deutsch", "nl": "Nederlands", "es": "Español",
    "pt": "Português", "id": "Bahasa Indonesia", "zh_TW": "繁體中文", "ja": "日本語",
    "ru": "Русский", "ko": "한국어",
}


def normalize(code: str) -> Optional[str]:
    """Map a locale string (``fr_FR.UTF-8``, ``zh-Hant``, ``pt_BR``) to a supported code."""
    if not code:
        return None
    c = code.split(".")[0].split("@")[0].replace("-", "_")
    if c in LANGUAGES:
        return c
    low = c.lower()
    if low.startswith("zh"):
        return "zh_TW" if any(t in low for t in ("tw", "hk", "mo", "hant")) else None
    base = low.split("_")[0]
    return base if base in LANGUAGES else None


def detect_language(env: Optional[Mapping[str, str]] = None) -> str:
    """Language from ``LANGUAGE``, ``LC_ALL``, ``LC_MESSAGES``, ``LANG`` (first supported wins)."""
    env = os.environ if env is None else env
    for var in ("LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"):
        for part in env.get(var, "").split(":"):
            code = normalize(part)
            if code:
                return code
    try:
        code = normalize(locale.getlocale()[0] or "")
    except ValueError:
        code = None
    return code or DEFAULT


class Translator:
    """Loads catalogs lazily and formats messages."""

    def __init__(self, language: Optional[str] = None, locale_dir: Path = LOCALE_DIR) -> None:
        self.locale_dir = Path(locale_dir)
        self._catalogs: Dict[str, Dict[str, str]] = {}
        self._lock = threading.Lock()
        self.language = DEFAULT
        self.set_language(language or detect_language())

    def catalog(self, code: str) -> Dict[str, str]:
        """Catalog of ``code`` (empty dict when missing or invalid)."""
        with self._lock:
            if code not in self._catalogs:
                path = self.locale_dir / f"{code}.json"
                try:
                    data = json.loads(path.read_text(encoding="utf-8"))
                    self._catalogs[code] = {k: v for k, v in data.items() if isinstance(v, str)}
                except (OSError, json.JSONDecodeError) as exc:
                    log.warning("cannot load catalog %s: %s", path, exc)
                    self._catalogs[code] = {}
            return self._catalogs[code]

    def set_language(self, code: Optional[str]) -> str:
        """Switch language; empty/``None`` means the system locale. Unsupported codes fall back to English."""
        self.language = (normalize(code) if code else detect_language()) or DEFAULT
        return self.language

    def gettext(self, key: str, **kwargs: object) -> str:
        """Translate ``key`` and format it with ``kwargs``."""
        for code in (self.language, DEFAULT):
            template = self.catalog(code).get(key)
            if template is None:
                continue
            try:
                return template.format(**kwargs)
            except (KeyError, IndexError, ValueError):
                log.debug("bad placeholders for %s in %s", key, code)
                continue
        return key

    __call__ = gettext

    def available(self) -> List[str]:
        """Supported codes for which a catalog file exists."""
        return [c for c in LANGUAGES if (self.locale_dir / f"{c}.json").exists()]


_default: Optional[Translator] = None


def get_translator() -> Translator:
    """Process-wide translator (created on first use)."""
    global _default
    if _default is None:
        _default = Translator()
    return _default


def set_translator(t: Translator) -> None:
    """Replace the process-wide translator (tests, settings change)."""
    global _default
    _default = t


def _(key: str, **kwargs: object) -> str:
    """Shortcut for ``get_translator().gettext``."""
    return get_translator().gettext(key, **kwargs)
