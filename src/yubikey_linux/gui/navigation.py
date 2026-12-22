"""Page catalogue of the main window (Qt-free).

Every page of the configurator is described by a :class:`PageSpec`: its id
(used by ``yubikey-linux gui --page ID`` and by the tray menu), its icon and
whether it appears in the left navigation sidebar. Texts come from the i18n
catalogs:

* ``nav.<id>`` -- sidebar label and page title;
* ``nav.<id>.sub`` -- short sidebar subtitle;
* ``page.<id>.purpose`` -- one sentence under the title;
* ``page.<id>.step1`` ... ``page.<id>.stepN`` -- the "What you can do here" mini-guide;
* ``help.<id>.*`` -- the contextual help panel (see :mod:`.helpcontent`).

Old page names (tabs of version 1) stay valid through :data:`ALIASES`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from ..i18n import _, get_translator


@dataclass(frozen=True)
class PageSpec:
    """One page of the main window."""

    id: str
    #: Freedesktop icon names tried in order, then ``data/icons/<fallback>.svg``.
    icons: Tuple[str, ...]
    fallback: str
    in_sidebar: bool = True


PAGES: List[PageSpec] = [
    PageSpec("overview", ("go-home", "user-home"), "overview"),
    PageSpec("add-key", ("list-add", "document-new"), "add-key"),
    PageSpec("add-usage", ("applications-system", "system-run"), "add-usage"),
    PageSpec("installed", ("emblem-default", "object-select"), "installed"),
    PageSpec("keys", ("dialog-password", "security-high"), "keys"),
    PageSpec("audit", ("security-medium", "security-high"), "audit"),
    PageSpec("system", ("computer", "preferences-system"), "system"),
    PageSpec("history", ("document-open-recent", "x-office-calendar"), "history"),
    PageSpec("settings", ("preferences-other", "preferences-system"), "settings"),
    PageSpec("help", ("help-contents", "help-about"), "help"),
    PageSpec("new-device", ("list-add", "document-new"), "new-device", in_sidebar=False),
]

#: Page names of version 1 (tabs) -> current page ids.
ALIASES: Dict[str, str] = {
    "dashboard": "overview", "summary": "overview", "home": "overview",
    "devices": "keys", "usages": "add-usage", "catalog": "add-usage", "health": "system",
    "journal": "history", "audit": "audit", "security": "audit", "add-device": "new-device",
}

PAGE_IDS = [p.id for p in PAGES]


def resolve_page(name: Optional[str]) -> Optional[str]:
    """Canonical page id of ``name`` (current id or legacy alias), or ``None``."""
    if not name:
        return None
    key = name.strip().lower().replace("_", "-")
    if key in PAGE_IDS:
        return key
    return ALIASES.get(key)


def page_spec(page_id: str) -> PageSpec:
    """Spec of ``page_id`` (``KeyError`` when unknown)."""
    for p in PAGES:
        if p.id == page_id:
            return p
    raise KeyError(page_id)


def has_text(key: str) -> bool:
    """``True`` when ``key`` exists in the English reference catalog."""
    return key in get_translator().catalog("en")


def numbered(prefix: str, limit: int = 9) -> List[str]:
    """Translated ``<prefix>1`` ... ``<prefix>N`` for every key that exists."""
    out = []
    for i in range(1, limit + 1):
        k = f"{prefix}{i}"
        if not has_text(k):
            break
        out.append(_(k))
    return out


@dataclass
class PageHeader:
    """Texts of a page header."""

    title: str
    subtitle: str
    purpose: str
    steps: List[str]


def page_header(page_id: str) -> PageHeader:
    """Title, subtitle, purpose and numbered mini-guide of a page."""
    return PageHeader(_("nav." + page_id), _("nav." + page_id + ".sub"), _("page." + page_id + ".purpose"),
                      numbered("page." + page_id + ".step"))


def sidebar_pages() -> List[PageSpec]:
    """Pages listed in the sidebar, in order."""
    return [p for p in PAGES if p.in_sidebar]
