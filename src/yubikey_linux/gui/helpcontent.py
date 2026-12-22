"""Contextual help, glossary and FAQ (Qt-free; rendered as rich text by the help panel).

A help *context* is a page id (``overview``) or a wizard step
(``add-key.plug``, ``usage.review``...). Its text lives in the i18n catalogs
under ``help.<context>.what``, ``.why``, ``.how`` and ``.risks``; only
``what`` is mandatory, missing sections are simply not shown.
"""

from __future__ import annotations

import html
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

from ..i18n import _
from .navigation import has_text

#: Sections of a help context, in display order.
SECTIONS = ("what", "why", "how", "risks")

#: Documentation shipped with the project (relative to the repository / /usr/share/doc).
DOC_LINKS = [("help.doc.user_guide", "docs/user-guide/README.md"),
             ("help.doc.architecture", "docs/architecture/yubikey-linux-Architecture.pdf"),
             ("help.doc.bible", "docs/bible/")]


def doc_roots() -> List[Path]:
    """Where the documentation may be: the source tree (development checkout), the
    application directory of ``install.sh`` and the distribution doc directory."""
    return [Path(__file__).resolve().parents[3], Path("/opt/yubikey-linux"), Path("/usr/share/doc/yubikey-linux")]


def resolve_doc(rel: str, roots: Optional[Sequence[Path]] = None) -> Optional[Path]:
    """Absolute path of the documentation file ``rel`` under the first root that has it (``None``: missing)."""
    for root in roots if roots is not None else doc_roots():
        p = Path(root) / rel
        if p.exists():
            return p
    return None


def doc_links_html(roots: Optional[Sequence[Path]] = None) -> str:
    """Documentation entries: a ``file://`` link when the file exists, plain text marked missing otherwise."""
    esc = html.escape
    out = []
    for key, rel in DOC_LINKS:
        p = resolve_doc(rel, roots)
        if p is not None:
            out.append(f"&#8226; <a href='{esc(p.as_uri())}'>{esc(_(key))}</a> <small>(<code>{esc(rel)}</code>)</small>")
        else:
            out.append(f"&#8226; <span style='color:#757575'>{esc(_(key))}: <code>{esc(rel)}</code> "
                       f"({esc(_('help.doc.missing'))})</span>")
    return "<br>".join(out)

#: Glossary terms (term -> i18n key of the definition); terms are technical names, not translated.
GLOSSARY: List[Tuple[str, str]] = [
    ("FIDO2 / WebAuthn", "gloss.fido2"), ("U2F (CTAP1)", "gloss.u2f"), ("PIV", "gloss.piv"),
    ("OpenPGP card", "gloss.openpgp"), ("OATH (TOTP / HOTP)", "gloss.oath"), ("OTP", "gloss.otp"),
    ("PAM", "gloss.pam"), ("udev", "gloss.udev"), ("pcscd / PC/SC", "gloss.pcscd"), ("CCID", "gloss.ccid"),
    ("PKCS#11", "gloss.pkcs11"), ("HSM", "gloss.hsm"), ("TPM", "gloss.tpm"), ("LUKS", "gloss.luks"),
    ("Journal", "gloss.journal"),
]

#: Number of FAQ entries (``faq.q<n>`` / ``faq.a<n>``).
FAQ_COUNT = 7


def _section_title(section: str) -> str:
    return _("help.section." + section)


def help_html(context: str) -> str:
    """Rich-text help of ``context`` (falls back to the page part of ``a.b`` contexts)."""
    ctx = context if has_text(f"help.{context}.what") else context.split(".")[0]
    esc = html.escape
    parts = [f"<h3>{esc(_('help.title'))}</h3>"]
    for s in SECTIONS:
        key = f"help.{ctx}.{s}"
        if has_text(key):
            color = "#c62828" if s == "risks" else None
            style = f" style='color:{color}'" if color else ""
            parts.append(f"<p><b{style}>{esc(_section_title(s))}</b><br>{esc(_(key))}</p>")
    parts.append(f"<p><b>{esc(_('help.section.docs'))}</b><br>" +
                 doc_links_html() + "</p>")
    parts.append(f"<p><i>{esc(_('help.shortcut'))}</i></p>")
    return "".join(parts)


def glossary_html() -> str:
    """Glossary as a definition list."""
    esc = html.escape
    return "<dl>" + "".join(f"<dt><b>{esc(term)}</b></dt><dd>{esc(_(key))}</dd>" for term, key in GLOSSARY) + "</dl>"


def faq_html() -> str:
    """Frequently asked questions and troubleshooting."""
    esc = html.escape
    out = []
    for i in range(1, FAQ_COUNT + 1):
        out.append(f"<p><b>{esc(_(f'faq.q{i}'))}</b><br>{esc(_(f'faq.a{i}'))}</p>")
    return "".join(out)


def getting_started_html() -> str:
    """Numbered getting-started guide."""
    esc = html.escape
    steps = [_(f"help.start.step{i}") for i in range(1, 6)]
    return f"<p>{esc(_('help.start.intro'))}</p><ol>" + "".join(f"<li>{esc(s)}</li>" for s in steps) + "</ol>"
