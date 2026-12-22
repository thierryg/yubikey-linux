"""Translation of *content* declared in code: audit checks and usage options.

Audit checks and usage options carry English texts in their declarations
(they also drive the CLI, the API and the JSON reports, which stay English).
The front ends translate them here, by keys derived from the ids:

* ``audit.check.<check id>.title`` / ``.fix``  -- title and remediation;
* ``opt.<usage id>.<option>.label`` / ``.help`` -- option label and help;
* ``opt.<usage id>.<option>.c.<value>``         -- human label of a choice value.

A title, label or help is translated only when the English catalog still holds
exactly the text found in the code: a text built at run time (for example with
a detected key id) or changed since the catalog was written is shown as is,
never replaced by a stale translation. Choice values without a label key are
technical names (``sudo``, ``ECCP256``...) and are shown unchanged.

Catalog values are used verbatim (no ``str.format``): help texts may contain
braces.
"""

from __future__ import annotations

from typing import Any, Iterable

from . import get_translator


def _text(key: str, source: str) -> str:
    """Translation of ``key`` when the English catalog matches ``source``; ``source`` otherwise."""
    if not source:
        return source
    tr = get_translator()
    if tr.catalog("en").get(key) != source:
        return source
    return tr.catalog(tr.language).get(key) or source


def _label(key: str, fallback: str) -> str:
    """Translation of an optional label key (``fallback`` when the key does not exist)."""
    tr = get_translator()
    if key not in tr.catalog("en"):
        return fallback
    return tr.catalog(tr.language).get(key) or tr.catalog("en")[key]


# ---------------------------------------------------------------- audit
def check_title(check_id: str, title: str) -> str:
    """Translated title of an audit check."""
    return _text(f"audit.check.{check_id}.title", title)


def check_fix(check_id: str, remediation: str) -> str:
    """Translated remediation of an audit check."""
    return _text(f"audit.check.{check_id}.fix", remediation)


def finding_title(finding: Any) -> str:
    """Translated title of a :class:`~yubikey_linux.audit.model.Finding`."""
    return check_title(finding.check_id, finding.title)


def finding_fix(finding: Any) -> str:
    """Translated remediation of a finding (empty when it passed)."""
    return check_fix(finding.check_id, finding.remediation)


# ---------------------------------------------------------------- usage options
def option_label(usage_id: str, spec: Any) -> str:
    """Translated label of an :class:`~yubikey_linux.usages.base.OptionSpec`."""
    return _text(f"opt.{usage_id}.{spec.name}.label", spec.label)


def option_help(usage_id: str, spec: Any) -> str:
    """Translated help of an option."""
    return _text(f"opt.{usage_id}.{spec.name}.help", spec.help or "")


def choice_label(usage_id: str, spec: Any, value: Any) -> str:
    """Human, translated label of one choice value (the raw value when it is a technical name)."""
    return _label(f"opt.{usage_id}.{spec.name}.c.{value}", str(value))


def bool_text(value: Any) -> str:
    """Localized "enabled" / "disabled"."""
    tr = get_translator()
    return tr.gettext("value.enabled" if value else "value.disabled")


def value_text(usage_id: str, spec: Any, value: Any) -> str:
    """Human text of an option value (defaults, summaries): booleans, choices and lists."""
    if spec.kind == "bool":
        return bool_text(value)
    if isinstance(value, (list, tuple)):
        return ", ".join(choice_label(usage_id, spec, v) for v in value)
    if spec.kind in ("choice", "multichoice"):
        return choice_label(usage_id, spec, value)
    return "" if value is None else str(value)


def keys_for_option(usage_id: str, spec: Any) -> Iterable[str]:
    """Every catalog key an option may use (tests and the catalog generator)."""
    yield f"opt.{usage_id}.{spec.name}.label"
    if spec.help:
        yield f"opt.{usage_id}.{spec.name}.help"
    for c in spec.choices or ():
        yield f"opt.{usage_id}.{spec.name}.c.{c}"
