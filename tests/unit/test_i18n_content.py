"""Translation of audit checks and usage options (i18n/content.py) and plural forms."""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers_usages import ctx, device  # noqa: E402

from yubikey_linux.audit.auditor import default_checks  # noqa: E402
from yubikey_linux.audit.model import Finding, Severity, Status  # noqa: E402
from yubikey_linux.i18n import LANGUAGES, Translator, get_translator, ngettext, plural_form, set_translator  # noqa: E402
from yubikey_linux.i18n import content  # noqa: E402
from yubikey_linux.usages.base import OptionSpec  # noqa: E402
from yubikey_linux.usages.registry import default_usages  # noqa: E402

EN = Translator("en").catalog("en")


@pytest.fixture
def lang():
    """Switch the process translator; restore it afterwards."""
    old = get_translator()

    def use(code):
        set_translator(Translator(code))
    yield use
    set_translator(old)


def _all_options(tmp):
    ctxs = [ctx(tmp), ctx(tmp, devices=[device(["fido2", "fido_u2f", "openpgp", "piv", "oath_totp",
                                                 "challenge_response"])])]
    for u in default_usages().all():
        for c in ctxs:
            for o in u.options(c):
                yield u.id, o


def test_every_check_has_catalog_entries():
    for c in default_checks():
        assert EN.get(f"audit.check.{c.id}.title") == c.title, c.id
        if c.remediation:
            assert EN.get(f"audit.check.{c.id}.fix") == c.remediation, c.id


def test_every_option_label_and_help_is_in_the_catalog(tmp_path):
    missing = []
    for uid, o in _all_options(tmp_path):
        if EN.get(f"opt.{uid}.{o.name}.label") is None:
            missing.append(f"{uid}.{o.name}.label")
        if o.help and f"opt.{uid}.{o.name}.help" not in EN:
            missing.append(f"{uid}.{o.name}.help")
    assert not missing, missing


def test_every_choice_with_a_label_is_a_real_choice(tmp_path):
    choices = {(uid, o.name): set(map(str, o.choices)) for uid, o in _all_options(tmp_path)}
    for k in EN:
        if k.startswith("opt.") and ".c." in k:
            head, value = k.split(".c.", 1)
            _opt, uid, name = head.split(".", 2)
            assert value in choices[(uid, name)], k


@pytest.mark.parametrize("code", [c for c in LANGUAGES if c != "en"])
def test_translations_are_real(code):
    cat = Translator(code).catalog(code)
    keys = [k for k in EN if k.startswith(("audit.check.", "opt.")) and len(EN[k]) > 30 and " " in EN[k]]
    same = [k for k in keys if cat.get(k) == EN[k]]
    # a few long values are pure configuration snippets (sshd directives, commands)
    assert len(same) <= 12, (code, same)


def test_finding_title_and_fix_translated(lang):
    c = [c for c in default_checks() if c.id == "keys.fido_pin"][0]
    f = Finding(c.id, c.title, c.domain, Severity.HIGH, Status.FAIL, "", c.remediation)
    lang("en")
    assert content.finding_title(f) == c.title and content.finding_fix(f) == c.remediation
    lang("fr")
    assert content.finding_title(f) != c.title and content.finding_title(f) == \
        Translator("fr").catalog("fr")[f"audit.check.{c.id}.title"]
    assert content.finding_fix(f) != c.remediation


def test_dynamic_or_stale_text_is_kept(lang):
    lang("fr")
    f = Finding("keys.fido_pin", "FIDO2 PIN is set on 2 keys", "keys", Severity.HIGH, Status.FAIL)
    assert content.finding_title(f) == "FIDO2 PIN is set on 2 keys"          # not the stale translation
    assert content.check_fix("unknown.check", "do X") == "do X"
    assert content.check_fix("keys.fido_pin", "") == ""


def test_option_texts_choices_and_values(lang):
    pam = default_usages().get("pam")
    mode = [o for o in pam.options(None) if o.name == "mode"][0] if _options_ok(pam) else None
    spec = mode or OptionSpec("mode", "choice", "Authentication policy", choices=("key_only", "key_and_password"))
    lang("en")
    assert content.option_label("pam", spec) == "Authentication policy"
    assert content.choice_label("pam", spec, "key_only") == "Key only (passwordless)"
    assert content.value_text("pam", spec, "key_and_password") == "Key + password (two-factor)"
    tech = OptionSpec("services", "multichoice", "PAM services", choices=("sudo", "su"))
    assert content.value_text("pam", tech, ["sudo", "su"]) == "sudo, su"          # technical names unchanged
    flag = OptionSpec("enroll", "bool", "Enroll")
    assert content.value_text("pam", flag, True) == "enabled" and content.value_text("pam", flag, False) == "disabled"
    assert content.value_text("pam", OptionSpec("n", "int", "N"), 3) == "3"
    assert content.value_text("pam", OptionSpec("n", "str", "N"), None) == ""
    lang("fr")
    assert content.option_label("pam", spec) != "Authentication policy"
    assert content.choice_label("pam", spec, "key_only") != "Key only (passwordless)"
    assert content.value_text("pam", flag, True) == Translator("fr").catalog("fr")["value.enabled"]
    assert content.choice_label("pam", spec, "nope") == "nope"
    bare = OptionSpec("mode", "choice", "M", choices=("a", "b"))
    assert list(content.keys_for_option("pam", bare)) == ["opt.pam.mode.label", "opt.pam.mode.c.a", "opt.pam.mode.c.b"]
    assert "opt.pam.mode.help" in list(content.keys_for_option("pam", OptionSpec("mode", "str", "M", help="h")))


def _options_ok(u):
    try:
        u.options(None)
        return True
    except Exception:  # noqa: BLE001 - some usages need a context
        return False


def test_help_with_braces_is_not_formatted(lang):
    lang("en")
    spec = OptionSpec("x", "str", "X", help="a {brace} text")
    assert content.option_help("nousage", spec) == "a {brace} text"


@pytest.mark.parametrize("code,n,form", [
    ("en", 1, "one"), ("en", 0, "other"), ("en", 2, "other"), ("fr", 0, "one"), ("fr", 1, "one"),
    ("fr", 2, "other"), ("ru", 1, "one"), ("ru", 21, "one"), ("ru", 11, "many"), ("ru", 3, "few"),
    ("ru", 13, "many"), ("ru", 5, "many"), ("ru", 24, "few"), ("ja", 1, "other"), ("ko", 2, "other"),
    ("zh_TW", 1, "other"), ("id", 1, "other"), ("de", 1, "one"), ("pt", 0, "one")])
def test_plural_form(code, n, form):
    assert plural_form(code, n) == form


def test_ngettext(lang):
    lang("en")
    assert ngettext("installed.when", 1, date="D") == "Applied on D (1 change)"
    assert ngettext("installed.when", 3, date="D") == "Applied on D (3 changes)"
    assert ngettext("no.such.key", 2) == "no.such.key"
    lang("ru")
    assert ngettext("installed.when", 5, date="D").endswith("(5 изменений)")
    assert ngettext("installed.when", 2, date="D").endswith("(2 изменения)")
    assert ngettext("installed.when", 21, date="D").endswith("(21 изменение)")
    lang("ja")
    assert "1" in ngettext("installed.when", 1, date="D")
