"""i18n: locale normalization, language detection, Translator fallbacks, catalog completeness."""

import json
import string
import threading

import pytest

from yubikey_linux import i18n
from yubikey_linux.i18n import DEFAULT, LANGUAGES, LOCALE_DIR, Translator, detect_language, normalize


@pytest.fixture(autouse=True)
def restore_translator():
    old = i18n._default
    yield
    i18n._default = old


# ---------------------------------------------------------------- normalize
@pytest.mark.parametrize("code,expected", [
    ("fr_FR.UTF-8", "fr"), ("fr", "fr"), ("FR", "fr"), ("de_DE@euro", "de"), ("pt_BR", "pt"), ("pt-PT", "pt"),
    ("en_US.UTF-8", "en"), ("en_GB", "en"), ("es_ES.utf8", "es"), ("nl_BE", "nl"), ("id_ID", "id"),
    ("ja_JP.eucJP", "ja"), ("ru_RU.KOI8-R", "ru"), ("ko_KR.UTF-8", "ko"),
    ("zh_TW", "zh_TW"), ("zh_TW.UTF-8", "zh_TW"), ("zh-TW", "zh_TW"), ("zh_HK", "zh_TW"), ("zh_MO", "zh_TW"),
    ("zh-Hant", "zh_TW"), ("zh_Hant_TW", "zh_TW"), ("ZH_tw", "zh_TW"),
    ("zh_CN", None), ("zh", None), ("zh-Hans", None), ("zh_SG", None),
    ("C", None), ("POSIX", None), ("C.UTF-8", None), ("", None), ("it_IT", None), ("xx", None),
])
def test_normalize(code, expected):
    assert normalize(code) == expected


def test_normalize_none_like():
    assert normalize(None) is None


# ---------------------------------------------------------------- detect_language
@pytest.mark.parametrize("env,expected", [
    ({"LANGUAGE": "fr", "LC_ALL": "de_DE.UTF-8", "LC_MESSAGES": "nl_NL", "LANG": "es_ES"}, "fr"),
    ({"LC_ALL": "de_DE.UTF-8", "LC_MESSAGES": "nl_NL", "LANG": "es_ES"}, "de"),
    ({"LC_MESSAGES": "nl_NL", "LANG": "es_ES"}, "nl"),
    ({"LANG": "es_ES.UTF-8"}, "es"),
    ({"LANGUAGE": "it:pt_BR:fr", "LANG": "de_DE"}, "pt"),          # colon list, first supported wins
    ({"LANGUAGE": "zh_CN:zh_TW"}, "zh_TW"),
    ({"LANGUAGE": "", "LC_ALL": "", "LANG": "ja_JP.UTF-8"}, "ja"),
    ({"LANGUAGE": "it", "LC_ALL": "C", "LANG": "ko_KR"}, "ko"),      # unsupported values are skipped
    ({"LC_ALL": "zh_HK.UTF-8"}, "zh_TW"),
])
def test_detect_language_precedence(env, expected):
    assert detect_language(env) == expected


def test_detect_language_falls_back_to_locale_module(monkeypatch):
    monkeypatch.setattr(i18n.locale, "getlocale", lambda: ("ru_RU", "UTF-8"))
    assert detect_language({}) == "ru"


@pytest.mark.parametrize("ret", [(None, None), ("it_IT", "UTF-8"), ("C", None)])
def test_detect_language_defaults_to_english(monkeypatch, ret):
    monkeypatch.setattr(i18n.locale, "getlocale", lambda: ret)
    assert detect_language({"LANG": "C"}) == DEFAULT


def test_detect_language_locale_value_error(monkeypatch):
    def boom():
        raise ValueError("unknown locale")
    monkeypatch.setattr(i18n.locale, "getlocale", boom)
    assert detect_language({}) == "en"


def test_detect_language_uses_os_environ(monkeypatch):
    for v in ("LANGUAGE", "LC_ALL", "LC_MESSAGES"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setenv("LANG", "de_AT.UTF-8")
    assert detect_language() == "de"


# ---------------------------------------------------------------- Translator with private catalogs
@pytest.fixture
def cats(tmp_path):
    (tmp_path / "en.json").write_text(json.dumps({
        "hello": "Hello {name}", "plain": "Plain", "only_en": "English only", "count": "{n} items",
        "number": 5}), encoding="utf-8")
    (tmp_path / "fr.json").write_text(json.dumps({
        "hello": "Bonjour {name}", "plain": "Simple", "count": "{nombre} éléments"}), encoding="utf-8")
    (tmp_path / "de.json").write_text("{not json", encoding="utf-8")
    return tmp_path


def test_translate_in_language(cats):
    t = Translator("fr", cats)
    assert t.gettext("hello", name="Ana") == "Bonjour Ana"
    assert t("plain") == "Simple"


def test_missing_key_falls_back_to_english(cats):
    assert Translator("fr", cats)("only_en") == "English only"


def test_missing_everywhere_returns_key(cats):
    assert Translator("fr", cats)("does.not.exist") == "does.not.exist"


def test_placeholder_mismatch_falls_back_to_english(cats):
    assert Translator("fr", cats)("count", n=3) == "3 items"


def test_placeholder_missing_everywhere_returns_key(cats):
    assert Translator("fr", cats)("count") == "count"


def test_extra_kwargs_are_ignored(cats):
    assert Translator("en", cats)("plain", unused=1) == "Plain"


def test_corrupted_catalog_is_empty(cats):
    t = Translator("de", cats)
    assert t.catalog("de") == {}
    assert t("hello", name="X") == "Hello X"


def test_missing_catalog_file(cats):
    t = Translator("ja", cats)
    assert t.language == "ja"
    assert t("plain") == "Plain"


def test_non_string_values_dropped(cats):
    assert "number" not in Translator("en", cats).catalog("en")


@pytest.mark.parametrize("code,expected", [("fr_FR.UTF-8", "fr"), ("klingon", "en"), ("", "en"), ("zh-Hant", "zh_TW")])
def test_set_language(cats, code, expected):
    t = Translator("en", cats)
    assert t.set_language(code) == expected and t.language == expected


def test_constructor_detects_language(cats, monkeypatch):
    monkeypatch.setattr(i18n, "detect_language", lambda env=None: "fr")
    assert Translator(None, cats).language == "fr"


def test_available(cats):
    assert Translator("en", cats).available() == ["en", "fr", "de"]


def test_catalog_cached(cats):
    t = Translator("en", cats)
    first = t.catalog("en")
    (cats / "en.json").write_text("{}", encoding="utf-8")
    assert t.catalog("en") is first


def test_thread_safe_loading(cats):
    t = Translator("fr", cats)
    out = []
    threads = [threading.Thread(target=lambda: out.append(t("hello", name="T"))) for _ in range(8)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    assert out == ["Bonjour T"] * 8


def test_global_translator(cats):
    t = Translator("fr", cats)
    i18n.set_translator(t)
    assert i18n.get_translator() is t
    assert i18n._("hello", name="Z") == "Bonjour Z"


def test_get_translator_creates_default(monkeypatch):
    i18n._default = None
    monkeypatch.setattr(i18n, "detect_language", lambda env=None: "en")
    t = i18n.get_translator()
    assert isinstance(t, Translator) and i18n.get_translator() is t


# ---------------------------------------------------------------- real catalogs
EN = json.loads((LOCALE_DIR / "en.json").read_text(encoding="utf-8"))


def placeholders(template):
    return {f for _, f, _, _ in string.Formatter().parse(template) if f is not None}


def test_languages_table():
    assert DEFAULT == "en" and "en" in LANGUAGES and len(LANGUAGES) == 11
    for code in LANGUAGES:
        assert normalize(code) == code


def test_english_catalog_valid():
    assert EN and all(isinstance(v, str) and v for v in EN.values())
    for k, v in EN.items():
        placeholders(v)          # must parse
        assert all(f.isidentifier() for f in placeholders(v)), k


@pytest.mark.parametrize("code", [c for c in LANGUAGES if c != "en"])
def test_catalog_complete(code):
    path = LOCALE_DIR / f"{code}.json"
    if not path.exists():
        pytest.skip(f"{code}.json not written yet")
    data = json.loads(path.read_text(encoding="utf-8"))
    # extra plural forms (Russian ".few" / ".many") are allowed where English has ".other"
    extra = {k for k in set(data) - set(EN)
             if not (k.rsplit(".", 1)[-1] in ("few", "many") and k.rsplit(".", 1)[0] + ".other" in EN)}
    assert set(EN) <= set(data) and not extra, {"missing": sorted(set(EN) - set(data)), "extra": sorted(extra)}
    bad = {k: (sorted(placeholders(EN[k])), sorted(placeholders(v))) for k, v in data.items()
           if k in EN and placeholders(v) != placeholders(EN[k])}
    assert not bad
    assert all(isinstance(v, str) and v.strip() for v in data.values())


@pytest.mark.parametrize("code", list(LANGUAGES))
def test_every_key_formats_in_every_present_language(code):
    if not (LOCALE_DIR / f"{code}.json").exists():
        pytest.skip(f"{code}.json not written yet")
    t = Translator(code)
    for key, template in EN.items():
        kwargs = {p: "X" for p in placeholders(template)}
        out = t(key, **kwargs)
        assert out != key or key == template, key


def test_real_translator_available_includes_english():
    assert "en" in Translator("en").available()
