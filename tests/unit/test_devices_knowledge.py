"""Tests for yubikey_linux.devices.knowledge."""

import copy
import re

import pytest

from yubikey_linux.devices.knowledge import KnowledgeBase, KnownDevice

RAW = {
    "vendors": {"1050": "Yubico", "20A0": "Nitrokey"},
    "categories": {"security_key": "", "hsm": "", "authentication_device": "", "cryptographic_token": ""},
    "devices": [
        {"id": "yk5", "vendor": "Yubico", "model": "YubiKey 5", "category": "security_key",
         "match": {"vid": "1050", "pid": "0407"}, "usb_interfaces": ["otp", "fido", "ccid"],
         "capabilities": ["fido2", "piv"], "notes": "n"},
        {"id": "nk3", "vendor": "Nitrokey", "model": "Nitrokey 3", "category": "security_key",
         "match": {"vid": "20A0", "pid": "42B2"}},
        {"id": "ft", "vendor": "Feitian", "model": "generic", "category": "authentication_device",
         "match": {"vid": "096e"}, "confidence": "vendor"},
        {"id": "luna", "vendor": "Thales", "model": "Luna", "category": "hsm",
         "match": {"product_regex": "(?i)luna"}, "confidence": "product"},
        {"id": "luna2", "vendor": "Thales", "model": "Luna 2", "category": "hsm",
         "match": {"product_regex": "Luna"}},
        {"id": "sc-hsm", "vendor": "CardContact", "model": "SmartCard-HSM", "category": "hsm",
         "match": {"atr_regex": "48534D31"}, "confidence": "atr"},
    ],
}


@pytest.fixture
def kb():
    return KnowledgeBase.load(copy.deepcopy(RAW))


def test_load_fields(kb):
    d = kb.get("yk5")
    assert isinstance(d, KnownDevice)
    assert d.usb_interfaces == ("otp", "fido", "ccid") and d.capabilities == ("fido2", "piv")
    assert d.confidence == "vidpid" and d.notes == "n"
    assert kb.get("nk3").match == {"vid": "20a0", "pid": "42b2"}
    assert kb.get("luna").match == {"product_regex": "(?i)luna"}
    assert kb.get("nope") is None
    assert kb.raw["devices"][0]["id"] == "yk5"


def test_vendor_names_lowercased(kb):
    assert kb.vendor_name("20a0") == "Nitrokey" and kb.vendor_name("20A0") == "Nitrokey"
    assert kb.vendor_name("ffff") == ""


@pytest.mark.parametrize("vid,pid,expected", [("1050", "0407", "yk5"), ("20A0", "42b2", "nk3"),
                                              ("1050", "0001", None), ("096e", "0858", None)])
def test_by_vid_pid(kb, vid, pid, expected):
    d = kb.by_vid_pid(vid, pid)
    assert (d.id if d else None) == expected


@pytest.mark.parametrize("vid,expected", [("096e", "ft"), ("096E", "ft"), ("1050", None), ("abcd", None)])
def test_by_vendor(kb, vid, expected):
    d = kb.by_vendor(vid)
    assert (d.id if d else None) == expected


@pytest.mark.parametrize("product,expected", [("SafeNet LUNA USB", "luna"), ("Luna", "luna"), ("", None),
                                              ("YubiKey", None)])
def test_by_product_first_match(kb, product, expected):
    d = kb.by_product(product)
    assert (d.id if d else None) == expected


@pytest.mark.parametrize("atr,expected", [
    ("3B:DE:18:FF:81:91:FE:1F:C3:80:31:81:54:48:53:4D:31:73", "sc-hsm"),
    ("3bde18ff8191fe1fc380318154 48534d3173", "sc-hsm"),
    ("3B 00 11", None), ("", None), (None, None),
])
def test_by_atr(kb, atr, expected):
    d = kb.by_atr(atr)
    assert (d.id if d else None) == expected


def _mutate(fn):
    raw = copy.deepcopy(RAW)
    fn(raw)
    return raw


@pytest.mark.parametrize("mutator,msg", [
    (lambda r: r["devices"].append(dict(r["devices"][0])), "duplicated device id"),
    (lambda r: r["devices"][0].update(category="toaster"), "unknown category"),
    (lambda r: r["devices"][0].update(capabilities=["teleport"]), "unknown capability"),
])
def test_validation_value_errors(mutator, msg):
    with pytest.raises(ValueError, match=msg):
        KnowledgeBase.load(_mutate(mutator))


@pytest.mark.parametrize("key", ["product_regex", "atr_regex"])
def test_validation_bad_regex(key):
    with pytest.raises(re.error):
        KnowledgeBase.load(_mutate(lambda r: r["devices"][0]["match"].update({key: "(unclosed"})))
    assert issubclass(re.error, Exception)


def test_missing_devices_key():
    with pytest.raises(KeyError):
        KnowledgeBase.load({"vendors": {}})


def test_no_categories_accepts_any_category():
    kb = KnowledgeBase.load({"devices": [{"id": "x", "vendor": "v", "model": "m", "category": "whatever",
                                          "match": {"vid": "abcd"}}]})
    assert kb.get("x").category == "whatever" and kb.vendors == {} and kb.categories == {}


def test_packaged_knowledge_base():
    kb = KnowledgeBase.load()
    assert kb.by_vid_pid("1050", "0407").id == "yubikey-4-5-all"
    assert kb.by_vid_pid("1050", "0030").id == "yubihsm2"
    assert kb.by_vendor("096e").id == "feitian-generic"
    assert kb.by_product("Thales Luna USB HSM").id == "thales-luna-usb-hsm"
    assert kb.vendor_name("1050") == "Yubico"
