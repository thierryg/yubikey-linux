"""Tests for yubikey_linux.devices.identify (chain of responsibility)."""

import pytest

from helpers_core import CCID_IF, FIDO_IF, OTP_IF, VENDOR_IF, usb
from yubikey_linux.devices.identify import (IdentificationChain, Identification, Identifier,
                                            InterfaceClassIdentifier, ProductStringIdentifier, VendorIdentifier,
                                            VidPidIdentifier)
from yubikey_linux.devices.knowledge import KnowledgeBase

RAW = {
    "vendors": {"1050": "Yubico", "096e": "Feitian", "20a0": "Nitrokey"},
    "devices": [
        {"id": "yk5", "vendor": "Yubico", "model": "YubiKey 5", "category": "security_key",
         "match": {"vid": "1050", "pid": "0407"}},
        {"id": "ft", "vendor": "Feitian", "model": "Feitian key", "category": "authentication_device",
         "match": {"vid": "096e"}},
        {"id": "luna", "vendor": "Thales", "model": "Luna", "category": "hsm",
         "match": {"product_regex": "(?i)luna"}},
    ],
}


@pytest.fixture
def kb():
    return KnowledgeBase.load(RAW)


@pytest.fixture
def chain(kb):
    return IdentificationChain(kb)


def test_vidpid(chain):
    r = chain.identify(usb(product="Luna"))
    assert (r.vendor, r.model, r.category, r.confidence, r.known.id) == ("Yubico", "YubiKey 5", "security_key",
                                                                         "vidpid", "yk5")


def test_product_beats_vendor(chain):
    r = chain.identify(usb(vid="096e", pid="1234", product="Thales LUNA"))
    assert r.confidence == "product" and r.known.id == "luna"


def test_vendor_uses_usb_product(chain):
    r = chain.identify(usb(vid="096e", pid="0858", product="ePass FIDO"))
    assert (r.vendor, r.model, r.confidence) == ("Feitian", "ePass FIDO", "vendor")


def test_vendor_without_product_uses_kb_model(chain):
    assert chain.identify(usb(vid="096e", pid="0858", product="")).model == "Feitian key"


def test_vendor_beats_interface_class(chain):
    assert chain.identify(usb(vid="096e", pid="1", interfaces=(FIDO_IF, CCID_IF))).confidence == "vendor"


@pytest.mark.parametrize("ifaces,category", [
    ((FIDO_IF, CCID_IF), "security_key"), ((OTP_IF, FIDO_IF), "authentication_device"),
    ((CCID_IF,), "smartcard_reader"),
])
def test_interface_class(chain, ifaces, category):
    r = chain.identify(usb(vid="20a0", pid="9999", product="Thing", interfaces=ifaces))
    assert (r.category, r.confidence, r.known, r.vendor, r.model) == (category, "class", None, "Nitrokey", "Thing")


def test_interface_class_vendor_fallbacks(kb):
    r = InterfaceClassIdentifier().identify(usb(vid="abcd", pid="0001", manufacturer="ACME", product="",
                                                interfaces=(CCID_IF,)), kb)
    assert r.vendor == "ACME" and r.model == "abcd:0001"
    r = InterfaceClassIdentifier().identify(usb(vid="abcd", pid="0001", manufacturer="", product="",
                                                interfaces=(CCID_IF,)), kb)
    assert r.vendor == "vendor abcd"


@pytest.mark.parametrize("ifaces", [(), (OTP_IF,), (VENDOR_IF,)])
def test_unknown_fallback(chain, ifaces):
    r = chain.identify(usb(vid="046d", pid="c52b", manufacturer="Logitech", product="Receiver",
                           interfaces=ifaces))
    assert (r.vendor, r.model, r.category, r.confidence, r.known) == ("Logitech", "Receiver", "unknown", "none",
                                                                      None)


def test_unknown_fallback_minimal(chain):
    r = chain.identify(usb(vid="046d", pid="c52b", manufacturer="", product="", interfaces=()))
    assert r.vendor == "046d" and r.model == "046d:c52b"


def test_unknown_fallback_known_vendor_name(chain):
    r = chain.identify(usb(vid="1050", pid="ffff", manufacturer="", product="", interfaces=()))
    assert r.vendor == "Yubico" and r.category == "unknown"


@pytest.mark.parametrize("cls,dev_kwargs", [
    (VidPidIdentifier, dict(vid="1050", pid="0001")), (ProductStringIdentifier, dict(product="nothing")),
    (VendorIdentifier, dict(vid="1050")), (InterfaceClassIdentifier, dict(interfaces=(OTP_IF,))),
])
def test_links_pass(kb, cls, dev_kwargs):
    assert cls().identify(usb(**dev_kwargs), kb) is None


class Custom(Identifier):
    def identify(self, dev, kb):
        return Identification("Custom", "C", "hsm", "custom") if dev.vid == "abcd" else None


def test_add_before_generic(chain):
    chain.add(Custom())
    assert isinstance(chain.identifiers[-2], Custom) and isinstance(chain.identifiers[-1], InterfaceClassIdentifier)
    assert chain.identify(usb(vid="abcd", pid="1", interfaces=(CCID_IF,))).confidence == "custom"


def test_add_at_index(chain):
    chain.add(Custom(), 0)
    assert isinstance(chain.identifiers[0], Custom)


def test_custom_identifier_list(kb):
    c = IdentificationChain(kb, identifiers=[])
    assert c.identify(usb()).category == "unknown"
