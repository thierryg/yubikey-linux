"""Tests for the OpenPGP card provider."""

import pytest

from helpers_core import CCID_IF, FIDO_IF, security_device, tool_output, usb
from yubikey_linux.core.capability import Capability, CapabilityState as S
from yubikey_linux.core.runner import ScriptedRunner
from yubikey_linux.devices.providers.gpgcard import GpgCardProvider, _same_serial, parse_card_status

GPG = ["gpg", "--batch", "--card-status", "--with-colons"]


def test_parse_card_status_fixture():
    st = parse_card_status(tool_output("gpg_card_status.txt"))
    assert st["reader"].startswith("1050") and st["aid"] == "D2760001240103040006123456780000"
    assert st["version"] == "3.4" and st["vendor"] == "Yubico" and st["serial"] == "12345678"
    assert st["name"] == "Jane Doe"
    assert st["key_attributes"] == ["rsa4096", "cv25519", "ed25519"]
    assert st["fingerprints"] == ["AAAABBBBCCCCDDDDEEEEFFFF0000111122223333", "",
                                  "CCCC1111DDDD2222EEEE3333FFFF444400005555"]
    assert st["pin_retries"] == {"user": "3", "reset": "0", "admin": "3"}
    assert st["signature_count"] == "42" and st["forced_pin"] is True and st["kdf"] == "off"


def test_parse_empty_defaults():
    assert parse_card_status("") == {"key_attributes": ["", "", ""], "fingerprints": ["", "", ""]}


@pytest.mark.parametrize("line,key,value", [
    ("version:0201:", "version", "2.1"), ("version:3.4:", "version", "3.4"), ("version:abcd:", "version", "abcd"),
    ("forcepin:0:::", "forced_pin", False), ("name::Doe:", "name", "Doe"),
])
def test_parse_variants(line, key, value):
    assert parse_card_status(line)[key] == value


@pytest.mark.parametrize("line,attrs", [
    ("keyattr:1:1:2048:", ["rsa2048", "", ""]),
    ("keyattr:2:18:nistp256:", ["", "nistp256", ""]),
    ("keyattr:3:22::", ["", "", "eddsa"]),
    ("keyattr:3:99:foo:", ["", "", "foo"]),
    ("keyattr:x:1:2048:", ["", "", ""]),
    ("keyattr:4:1:2048:", ["", "", ""]),       # out-of-range slot: ignored, no crash
    ("keyattr:0:1:2048:", ["", "", ""]),
])
def test_parse_keyattr(line, attrs):
    assert parse_card_status(line)["key_attributes"] == attrs


def test_parse_short_fpr_line():
    assert parse_card_status("fpr:abc")["fingerprints"] == ["ABC", "", ""]


@pytest.mark.parametrize("a,b,same", [("12345678", "12345678", True), ("00bc614e", "12345678", True),
                                      ("0006123", "6123", True), ("1", "2", False), ("zz01", "01", False),
                                      ("zz01", "zz1", False), ("x0", "x0", True),
                                      ("12345678", "12345679", False), ("ABCDEF", "11259375", True)])
def test_same_serial(a, b, same):
    assert _same_serial(a, b) is same


def ccid_dev(serial="12345678"):
    return security_device(usb(serial=serial, interfaces=(FIDO_IF, CCID_IF)))


def test_applies_to():
    p = GpgCardProvider(ScriptedRunner())
    # absent from the capability set means UNSUPPORTED: not probed
    assert not p.applies_to(ccid_dev())
    d0 = ccid_dev()
    d0.capabilities.set(Capability("openpgp", S.UNKNOWN))
    assert p.applies_to(d0)
    assert not p.applies_to(security_device(usb(interfaces=(FIDO_IF,))))
    d = ccid_dev()
    d.capabilities.set(Capability("openpgp", S.UNSUPPORTED))
    assert not p.applies_to(d)
    d.capabilities.set(Capability("openpgp", S.AVAILABLE))
    assert p.applies_to(d)


def test_probe_ok():
    r = ScriptedRunner().add(GPG, tool_output("gpg_card_status.txt"))
    rep = GpgCardProvider(r).probe(ccid_dev())
    assert not rep.errors and rep.capabilities.has("openpgp")
    assert rep.capabilities.get("openpgp").detail == "OpenPGP card 3.4"
    assert [(o["slot"], o["algorithm"]) for o in rep.objects] == [("signature", "rsa4096"),
                                                                  ("authentication", "ed25519")]
    assert r.calls[0].input_text == ""


def test_probe_other_card():
    r = ScriptedRunner().add(GPG, tool_output("gpg_card_status.txt"))
    rep = GpgCardProvider(r).probe(ccid_dev(serial="99999999"))
    assert rep.errors == ["gpg is attached to another card"] and "openpgp" not in rep.properties


def test_probe_no_serial_accepts_card():
    r = ScriptedRunner().add(GPG, tool_output("gpg_card_status.txt"))
    assert not GpgCardProvider(r).probe(ccid_dev(serial="")).errors


def test_probe_failure():
    r = ScriptedRunner().add(GPG, returncode=2)
    rep = GpgCardProvider(r).probe(ccid_dev())
    assert "scdaemon" in rep.errors[0]
    assert rep.capabilities.state("openpgp") is S.UNKNOWN


def test_has_keys():
    assert GpgCardProvider.has_keys(parse_card_status(tool_output("gpg_card_status.txt"))) == [
        "signature", "authentication"]
    assert GpgCardProvider.has_keys({}) == []
