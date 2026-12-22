"""Tests for the PKCS#11 provider."""

from helpers_core import CCID_IF, FIDO_IF, security_device, tool_output, usb
from yubikey_linux.core.capability import CapabilityState as S
from yubikey_linux.core.runner import ScriptedRunner
from yubikey_linux.devices.providers.pkcs11 import MODULES, Pkcs11Provider, parse_slots


def test_parse_slots():
    slots = parse_slots(tool_output("pkcs11_tool_L.txt"))
    assert len(slots) == 2
    s0, s1 = slots
    assert s0["slot"] == "0" and s0["slot_id"] == "0x0" and s0["reader"] == "Yubico YubiKey OTP+FIDO+CCID 00 00"
    assert s0["token_label"] == "YubiKey PIV #12345678" and s0["serial_num"] == "12345678"
    assert s0["pin_min/max"] == "6/48" and s0["token_manufacturer"] == "Yubico (www.yubico.com)"
    assert s1["slot_id"] == "0x4" and "token_label" not in s1


def test_parse_slots_ignores_text_before_first_slot():
    assert parse_slots("  key : value\nAvailable slots:\n") == []


def ccid_dev(product="YubiKey OTP+FIDO+CCID", model="YubiKey 5"):
    return security_device(usb(product=product, interfaces=(FIDO_IF, CCID_IF)), model=model)


def test_applies_to():
    p = Pkcs11Provider(ScriptedRunner(), modules=[])
    assert p.applies_to(ccid_dev())
    assert not p.applies_to(security_device(usb(interfaces=(FIDO_IF,))))


def test_module_selection(tmp_path):
    m1, m2 = tmp_path / "a.so", tmp_path / "b.so"
    m2.write_text("")
    p = Pkcs11Provider(ScriptedRunner(), modules=[str(m1), str(m2)])
    assert p._module() == str(m2)
    assert Pkcs11Provider(ScriptedRunner(), modules=[str(m1)])._module() is None
    assert Pkcs11Provider(ScriptedRunner()).modules is MODULES


def test_probe_with_module_matches_reader_by_product(tmp_path):
    mod = tmp_path / "libykcs11.so"
    mod.write_text("")
    r = ScriptedRunner().add(["pkcs11-tool"], tool_output("pkcs11_tool_L.txt"))
    rep = Pkcs11Provider(r, modules=[str(mod)]).probe(ccid_dev())
    assert r.commands() == [["pkcs11-tool", "--module", str(mod), "-L"]]
    assert rep.properties["pkcs11_module"] == str(mod)
    assert [o["token_label"] for o in rep.objects] == ["YubiKey PIV #12345678"]
    assert rep.objects[0]["type"] == "pkcs11-token"
    assert rep.capabilities.state("pkcs11") is S.AVAILABLE


def test_probe_without_module_other_reader_selected():
    r = ScriptedRunner().add(["pkcs11-tool"], tool_output("pkcs11_tool_L.txt"))
    rep = Pkcs11Provider(r, modules=[]).probe(ccid_dev(product="Nitrokey 3"))
    assert r.commands() == [["pkcs11-tool", "-L"]]
    assert rep.properties["pkcs11_module"] == "(pkcs11-tool default)"
    assert rep.objects == [] and rep.capabilities.state("pkcs11") is S.UNKNOWN


def test_probe_no_match_falls_back_to_all_slots():
    r = ScriptedRunner().add(["pkcs11-tool"], tool_output("pkcs11_tool_L.txt"))
    rep = Pkcs11Provider(r, modules=[]).probe(ccid_dev(product="", model="Unrelated"))
    assert len(rep.objects) == 1 and rep.capabilities.has("pkcs11")


def test_probe_failure():
    r = ScriptedRunner().add(["pkcs11-tool"], returncode=1)
    rep = Pkcs11Provider(r, modules=[]).probe(ccid_dev())
    assert rep.errors and "pcscd" in rep.errors[0]
