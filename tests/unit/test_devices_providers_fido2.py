"""Tests for the FIDO2 provider."""

import pytest

from helpers_core import CCID_IF, FIDO_IF, OTP_IF, security_device, tool_output, usb
from yubikey_linux.core.capability import CapabilityState as S
from yubikey_linux.core.runner import ScriptedRunner
from yubikey_linux.devices.providers.fido2 import Fido2Provider, parse_info, parse_list, pin_state


def test_parse_list():
    out = parse_list(tool_output("fido2_token_L.txt"))
    assert out == [
        {"path": "/dev/hidraw4", "vid": "1050", "pid": "0407", "name": "Yubico YubiKey OTP+FIDO+CCID"},
        {"path": "/dev/hidraw7", "vid": "20a0", "pid": "42b1", "name": "Nitrokey Nitrokey FIDO2 2.4.0"},
        {"path": "/dev/hidraw9", "vid": "096e", "pid": "0858", "name": ""},
    ]
    assert parse_list("") == []


def test_parse_info_full():
    info = parse_info(tool_output("fido2_token_I_yk5.txt"))
    assert info["versions"] == ["U2F_V2", "FIDO_2_0", "FIDO_2_1_PRE"]
    assert info["extensions"] == ["credProtect", "hmac-secret"]
    assert info["transports"] == ["nfc", "usb"]
    assert info["algorithms"] == ["es256", "eddsa"]
    assert info["options"] == ["rk", "up", "noplat", "clientPin", "credentialMgmtPreview"]
    assert info["pin_protocols"] == ["2", "1"]
    assert info["aaguid"] == "cb69481e8ff7403993ec0a2729a154a8" and info["fwversion"] == "0x50403"
    assert info["pin_retries"] == "8" and info["uv_retries"] == "undefined"
    assert info["maxmsgsiz"] == "1200" and info["maxcredcntlst"] == "8"
    assert "proto" not in info and "maxcredidlen" not in info


@pytest.mark.parametrize("options,state", [(["clientPin"], "set"), (["noclientPin"], "not-set"),
                                           (["rk", "up"], "unsupported"), ([], "unsupported")])
def test_pin_state(options, state):
    assert pin_state(options) == state


def fido_dev(hidraw=("/dev/hidraw3", "/dev/hidraw4")):
    return security_device(usb(interfaces=(OTP_IF, FIDO_IF, CCID_IF), hidraw=hidraw))


def test_applies_to():
    p = Fido2Provider(ScriptedRunner())
    assert p.applies_to(fido_dev())
    assert not p.applies_to(fido_dev(hidraw=()))
    assert not p.applies_to(security_device(usb(interfaces=(OTP_IF, CCID_IF))))


def test_probe_skips_non_fido_hidraw():
    r = ScriptedRunner().add(["fido2-token", "-I", "/dev/hidraw3"], returncode=1)
    r.add(["fido2-token", "-I", "/dev/hidraw4"], tool_output("fido2_token_I_yk5.txt"))
    rep = Fido2Provider(r).probe(fido_dev())
    f = rep.properties["fido"]
    assert f["device"] == "/dev/hidraw4" and f["pin"] == "set" and f["resident_keys"] is True
    assert rep.capabilities.has("fido_u2f") and rep.capabilities.has("fido2") and rep.capabilities.has("eddsa")
    assert "FIDO_2_1_PRE" in rep.capabilities.get("fido2").detail
    assert r.calls[0].timeout == 10 and r.calls[0].input_text == ""


def test_probe_no_pin_no_eddsa():
    r = ScriptedRunner().add(["fido2-token", "-I"], tool_output("fido2_token_I_nopin.txt"))
    rep = Fido2Provider(r).probe(fido_dev())
    assert rep.properties["fido"]["pin"] == "not-set" and rep.properties["fido"]["resident_keys"] is False
    assert rep.capabilities.state("eddsa") is S.UNSUPPORTED
    assert len(r.calls) == 1


def test_probe_u2f_only():
    r = ScriptedRunner().add(["fido2-token", "-I"], "version strings: U2F_V2\n")
    rep = Fido2Provider(r).probe(fido_dev())
    assert rep.capabilities.has("fido_u2f") and rep.capabilities.state("fido2") is S.UNSUPPORTED
    assert rep.capabilities.get("eddsa") is None
    assert rep.properties["fido"]["pin"] == "unsupported"


def test_probe_fido2_without_u2f():
    r = ScriptedRunner().add(["fido2-token", "-I"], "version strings: FIDO_2_0\n")
    rep = Fido2Provider(r).probe(fido_dev())
    assert rep.capabilities.state("fido_u2f") is S.UNSUPPORTED and rep.capabilities.has("fido2")


def test_probe_nobody_answers():
    r = ScriptedRunner().add(["fido2-token", "-I"], "garbage\n")
    rep = Fido2Provider(r).probe(fido_dev())
    assert rep.errors and "udev" in rep.errors[0] and "fido" not in rep.properties
