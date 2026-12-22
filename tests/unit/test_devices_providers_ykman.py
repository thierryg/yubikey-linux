"""Tests for the ykman provider (parsers, advisories, probe)."""

import pytest

from helpers_core import CCID_IF, FIDO_IF, OTP_IF, security_device, tool_output, usb
from yubikey_linux.core.capability import CapabilityState as S
from yubikey_linux.core.runner import ScriptedRunner
from yubikey_linux.devices.providers.ykman import (ADVISORIES, APP_CAPS, YkmanProvider, advisories_for,
                                                   parse_info, parse_piv_info, parse_version)


@pytest.mark.parametrize("text,v", [("5.4.3", (5, 4, 3)), ("Firmware 5.7.1-beta", (5, 7, 1)),
                                    ("10.20.30", (10, 20, 30)), ("5.4", None), ("", None), (None, None)])
def test_parse_version(text, v):
    assert parse_version(text) == v


def test_parse_info_nfc_tabs():
    info = parse_info(tool_output("ykman_info_5nfc_543.txt"))
    assert info["device_type"] == "YubiKey 5 NFC" and info["serial"] == "12345678"
    assert info["firmware"] == "5.4.3" and info["form_factor"] == "Keychain (USB-A)"
    assert info["usb_interfaces"] == ["OTP", "FIDO", "CCID"] and info["nfc"] is True
    apps = info["applications"]
    assert apps["PIV"] == ("Enabled", "Disabled") and apps["YubiHSM Auth"] == ("Enabled", "Enabled")
    assert len(apps) == 7


def test_parse_info_usb_only_header_without_columns():
    info = parse_info(tool_output("ykman_info_5c_571.txt"))
    assert "nfc" not in info
    apps = info["applications"]
    assert apps["Yubico OTP"] == ("Disabled", "") and apps["OpenPGP"] == ("Not available", "")
    assert len(apps) == 6


def test_parse_info_empty():
    assert parse_info("") == {"applications": {}}


# ------------------------------------------------------------------ advisories
@pytest.mark.parametrize("fw,ids", [
    ("4.9.9", []), ("5.0.0", ["YSA-2024-03"]), ("5.2.7", ["YSA-2024-03"]), ("5.4.3", ["YSA-2024-03"]),
    ("5.6.0", ["YSA-2024-03"]), ("5.6.99", ["YSA-2024-03"]), ("5.7.0", []), ("5.7.1", []), ("6.0.0", []),
    ("4.2.5", []), ("4.2.6", ["YSA-2017-01"]), ("4.3.0", ["YSA-2017-01"]), ("4.3.4", ["YSA-2017-01"]),
    ("4.3.5", []), ("4.4.2", ["YSA-2019-02"]), ("4.4.3", []), ("4.4.4", ["YSA-2019-02"]),
    ("", []), ("garbage", []),
])
def test_advisories(fw, ids):
    assert [a["id"] for a in advisories_for(fw)] == ids


def test_advisory_titles():
    assert "EUCLEAK" in advisories_for("5.6.3")[0]["title"]
    assert "ROCA" in advisories_for("4.3.1")[0]["title"]
    assert len(ADVISORIES) == 3


# ------------------------------------------------------------------ piv info
def test_parse_piv_info():
    piv = parse_piv_info(tool_output("ykman_piv_info.txt"))
    assert piv["version"] == "5.4.3" and piv["pin_tries"] == "3/3" and piv["management_key_algorithm"] == "TDES"
    s1, s2 = piv["slots"]
    assert s1["slot"] == "9A" and s1["name"] == "AUTHENTICATION" and s1["algorithm"] == "ECCP256"
    assert s1["subject_dn"] == "CN=SSH key" and s1["not_after"] == "2034-01-01T00:00:00"
    assert s2 == {"slot": "9C", "name": "SIGNATURE", "algorithm": "RSA2048", "subject_dn": "CN=Signer"}


def test_parse_piv_info_slot_without_name():
    piv = parse_piv_info("Slot 9d:\n  Algorithm: RSA2048\n")
    assert piv["slots"] == [{"slot": "9D", "name": "", "algorithm": "RSA2048"}]


def test_parse_piv_info_empty():
    assert parse_piv_info("") == {"slots": []}


# ------------------------------------------------------------------ provider
def yk_dev(**kw):
    return security_device(usb(**kw))


def test_applies_to():
    p = YkmanProvider(ScriptedRunner())
    assert p.applies_to(yk_dev())
    assert not p.applies_to(yk_dev(vid="20a0"))
    assert not p.applies_to(security_device(usb(pid="0030"), known_id="yubihsm2"))
    d = yk_dev()
    d.usb = None
    assert not p.applies_to(d)


def test_available():
    assert YkmanProvider(ScriptedRunner(programs=["ykman"])).available()
    assert not YkmanProvider(ScriptedRunner()).available()


def runner_with(info_name, serials="12345678\n", piv=True):
    r = ScriptedRunner().add(["ykman", "list", "--serials"], serials)
    r.add(["ykman", "--device"], tool_output(info_name))
    r.add(["ykman", "info"], tool_output(info_name))
    if piv:
        for prefix in (["ykman", "--device", "12345678", "piv", "info"], ["ykman", "--device", "23456789", "piv",
                                                                          "info"]):
            r.add(prefix, tool_output("ykman_piv_info.txt"))
    return r


def test_probe_yk5_nfc():
    r = runner_with("ykman_info_5nfc_543.txt")
    rep = YkmanProvider(r).probe(yk_dev(serial="12345678"))
    assert not rep.errors
    assert rep.properties["firmware"] == "5.4.3" and "applications" not in rep.properties
    assert [a["id"] for a in rep.properties["advisories"]] == ["YSA-2024-03"]
    for c in ("otp_yubico", "challenge_response", "static_password", "fido_u2f", "fido2", "oath_totp",
              "oath_hotp", "piv", "openpgp", "eddsa"):
        assert rep.capabilities.state(c) is S.AVAILABLE, c
    assert rep.capabilities.get("piv").detail == ""
    assert rep.properties["piv"]["management_key_algorithm"] == "TDES"
    assert [o["slot"] for o in rep.objects] == ["9A", "9C"] and rep.objects[0]["type"] == "piv-slot"
    assert ["ykman", "--device", "12345678", "info"] in r.commands()


def test_probe_disabled_and_not_available():
    r = runner_with("ykman_info_5c_571.txt", serials="23456789\n")
    rep = YkmanProvider(r).probe(yk_dev(serial="23456789", version="5.7.1"))
    assert rep.capabilities.state("otp_yubico") is S.UNAVAILABLE
    assert rep.capabilities.get("otp_yubico").detail == "USB: Disabled"
    assert rep.capabilities.state("openpgp") is S.UNSUPPORTED
    assert rep.properties["advisories"] == []
    assert rep.capabilities.state("eddsa") is S.AVAILABLE


def test_probe_nfc_detail():
    r = runner_with("ykman_info_5nfc_543.txt")
    r.add(["ykman", "--device"], tool_output("ykman_info_5nfc_543.txt").replace("PIV\tEnabled", "PIV\tDisabled"))
    rep = YkmanProvider(r).probe(yk_dev(serial="12345678"))
    assert rep.capabilities.get("piv").detail == "USB: Disabled, NFC: Disabled"
    assert "piv" not in rep.properties


def test_probe_old_firmware_eddsa_requires_firmware():
    r = runner_with("ykman_info_seckey_512.txt", serials="")
    rep = YkmanProvider(r).probe(yk_dev(serial=""))
    assert rep.capabilities.state("eddsa") is S.REQUIRES_FIRMWARE
    assert "5.2.3" in rep.capabilities.get("eddsa").detail
    assert ["ykman", "info"] in r.commands()
    assert all("piv" not in c for c in r.commands())


def test_probe_yk4_roca_no_fido2_no_eddsa():
    r = runner_with("ykman_info_yk4_434.txt", serials="4444444\n")
    r.add(["ykman", "--device", "4444444", "piv", "info"], returncode=1)
    rep = YkmanProvider(r).probe(yk_dev(serial="4444444", version="4.3.4"))
    assert [a["id"] for a in rep.properties["advisories"]] == ["YSA-2017-01"]
    assert rep.capabilities.state("fido2") is S.UNSUPPORTED
    assert rep.capabilities.get("eddsa") is None
    assert rep.capabilities.has("otp_yubico")
    assert "piv" not in rep.properties and rep.objects == []


def test_probe_info_fails():
    r = ScriptedRunner().add(["ykman", "list"], "1\n").add(["ykman", "--device"], returncode=1)
    rep = YkmanProvider(r).probe(yk_dev(serial="1"))
    assert rep.errors and "could not read" in rep.errors[0]


def test_probe_list_fails_falls_back_to_plain_info():
    r = ScriptedRunner().add(["ykman", "list"], returncode=2).add(["ykman", "info"],
                                                                 tool_output("ykman_info_5c_571.txt"))
    r.add(["ykman", "--device"], tool_output("ykman_piv_info.txt"))
    rep = YkmanProvider(r).probe(yk_dev(serial="x"))
    assert rep.properties["serial"] == "23456789"


def test_resolve_multiple_keys_by_firmware():
    r = ScriptedRunner().add(["ykman", "list", "--serials"], "111\n222\n")
    r.add(["ykman", "--device", "111", "info"], "Serial number: 111\nFirmware version: 5.2.7\n")
    r.add(["ykman", "--device", "222", "info"], "Serial number: 222\nFirmware version: 5.4.3\n")
    info = YkmanProvider(r)._resolve_info(yk_dev(serial="", version="5.4.3"))
    assert info["serial"] == "222"


def test_resolve_multiple_keys_fallback_first():
    r = ScriptedRunner().add(["ykman", "list", "--serials"], "111\n222\n")
    r.add(["ykman", "--device", "111", "info"], "Serial number: 111\nFirmware version: 5.2.7\n")
    r.add(["ykman", "--device", "222", "info"], "Serial number: 222\nFirmware version: 5.2.7\n")
    assert YkmanProvider(r)._resolve_info(yk_dev(serial="", version="9.9.9"))["serial"] == "111"


def test_resolve_usb_serial_selects_device():
    r = ScriptedRunner().add(["ykman", "list", "--serials"], "111\n222\nnot-a-serial\n")
    r.add(["ykman", "--device", "222", "info"], "Serial number: 222\n")
    assert YkmanProvider(r)._resolve_info(yk_dev(serial="222"))["serial"] == "222"
    assert ["ykman", "--device", "111", "info"] not in r.commands()


def test_safe_probe_converts_crash():
    class Boom(YkmanProvider):
        def probe(self, device):
            raise KeyError("x")
    rep = Boom(ScriptedRunner()).safe_probe(yk_dev())
    assert rep.errors[0].startswith("internal error")


def test_app_caps_mapping():
    assert APP_CAPS["fido2"] == ("fido2",) and APP_CAPS["oath"] == ("oath_totp", "oath_hotp")
    assert APP_CAPS["yubico otp"] == APP_CAPS["otp"]
