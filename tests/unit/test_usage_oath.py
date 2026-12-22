"""OATH usage: otpauth parsing, secret normalization, secret handling."""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers_usages import ctx, device, english_translator  # noqa: E402,F401

from yubikey_linux.core.errors import ValidationError  # noqa: E402
from yubikey_linux.core.runner import ScriptedRunner  # noqa: E402
from yubikey_linux.core.transaction import Transaction  # noqa: E402
from yubikey_linux.usages import oath  # noqa: E402
from yubikey_linux.usages.base import UsageState  # noqa: E402

SECRET = "JBSWY3DPEHPK3PXP"


@pytest.mark.parametrize("raw,expected", [
    (SECRET, SECRET), ("jbsw y3dp ehpk 3pxp", SECRET), ("JBSW-Y3DP-EHPK-3PXP", SECRET),
    ("JBSWY3DPEHPK3PXP====", SECRET), ("  jbswy3dpehpk3pxp\n", SECRET), ("MZXW6", "MZXW6"),
])
def test_normalize_secret(raw, expected):
    assert oath.normalize_secret(raw) == expected


@pytest.mark.parametrize("raw", ["", "   ", "----", None])
def test_normalize_secret_empty(raw):
    with pytest.raises(ValidationError, match="empty"):
        oath.normalize_secret(raw)


@pytest.mark.parametrize("raw", ["JBSWY3DPEHPK3PX1", "ABC!", "0000", "A"])
def test_normalize_secret_invalid(raw):
    with pytest.raises(ValidationError, match="base32"):
        oath.normalize_secret(raw)


def test_parse_otpauth_full():
    uri = (f"otpauth://totp/ACME%20Co:john@example.com?secret={SECRET.lower()}&issuer=ACME%20Co"
           "&algorithm=sha256&digits=8&period=60")
    assert oath.parse_otpauth(uri) == {"type": "TOTP", "account": "john@example.com", "issuer": "ACME Co",
                                       "secret": SECRET, "digits": 8, "period": 60, "algorithm": "SHA256"}


def test_parse_otpauth_defaults_and_label_issuer():
    acc = oath.parse_otpauth(f"otpauth://totp/GitHub:bob?secret={SECRET}")
    assert acc["issuer"] == "GitHub" and acc["account"] == "bob"
    assert acc["digits"] == 6 and acc["period"] == 30 and acc["algorithm"] == "SHA1"


def test_parse_otpauth_issuer_parameter_wins():
    acc = oath.parse_otpauth(f"otpauth://totp/Old:bob?secret={SECRET}&issuer=New")
    assert acc["issuer"] == "New"


def test_parse_otpauth_no_issuer():
    acc = oath.parse_otpauth(f"otpauth://hotp/bob?secret={SECRET}")
    assert acc["type"] == "HOTP" and acc["issuer"] == "" and acc["account"] == "bob"


@pytest.mark.parametrize("uri,msg", [
    ("http://totp/x?secret=" + SECRET, "otpauth"),
    ("otpauth://motp/x?secret=" + SECRET, "otpauth"),
    ("otpauth://totp/x", "empty"),
    ("otpauth://totp/x?secret=" + SECRET + "&digits=5", "digits"),
    ("otpauth://totp/x?secret=" + SECRET + "&digits=9", "digits"),
    ("otpauth://totp/x?secret=" + SECRET + "&algorithm=MD5", "unsupported algorithm"),
    ("otpauth://totp/x?secret=1111", "base32"),
])
def test_parse_otpauth_invalid(uri, msg):
    with pytest.raises(ValidationError, match=msg):
        oath.parse_otpauth(uri)


@pytest.mark.parametrize("digits", [6, 7, 8])
def test_parse_otpauth_digits(digits):
    assert oath.parse_otpauth(f"otpauth://totp/x?secret={SECRET}&digits={digits}")["digits"] == digits


def test_add_argv_totp_with_issuer_and_touch():
    acc = {"type": "TOTP", "account": "bob", "issuer": "ACME", "secret": SECRET, "digits": 6, "period": 30,
           "algorithm": "SHA1"}
    assert oath.add_argv(acc, True) == ["ykman", "oath", "accounts", "add", "--oath-type", "TOTP", "--digits", "6",
                                        "--algorithm", "SHA1", "--period", "30", "--issuer", "ACME", "--touch", "bob"]


def test_add_argv_hotp_no_period_no_issuer():
    acc = {"type": "HOTP", "account": "bob", "issuer": "", "secret": SECRET, "digits": 8, "period": 30,
           "algorithm": "SHA512"}
    argv = oath.add_argv(acc, False)
    assert "--period" not in argv and "--issuer" not in argv and "--touch" not in argv
    assert SECRET not in argv


@pytest.mark.parametrize("acc,name", [({"issuer": "I", "account": "a"}, "I:a"), ({"issuer": "", "account": "a"}, "a"),
                                      ({"account": "a"}, "a")])
def test_account_name(acc, name):
    assert oath.account_name(acc) == name


def test_account_from_fields():
    u = oath.OathUsage()
    acc = u.account({"account": "bob", "secret": "jbsw y3dp ehpk 3pxp", "issuer": "X", "type": "HOTP", "digits": 8})
    assert acc == {"type": "HOTP", "account": "bob", "issuer": "X", "secret": SECRET, "digits": 8, "period": 30,
                   "algorithm": "SHA1"}


@pytest.mark.parametrize("opts", [{}, {"account": "bob"}, {"secret": SECRET}, {"account": "", "secret": ""}])
def test_account_requires_uri_or_fields(opts):
    with pytest.raises(ValidationError, match="otpauth"):
        oath.OathUsage().account(opts)


def test_plan_secret_on_stdin_not_argv(tmp_path):
    uri = f"otpauth://totp/ACME:bob?secret={SECRET}"
    plan = oath.OathUsage().plan(ctx(tmp_path), {"uri": uri, "touch": "yes"})
    ch = plan.changes[0]
    assert ch.input_text == SECRET + "\n"
    assert ch.secrets == (SECRET,)
    assert SECRET not in " ".join(ch.argv)
    assert ch.undo == ["ykman", "oath", "accounts", "delete", "--force", "ACME:bob"]
    assert "--touch" in ch.argv
    assert plan.summary == "store the TOTP account 'ACME:bob' on the device"
    dumped = json.dumps(plan.to_dict()) + plan.render() + json.dumps(ch.to_record())
    assert SECRET not in dumped and "otpauth" not in dumped
    assert "uri" not in plan.options and "secret" not in plan.options


def test_plan_from_fields(tmp_path):
    plan = oath.OathUsage().plan(ctx(tmp_path), {"account": "bob", "secret": SECRET, "digits": "8"})
    assert "--digits" in plan.changes[0].argv and "8" in plan.changes[0].argv
    assert "secret" not in plan.to_dict()["options"]


def test_apply_passes_secret_via_stdin_only(tmp_path):
    r = ScriptedRunner().add(["ykman", "oath"])
    plan = oath.OathUsage().plan(ctx(tmp_path), {"account": "bob", "secret": SECRET})
    Transaction(plan, r).execute()
    spec = r.calls[0]
    assert spec.input_text == SECRET + "\n" and SECRET not in spec.argv


def test_invalid_plan(tmp_path):
    with pytest.raises(ValidationError):
        oath.OathUsage().plan(ctx(tmp_path), {"uri": "otpauth://totp/x?secret=!!"})


def test_is_configured(tmp_path):
    u = oath.OathUsage()
    r = ScriptedRunner().add(["ykman", "oath", "accounts", "list"], "ACME:bob\nGitHub:alice\n\n")
    assert u.is_configured(ctx(tmp_path, runner=r)) == []            # no OATH device
    c = ctx(tmp_path, runner=r, devices=[device(["oath_totp"])], present=["ykman", "pcscd"])
    assert u.is_configured(c) == ["2 OATH account(s) on the device"]
    assert u.status(c).state is UsageState.CONFIGURED
    assert u.is_configured(ctx(tmp_path, devices=[device(["oath_totp"])])) == []   # ykman missing


def test_tests_found(tmp_path):
    r = ScriptedRunner().add(["ykman", "oath", "accounts", "list"], "ACME:bob\n")
    res = oath.OathUsage().tests(ctx(tmp_path, runner=r), {"account": "bob", "issuer": "ACME", "secret": SECRET,
                                                           "type": "TOTP", "digits": 6})
    assert res[0].ok and res[0].detail == "ACME:bob"
    res = oath.OathUsage().tests(ctx(tmp_path, runner=r), {"account": "zed", "secret": SECRET, "type": "TOTP",
                                                           "digits": 6})
    assert not res[0].ok


def test_tests_without_account_checks_listing(tmp_path):
    r = ScriptedRunner().add(["ykman", "oath", "accounts", "list"], "")
    assert oath.OathUsage().tests(ctx(tmp_path, runner=r), {})[0].ok
