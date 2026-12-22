"""OpenPGP card provisioning usage."""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers_usages import ctx, gpg_runner, english_translator  # noqa: E402,F401

from yubikey_linux.core.errors import SafetyError, ValidationError  # noqa: E402
from yubikey_linux.core.runner import ScriptedRunner  # noqa: E402
from yubikey_linux.core.transaction import CaptureToFileChange, CommandChange, ManagedBlockChange  # noqa: E402
from yubikey_linux.usages import openpgp  # noqa: E402
from yubikey_linux.usages.base import UsageState  # noqa: E402

PIN = "87654321"


@pytest.mark.parametrize("algorithm,kdf,expected", [
    ("rsa2048", False, ["admin", "key-attr", "1", "2048", PIN, "1", "2048", PIN, "1", "2048", PIN, "quit"]),
    ("rsa2048", True, ["admin", "kdf-setup", PIN, "key-attr", "1", "2048", PIN, "1", "2048", PIN, "1", "2048", PIN,
                       "quit"]),
    ("rsa4096", False, ["admin", "key-attr", "1", "4096", PIN, "1", "4096", PIN, "1", "4096", PIN, "quit"]),
    ("rsa4096", True, ["admin", "kdf-setup", PIN, "key-attr", "1", "4096", PIN, "1", "4096", PIN, "1", "4096", PIN,
                       "quit"]),
    ("curve25519", False, ["admin", "key-attr", "2", "1", PIN, "2", "1", PIN, "2", "1", PIN, "quit"]),
    ("curve25519", True, ["admin", "kdf-setup", PIN, "key-attr", "2", "1", PIN, "2", "1", PIN, "2", "1", PIN,
                          "quit"]),
])
def test_card_edit_script_exact_sequence(algorithm, kdf, expected):
    script = openpgp.card_edit_script(algorithm, PIN, kdf)
    assert script.endswith("\n")
    assert script.split("\n")[:-1] == expected


@pytest.mark.parametrize("algorithm", ["cv25519", "rsa1024", "ed25519", ""])
def test_card_edit_script_unsupported(algorithm):
    with pytest.raises(ValidationError, match="unsupported algorithm"):
        openpgp.card_edit_script(algorithm, PIN, True)


@pytest.mark.parametrize("mode,body", [("disable-ccid", "disable-ccid"), ("pcsc-shared", "disable-ccid\npcsc-shared")])
def test_scdaemon_body(mode, body):
    assert openpgp.scdaemon_body(mode) == body


def test_scdaemon_body_invalid():
    with pytest.raises(ValidationError):
        openpgp.scdaemon_body("none")


def test_expected_attrs():
    assert openpgp.EXPECTED_ATTRS["curve25519"] == ["ed25519", "cv25519", "ed25519"]
    assert set(openpgp.EXPECTED_ATTRS) == {"rsa2048", "rsa4096", "curve25519"}


def test_options_default_export_path(tmp_path):
    c = ctx(tmp_path)
    opts = {o.name: o for o in openpgp.OpenPgpUsage().options(c)}
    assert opts["export_path"].default == f"{c.user.home}/openpgp-public.asc"
    assert opts["admin_pin"].kind == "secret" and opts["admin_pin"].required


@pytest.mark.parametrize("pin", ["", "1234567", "has space1", "x" * 128])
def test_admin_pin_validation(tmp_path, pin):
    with pytest.raises(ValidationError):
        openpgp.OpenPgpUsage().plan(ctx(tmp_path, runner=gpg_runner()), {"admin_pin": pin})


@pytest.mark.parametrize("pin", ["12345678", "x" * 127, "p@ss-w0rd!"])
def test_admin_pin_accepted(tmp_path, pin):
    plan = openpgp.OpenPgpUsage().plan(ctx(tmp_path, runner=gpg_runner()), {"admin_pin": pin})
    assert plan.changes


def test_refuses_card_with_keys(tmp_path):
    with pytest.raises(SafetyError) as ei:
        openpgp.OpenPgpUsage().plan(ctx(tmp_path, runner=gpg_runner(keys_on_card=True)), {"admin_pin": PIN})
    assert "signature, encryption" in ei.value.message
    assert "force" in ei.value.hint


def test_force_overrides_card_with_keys(tmp_path):
    plan = openpgp.OpenPgpUsage().plan(ctx(tmp_path, runner=gpg_runner(keys_on_card=True)),
                                       {"admin_pin": PIN, "force": "yes"})
    assert plan.changes


def test_unreadable_card_warns(tmp_path):
    plan = openpgp.OpenPgpUsage().plan(ctx(tmp_path, runner=gpg_runner(card_ok=False)), {"admin_pin": PIN})
    assert any("could not be read" in w for w in plan.warnings)


def test_no_gpg_program_warns(tmp_path):
    plan = openpgp.OpenPgpUsage().plan(ctx(tmp_path, runner=ScriptedRunner()), {"admin_pin": PIN})
    assert any("could not be read" in w for w in plan.warnings)


def test_default_plan_structure(tmp_path):
    plan = openpgp.OpenPgpUsage().plan(ctx(tmp_path, runner=gpg_runner()), {"admin_pin": PIN})
    attrs, gen = plan.changes
    assert attrs.argv == ["gpg", "--batch", "--pinentry-mode", "loopback", "--command-fd", "0", "--status-fd", "2",
                          "--card-edit"]
    assert attrs.input_text == openpgp.card_edit_script("rsa4096", PIN, True)
    assert attrs.secrets == (PIN,)
    assert not attrs.interactive
    assert gen.argv == ["gpg", "--card-edit"] and gen.interactive and gen.timeout == 1800
    assert any("RSA-4096" in w for w in plan.warnings)
    assert any("--change-pin" in s for s in plan.manual_steps)


def test_admin_pin_never_on_argv_nor_in_output(tmp_path):
    plan = openpgp.OpenPgpUsage().plan(ctx(tmp_path, runner=gpg_runner()),
                                       {"admin_pin": PIN, "touch": "on", "identity": "a@b.c", "scdaemon": "pcsc-shared"})
    for c in plan.changes:
        assert PIN not in " ".join(getattr(c, "argv", []))
        assert PIN not in json.dumps(c.to_record())
    assert PIN not in plan.render()
    assert PIN not in json.dumps(plan.to_dict())
    assert "admin_pin" not in plan.options


def test_no_generate_no_rsa_warning(tmp_path):
    plan = openpgp.OpenPgpUsage().plan(ctx(tmp_path, runner=gpg_runner()),
                                       {"admin_pin": PIN, "generate": "no", "algorithm": "curve25519"})
    assert len(plan.changes) == 1
    assert not any("RSA-4096" in w for w in plan.warnings)
    assert plan.summary == "OpenPGP card: curve25519 keys"


@pytest.mark.parametrize("mode", ["disable-ccid", "pcsc-shared"])
def test_scdaemon_changes(tmp_path, mode):
    c = ctx(tmp_path, runner=gpg_runner())
    plan = openpgp.OpenPgpUsage().plan(c, {"admin_pin": PIN, "scdaemon": mode})
    block, kill = plan.changes[:2]
    assert isinstance(block, ManagedBlockChange)
    assert block.path == str(c.user.home / ".gnupg" / "scdaemon.conf") and block.mode == 0o600
    assert block.body == openpgp.scdaemon_body(mode)
    assert kill.argv == ["gpgconf", "--kill", "scdaemon"]


@pytest.mark.parametrize("touch", ["on", "cached"])
def test_touch_policy_changes(tmp_path, touch):
    plan = openpgp.OpenPgpUsage().plan(ctx(tmp_path, runner=gpg_runner()), {"admin_pin": PIN, "touch": touch})
    t = [c.argv for c in plan.changes if c.argv[:2] == ["ykman", "openpgp"]]
    assert t == [["ykman", "openpgp", "keys", "set-touch", s, touch] for s in ("sig", "dec", "aut")]


def test_export_change(tmp_path):
    plan = openpgp.OpenPgpUsage().plan(ctx(tmp_path, runner=gpg_runner()),
                                       {"admin_pin": PIN, "identity": "a@b.c", "export_path": str(tmp_path / "k.asc")})
    exp = plan.changes[-1]
    assert isinstance(exp, CaptureToFileChange)
    assert exp.argv == ["gpg", "--armor", "--export", "a@b.c"] and exp.inner.path == str(tmp_path / "k.asc")


def test_is_configured_and_tests(tmp_path):
    u = openpgp.OpenPgpUsage()
    full = ctx(tmp_path, runner=gpg_runner(keys_on_card=True), present=["gpg", "scdaemon"])
    assert u.is_configured(full) == ["card 12345678: keys in signature, encryption"]
    assert u.status(full).state is UsageState.CONFIGURED
    assert u.is_configured(ctx(tmp_path, runner=gpg_runner())) == []
    res = u.tests(full, {"algorithm": "rsa2048"})
    assert [r.ok for r in res] == [True, True, True]
    res = u.tests(full, {"algorithm": "rsa4096"})
    assert res[1].ok is False and res[1].detail == "rsa2048 rsa2048 rsa2048"


def test_tests_unreadable_card(tmp_path):
    res = openpgp.OpenPgpUsage().tests(ctx(tmp_path, runner=gpg_runner(card_ok=False)), {})
    assert len(res) == 1 and not res[0].ok


def test_card_status_query_uses_empty_stdin(tmp_path):
    r = gpg_runner()
    openpgp.OpenPgpUsage().plan(ctx(tmp_path, runner=r), {"admin_pin": PIN})
    assert r.calls[0].input_text == ""
