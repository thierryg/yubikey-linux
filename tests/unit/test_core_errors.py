"""Tests for yubikey_linux.core.errors."""

import pytest

from yubikey_linux.core import errors as E

CODES = [
    (E.YklError, 1), (E.ValidationError, 2), (E.DependencyError, 3), (E.CommandError, 4),
    (E.PermissionDeniedError, 5), (E.DeviceError, 6), (E.UnsupportedError, 7),
    (E.ConfigurationError, 8), (E.TransactionError, 9), (E.SafetyError, 10),
]


def _make(cls, msg="boom", hint=None):
    if cls is E.TransactionError:
        return cls(msg, rolled_back=True, hint=hint)
    return cls(msg, hint=hint)


@pytest.mark.parametrize("cls,code", CODES)
def test_exit_codes(cls, code):
    assert cls.exit_code == code
    assert _make(cls).exit_code == code


@pytest.mark.parametrize("cls,_", CODES)
def test_all_derive_from_base(cls, _):
    assert issubclass(cls, E.YklError)
    assert issubclass(cls, Exception)


def test_exit_codes_unique():
    assert len({c for _, c in CODES}) == len(CODES)


@pytest.mark.parametrize("cls,_", CODES)
def test_str_without_hint(cls, _):
    e = _make(cls, "something failed")
    assert str(e) == "something failed"
    assert e.message == "something failed"
    assert e.hint is None


@pytest.mark.parametrize("cls,_", CODES)
def test_str_with_hint(cls, _):
    e = _make(cls, "bad", hint="do this")
    assert str(e) == "bad (hint: do this)"
    assert e.hint == "do this"


def test_empty_hint_is_ignored():
    assert str(E.YklError("x", hint="")) == "x"


def test_command_error_fields():
    e = E.CommandError("failed", argv=("ykman", "info"), returncode=2, stderr="err")
    assert e.argv == ["ykman", "info"]
    assert e.returncode == 2
    assert e.stderr == "err"


def test_command_error_defaults():
    e = E.CommandError("timeout")
    assert e.argv == [] and e.returncode is None and e.stderr == ""


@pytest.mark.parametrize("rolled", [True, False])
def test_transaction_error_rolled_back(rolled):
    e = E.TransactionError("x", rolled_back=rolled)
    assert e.rolled_back is rolled


def test_catch_with_base_class():
    with pytest.raises(E.YklError) as ei:
        raise E.DeviceError("absent")
    assert ei.value.exit_code == 6
