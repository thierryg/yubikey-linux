"""Usage framework: OptionSpec, coerce, parse_options, status template, registry."""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers_usages import ctx, deps, device, english_translator  # noqa: E402,F401

from yubikey_linux.core.capability import Capability, CapabilityState  # noqa: E402
from yubikey_linux.core.errors import ValidationError  # noqa: E402
from yubikey_linux.core.transaction import CommandChange, Journal, Plan  # noqa: E402
from yubikey_linux.usages.base import (CheckResult, OptionSpec, Usage, UsageRegistry, UsageState,  # noqa: E402
                                       UsageStatus, coerce)


# ---------------------------------------------------------------- coerce
@pytest.mark.parametrize("raw", ["1", "true", "TRUE", "yes", "Y", "on", " On ", True])
def test_coerce_bool_true(raw):
    assert coerce(OptionSpec("b", "bool", "B"), raw) is True


@pytest.mark.parametrize("raw", ["0", "false", "no", "N", "off", False])
def test_coerce_bool_false(raw):
    assert coerce(OptionSpec("b", "bool", "B"), raw) is False


@pytest.mark.parametrize("raw", ["maybe", "2", ""])
def test_coerce_bool_invalid(raw):
    with pytest.raises(ValidationError):
        coerce(OptionSpec("b", "bool", "B"), raw)


@pytest.mark.parametrize("raw,expected", [("5", 5), (" 7 ", 7), (3, 3), ("-1", -1)])
def test_coerce_int(raw, expected):
    assert coerce(OptionSpec("i", "int", "I"), raw) == expected


@pytest.mark.parametrize("raw", ["x", "1.5", ""])
def test_coerce_int_invalid(raw):
    with pytest.raises(ValidationError, match="integer"):
        coerce(OptionSpec("i", "int", "I"), raw)


def test_coerce_none_returns_default():
    assert coerce(OptionSpec("i", "int", "I", default=9), None) == 9


def test_coerce_choice():
    spec = OptionSpec("c", "choice", "C", choices=("a", "b"))
    assert coerce(spec, "a") == "a"
    with pytest.raises(ValidationError, match="must be one of a, b"):
        coerce(spec, "z")


@pytest.mark.parametrize("raw,expected", [("a,b", ["a", "b"]), ("a, b ,", ["a", "b"]), (["b"], ["b"]),
                                          (("a", " b"), ["a", "b"]), ("", [])])
def test_coerce_multichoice(raw, expected):
    assert coerce(OptionSpec("m", "multichoice", "M", choices=("a", "b")), raw) == expected


def test_coerce_multichoice_invalid():
    with pytest.raises(ValidationError, match="invalid value"):
        coerce(OptionSpec("m", "multichoice", "M", choices=("a", "b")), "a,z")


def test_coerce_multichoice_without_choices_accepts_anything():
    assert coerce(OptionSpec("m", "multichoice", "M"), "x,y") == ["x", "y"]


def test_coerce_path_expands_user(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    assert coerce(OptionSpec("p", "path", "P"), "~/x") == str(tmp_path / "x")


@pytest.mark.parametrize("kind", ["str", "secret"])
def test_coerce_str_and_secret(kind):
    assert coerce(OptionSpec("s", kind, "S"), 12) == "12"


# ---------------------------------------------------------------- OptionSpec
def test_visible_without_dependencies():
    assert OptionSpec("a", "str", "A").visible({})


def test_visible_scalar_dependency():
    s = OptionSpec("a", "str", "A", depends_on={"mode": "x"})
    assert s.visible({"mode": "x"})
    assert not s.visible({"mode": "y"})
    assert not s.visible({})


def test_visible_list_dependency():
    s = OptionSpec("a", "str", "A", depends_on={"mode": ["x", "y"]})
    assert s.visible({"mode": "y"})
    assert not s.visible({"mode": "z"})


def test_visible_multiple_dependencies_all_required():
    s = OptionSpec("a", "str", "A", depends_on={"m": 1, "n": 2})
    assert s.visible({"m": 1, "n": 2})
    assert not s.visible({"m": 1, "n": 3})


def test_option_to_dict():
    d = OptionSpec("a", "choice", "A", "h", "x", ("x", "y"), True, True, {"k": 1}).to_dict()
    assert d == {"name": "a", "kind": "choice", "label": "A", "help": "h", "default": "x",
                 "choices": ["x", "y"], "required": True, "advanced": True, "depends_on": {"k": 1}}


# ---------------------------------------------------------------- dummy usage
class Dummy(Usage):
    id = "dummy"
    title_key = "usage.pam.title"
    description_key = "usage.pam.description"
    required_dependencies = ("tool",)
    required_capabilities = ("fido2",)

    def options(self, ctx=None):
        return [OptionSpec("mode", "choice", "Mode", default="a", choices=("a", "b")),
                OptionSpec("name", "str", "Name", required=True, depends_on={"mode": "b"}),
                OptionSpec("pin", "secret", "PIN"),
                OptionSpec("count", "int", "Count", default=1)]

    def build_plan(self, ctx, opts):
        return Plan(self.id, "dummy", [CommandChange(["true"])])


def test_parse_options_defaults(tmp_path):
    assert Dummy().parse_options(ctx(tmp_path), {}) == {"mode": "a", "name": None, "pin": None, "count": 1}


def test_parse_options_unknown_option(tmp_path):
    with pytest.raises(ValidationError) as ei:
        Dummy().parse_options(ctx(tmp_path), {"bogus": 1})
    assert "bogus" in ei.value.message
    assert "count" in ei.value.hint


def test_parse_options_required_only_when_visible(tmp_path):
    Dummy().parse_options(ctx(tmp_path), {"mode": "a"})
    with pytest.raises(ValidationError, match="'name' is required"):
        Dummy().parse_options(ctx(tmp_path), {"mode": "b"})
    assert Dummy().parse_options(ctx(tmp_path), {"mode": "b", "name": "x"})["name"] == "x"


def test_plan_strips_secret_options(tmp_path):
    plan = Dummy().plan(ctx(tmp_path), {"pin": "123456", "count": "3"})
    assert "pin" not in plan.options
    assert plan.options["count"] == 3


def test_describe(tmp_path):
    d = Dummy().describe(ctx(tmp_path))
    assert d["id"] == "dummy" and d["required_dependencies"] == ["tool"]
    assert [o["name"] for o in d["options"]] == ["mode", "name", "pin", "count"]


def test_status_unsupported_family(tmp_path):
    class Fam(Dummy):
        families = ("fedora",)
    st = Fam().status(ctx(tmp_path, family="debian"))
    assert st.state is UsageState.UNSUPPORTED and "Debian" in st.details[0]


def test_status_missing_dependency(tmp_path):
    st = Dummy().status(ctx(tmp_path, devices=[device(["fido2"])]))
    assert st.state is UsageState.MISSING_DEPENDENCY and st.missing == ["tool"]
    assert st.devices == ["usb:1050:0407:12345678"]


def test_status_no_device(tmp_path):
    st = Dummy().status(ctx(tmp_path, present=["tool"]))
    assert st.state is UsageState.NO_DEVICE
    assert st.details == ["plug a device offering: fido2"]


def test_status_no_device_explains_capability_state(tmp_path):
    d = device(["piv"], unavailable=["fido2"])
    st = Dummy().status(ctx(tmp_path, present=["tool"], devices=[d]))
    assert st.state is UsageState.NO_DEVICE
    assert st.details == ["YubiKey 5 NFC: fido2 is unavailable (disabled)"]


def test_status_ready(tmp_path):
    st = Dummy().status(ctx(tmp_path, present=["tool"], devices=[device(["fido2"])]))
    assert st.state is UsageState.READY
    assert st.to_dict() == {"state": "ready", "details": [], "missing": [], "devices": ["usb:1050:0407:12345678"]}


def test_status_configured_from_journal(tmp_path):
    j = Journal(tmp_path / "j.json")
    j.append({"id": "t1", "usage": "dummy", "changes": []})
    j.append({"id": "t2", "usage": "other", "changes": []})
    st = Dummy().status(ctx(tmp_path, journal=j))
    assert st.state is UsageState.CONFIGURED
    assert st.details == ["1 active change set(s) in the journal"]
    assert st.missing == ["tool"]


def test_status_reverted_journal_entry_not_configured(tmp_path):
    j = Journal(tmp_path / "j.json")
    j.append({"id": "t1", "usage": "dummy", "changes": []})
    j.mark_reverted("t1")
    assert Dummy().status(ctx(tmp_path, journal=j)).state is UsageState.MISSING_DEPENDENCY


def test_devices_with(tmp_path):
    a, b = device(["fido2"], serial="1"), device(["piv"], serial="2")
    c = ctx(tmp_path, devices=[a, b])
    assert c.devices_with(["piv"]) == [b]
    assert c.devices_with(["piv", "fido2"]) == [a, b]
    assert c.devices_with(["openpgp"]) == []


def test_default_tests_and_validate_are_noops(tmp_path):
    u = Dummy()
    assert u.tests(ctx(tmp_path), {}) == []
    assert u.validate(ctx(tmp_path), {}) is None


def test_check_result_to_dict():
    assert CheckResult("n", True).to_dict() == {"name": "n", "ok": True, "detail": "", "skipped": False}


def test_usage_status_defaults():
    assert UsageStatus(UsageState.READY).to_dict()["details"] == []


# ---------------------------------------------------------------- registry
def test_registry_order_and_get():
    class Other(Dummy):
        id = "other"
    reg = UsageRegistry([Dummy(), Other()])
    assert reg.ids() == ["dummy", "other"]
    assert reg.get("other").id == "other"
    assert [u.id for u in reg.all()] == ["dummy", "other"]


def test_registry_rejects_duplicates_and_empty_ids():
    reg = UsageRegistry([Dummy()])
    with pytest.raises(ValueError):
        reg.register(Dummy())

    class NoId(Dummy):
        id = ""
    with pytest.raises(ValueError):
        reg.register(NoId())


def test_registry_unknown_id():
    with pytest.raises(ValidationError) as ei:
        UsageRegistry([Dummy()]).get("nope")
    assert ei.value.hint == "available: dummy"


def test_capability_state_unknown_is_not_available(tmp_path):
    d = device([])
    d.capabilities.set(Capability("fido2", CapabilityState.UNKNOWN))
    st = Dummy().status(ctx(tmp_path, present=["tool"], devices=[d]))
    assert st.state is UsageState.NO_DEVICE
    assert "unknown" in st.details[0]


def test_deps_helper():
    r = deps("a", missing=["b"])
    assert r.present("a") and not r.present("b") and not r.present("c")
