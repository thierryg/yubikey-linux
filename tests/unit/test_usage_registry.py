"""Every built-in usage: metadata, option specs, status and plans with default / every choice value."""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers_usages import ctx, device, english_translator  # noqa: E402,F401

from yubikey_linux.core.capability import CAPABILITIES  # noqa: E402
from yubikey_linux.core.errors import YklError  # noqa: E402
from yubikey_linux.core.runner import DryRunRunner  # noqa: E402
from yubikey_linux.core.transaction import Plan  # noqa: E402
from yubikey_linux.i18n import LOCALE_DIR  # noqa: E402
from yubikey_linux.system.dependencies import DependencyCatalog  # noqa: E402
from yubikey_linux.usages import hardening, network  # noqa: E402
from yubikey_linux.usages.base import OptionSpec, UsageState, UsageStatus  # noqa: E402
from yubikey_linux.usages.registry import default_usages  # noqa: E402

KINDS = {"str", "bool", "int", "choice", "multichoice", "path", "secret"}
EN = json.loads((LOCALE_DIR / "en.json").read_text(encoding="utf-8"))
REGISTRY = default_usages()
IDS = REGISTRY.ids()


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    """Redirect every system path a plan may write or preview into tmp_path."""
    etc = tmp_path / "etc"
    for name in ("LOCK_RULES", "SSHD_DROPIN", "SUDOERS_DROPIN", "SYSCTL_DROPIN", "AUDIT_RULES"):
        monkeypatch.setattr(hardening, name, str(etc / name.lower()))
    monkeypatch.setattr(network, "WG_DIR", str(etc / "wireguard"))
    reg = default_usages()
    pamdir = etc / "pam.d"
    pamdir.mkdir(parents=True)
    reg.get("pam").pam_dir = str(pamdir)
    return reg


def test_ids_unique_and_count():
    assert len(IDS) == len(set(IDS)) == 29
    assert IDS[0] == "pam"


@pytest.mark.parametrize("uid", IDS)
def test_i18n_keys_exist(uid):
    u = REGISTRY.get(uid)
    assert u.title_key in EN and EN[u.title_key].strip()
    assert u.description_key in EN and EN[u.description_key].strip()


@pytest.mark.parametrize("uid", IDS)
def test_dependencies_and_capabilities_known(uid):
    u = REGISTRY.get(uid)
    catalog = {d.id for d in DependencyCatalog().dependencies}
    assert set(u.required_dependencies) <= catalog, set(u.required_dependencies) - catalog
    assert set(u.required_capabilities) <= set(CAPABILITIES)
    assert u.group


def test_usage_states_translated():
    for st in UsageState:
        assert f"ustate.{st.value}" in EN


def _check_specs(specs):
    names = [s.name for s in specs]
    assert len(names) == len(set(names))
    for s in specs:
        assert isinstance(s, OptionSpec)
        assert s.kind in KINDS, s
        assert s.label
        if s.kind in ("choice", "multichoice"):
            assert s.choices, s.name
            assert len(set(s.choices)) == len(s.choices)
        if s.kind == "choice":
            assert s.default in s.choices, s.name
        if s.kind == "multichoice":
            assert isinstance(s.default, list) and set(s.default) <= set(s.choices), s.name
        if s.kind == "bool":
            assert isinstance(s.default, bool), s.name
        if s.kind == "int":
            assert isinstance(s.default, int) and not isinstance(s.default, bool), s.name
        if s.kind in ("str", "path", "secret"):
            assert isinstance(s.default, str), s.name
        if s.kind == "secret":
            assert s.default == ""
        for dep, val in s.depends_on.items():
            assert dep in names, (s.name, dep)
            target = next(x for x in specs if x.name == dep)
            vals = val if isinstance(val, (list, tuple)) else [val]
            if target.choices:
                assert set(vals) <= set(target.choices), (s.name, dep, val)


@pytest.mark.parametrize("uid", IDS)
def test_options_well_formed_without_context(uid):
    _check_specs(REGISTRY.get(uid).options(None))


@pytest.mark.parametrize("uid", IDS)
def test_options_well_formed_with_context(uid, tmp_path):
    _check_specs(REGISTRY.get(uid).options(ctx(tmp_path)))


@pytest.mark.parametrize("uid", IDS)
def test_describe_json_serializable(uid, tmp_path):
    d = REGISTRY.get(uid).describe(ctx(tmp_path))
    assert d["id"] == uid
    json.dumps(d)


@pytest.mark.parametrize("uid", IDS)
def test_status_on_empty_context(uid, tmp_path, sandbox):
    st = sandbox.get(uid).status(ctx(tmp_path))
    assert isinstance(st, UsageStatus)
    assert st.state in (UsageState.MISSING_DEPENDENCY, UsageState.NO_DEVICE, UsageState.READY)
    json.dumps(st.to_dict())


@pytest.mark.parametrize("uid", IDS)
def test_status_all_present_with_device(uid, tmp_path, sandbox):
    u = sandbox.get(uid)
    c = ctx(tmp_path, present=list(u.required_dependencies), devices=[device(list(CAPABILITIES))])
    st = u.status(c)
    assert st.state in (UsageState.READY, UsageState.CONFIGURED)
    assert st.missing == []


def _plan_or_ykl(u, c, raw):
    try:
        plan = u.plan(c, raw)
    except YklError as exc:
        assert exc.message
        return None
    assert isinstance(plan, Plan)
    assert plan.usage_id == u.id and plan.summary
    json.dumps(plan.options, default=str)
    return plan


@pytest.mark.parametrize("uid", IDS)
def test_plan_with_defaults(uid, tmp_path, sandbox):
    u = sandbox.get(uid)
    plan = _plan_or_ykl(u, ctx(tmp_path, runner=DryRunRunner(), devices=[device(list(CAPABILITIES))]), {})
    if plan is not None and uid not in ("usbguard",):
        json.dumps(plan.to_dict())
        plan.render()


def _choice_cases():
    for u in REGISTRY.all():
        for s in u.options(None):
            if s.kind == "choice":
                for c in s.choices:
                    yield u.id, s.name, c


@pytest.mark.parametrize("uid,opt,value", list(_choice_cases()))
def test_plan_every_choice_value(uid, opt, value, tmp_path, sandbox):
    _plan_or_ykl(sandbox.get(uid), ctx(tmp_path, runner=DryRunRunner(), devices=[device(list(CAPABILITIES))]),
                 {opt: value})


@pytest.mark.parametrize("uid", IDS)
def test_plan_with_unknown_option_is_validation_error(uid, tmp_path, sandbox):
    from yubikey_linux.core.errors import ValidationError
    with pytest.raises(ValidationError, match="unknown option"):
        sandbox.get(uid).plan(ctx(tmp_path), {"no_such_option": "1"})


@pytest.mark.parametrize("uid", IDS)
def test_plan_options_never_contain_secrets(uid, tmp_path, sandbox):
    u = sandbox.get(uid)
    secret = [s.name for s in u.options(None) if s.kind == "secret"]
    raw = {s: "Z" * 10 for s in secret}
    try:
        plan = u.plan(ctx(tmp_path, runner=DryRunRunner()), raw)
    except YklError:
        return
    for s in secret:
        assert s not in plan.options


@pytest.mark.parametrize("uid", IDS)
def test_tests_hook_runs_with_defaults(uid, tmp_path, sandbox):
    u = sandbox.get(uid)
    c = ctx(tmp_path, runner=DryRunRunner())
    res = u.tests(c, {s.name: s.default for s in u.options(c)})
    for r in res:
        json.dumps(r.to_dict())
