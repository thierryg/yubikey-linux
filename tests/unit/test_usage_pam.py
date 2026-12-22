"""PAM usage: policies, PAM lines, lock-out guard, authfile handling, block placement."""

import itertools
import json
import os
import stat
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers_usages import (DEBIAN_SUDO, FEDORA_GDM, FEDORA_SUDO, TEST_USER, ctx,  # noqa: E402
                            english_translator)  # noqa: F401

from yubikey_linux.core import managed_block  # noqa: E402
from yubikey_linux.core.errors import SafetyError, ValidationError  # noqa: E402
from yubikey_linux.core.runner import DryRunRunner, ScriptedRunner  # noqa: E402
from yubikey_linux.core.transaction import Journal, ManagedBlockChange, Transaction, revert_entry  # noqa: E402
from yubikey_linux.usages import pam  # noqa: E402
from yubikey_linux.usages.base import UsageState  # noqa: E402

STRICT = "[success=done new_authtok_reqd=done default=die]"
ORIGIN = "pam://yubikey-linux"
CRED = "KH0123456789,PKabcdef,es256,+presence"


# ---------------------------------------------------------------- pure functions
@pytest.mark.parametrize("mode,fallback,expected", [
    ("key_only", True, ("sufficient", "before")),
    ("key_only", False, (STRICT, "before")),
    ("key_and_password", True, ("required", "after_last")),
    ("key_and_password", False, ("required", "after_last")),
])
def test_control_for(mode, fallback, expected):
    assert pam.control_for(mode, fallback) == expected


@pytest.mark.parametrize("mode", ["", "password_only", "KEY_ONLY"])
def test_control_for_unknown_mode(mode):
    with pytest.raises(ValidationError, match="unknown PAM mode"):
        pam.control_for(mode, True)


def _expected_u2f(mode, fallback, authfile, require_pin, cue, debug):
    control = pam.control_for(mode, fallback)[0]
    args = ["pam_u2f.so"]
    if authfile:
        args.append(f"authfile={authfile}")
    args += [f"origin={ORIGIN}", f"appid={ORIGIN}"]
    if cue:
        args.append("cue")
    if require_pin:
        args.append("pinverification=1")
    if mode == "key_and_password" and fallback:
        args.append("nouserok")
    if debug:
        args.append("debug")
    return f"auth {control} " + " ".join(args)


@pytest.mark.parametrize("mode,fallback,authfile,require_pin,cue,debug", list(itertools.product(
    ["key_only", "key_and_password"], [True, False], [None, "/etc/Yubico/u2f_keys"], [True, False],
    [True, False], [True, False])))
def test_module_line_u2f_all_combinations(mode, fallback, authfile, require_pin, cue, debug):
    line = pam.module_line("u2f", mode, fallback, authfile, ORIGIN, require_pin, cue, debug)
    assert line == _expected_u2f(mode, fallback, authfile, require_pin, cue, debug)


@pytest.mark.parametrize("mode,fallback,debug", list(itertools.product(
    ["key_only", "key_and_password"], [True, False], [True, False])))
def test_module_line_yubico_all_combinations(mode, fallback, debug):
    line = pam.module_line("yubico", mode, fallback, "/ignored", ORIGIN, True, True, debug)
    control = pam.control_for(mode, fallback)[0]
    assert line == f"auth {control} pam_yubico.so mode=challenge-response" + (" debug" if debug else "")
    assert "authfile" not in line and "nouserok" not in line


def test_module_line_nouserok_only_for_2fa_with_fallback():
    assert "nouserok" in pam.module_line("u2f", "key_and_password", True)
    assert "nouserok" not in pam.module_line("u2f", "key_and_password", False)
    assert "nouserok" not in pam.module_line("u2f", "key_only", True)
    assert "nouserok" not in pam.module_line("u2f", "key_only", False)


def test_module_line_custom_origin():
    assert "origin=pam://corp appid=pam://corp" in pam.module_line("u2f", "key_only", True, origin="pam://corp")


def test_module_line_unknown_backend():
    with pytest.raises(ValidationError, match="unknown PAM backend"):
        pam.module_line("ldap", "key_only", True)


def test_module_line_unknown_mode_before_backend():
    with pytest.raises(ValidationError, match="unknown PAM mode"):
        pam.module_line("u2f", "weird", True)


@pytest.mark.parametrize("backend", ["u2f", "yubico"])
def test_block_id(backend):
    assert pam.block_id(backend) == f"pam-{backend}"


def test_find_module_lines_ignores_comments():
    text = "# auth sufficient pam_u2f.so\nauth required pam_u2f.so cue\n  #auth pam_u2f.so\n"
    assert pam.find_module_lines(text, "pam_u2f.so") == ["auth required pam_u2f.so cue"]


@pytest.mark.parametrize("text,expected", [
    (DEBIAN_SUDO, True), (FEDORA_SUDO, True), (FEDORA_GDM, True), ("-auth optional pam_x.so\n", True),
    ("account required pam_unix.so\n", False), ("# auth sufficient pam_u2f.so\n", False), ("", False),
    ("@include common-account\n", False),
])
def test_has_auth_stack(text, expected):
    assert pam.has_auth_stack(text) is expected


# ---------------------------------------------------------------- authfile
def test_parse_authfile():
    text = "# comment\n\nalice:c1:c2\nbob:c3\nalice:c2:c4\nbroken line\n"
    assert pam.parse_authfile(text) == {"alice": ["c1", "c2", "c4"], "bob": ["c3"]}


def test_parse_authfile_user_without_creds():
    assert pam.parse_authfile("carol:\n") == {"carol": []}


def test_render_authfile_skips_empty_users():
    assert pam.render_authfile({"a": ["x", "y"], "b": [], "c": ["z"]}) == "a:x:y\nc:z\n"


def test_parse_render_roundtrip():
    text = "alice:c1:c2\nbob:c3\n"
    assert pam.render_authfile(pam.parse_authfile(text)) == text


def test_merge_credential_new_user():
    assert pam.merge_credential("", f"{TEST_USER}:{CRED}\n", TEST_USER) == f"{TEST_USER}:{CRED}\n"


def test_merge_credential_appends_and_dedups():
    text = f"other:X,Y\n{TEST_USER}:{CRED}\n"
    out = pam.merge_credential(text, f"{TEST_USER}:{CRED}\n", TEST_USER)
    assert out == text
    out = pam.merge_credential(text, f"{TEST_USER}:NEW,PK,es256,+presence\n", TEST_USER)
    assert pam.parse_authfile(out)[TEST_USER] == [CRED, "NEW,PK,es256,+presence"]
    assert pam.parse_authfile(out)["other"] == ["X,Y"]


def test_merge_credential_bare_n_output():
    out = pam.merge_credential("", f":{CRED}\n", "bob")
    assert out == f"bob:{CRED}\n"


def test_merge_credential_takes_last_line():
    out = pam.merge_credential("", f"Touch your key\n{TEST_USER}:{CRED}", TEST_USER)
    assert out == f"{TEST_USER}:{CRED}\n"


def test_merge_credential_multiple_credentials_in_output():
    out = pam.merge_credential("", f"{TEST_USER}:A,B:C,D\n", TEST_USER)
    assert pam.parse_authfile(out)[TEST_USER] == ["A,B", "C,D"]


@pytest.mark.parametrize("output", ["", "   \n"])
def test_merge_credential_empty(output):
    with pytest.raises(ValidationError, match="no credential"):
        pam.merge_credential("", output, TEST_USER)


def test_merge_credential_garbage():
    with pytest.raises(ValidationError, match="unexpected pamu2fcfg output"):
        pam.merge_credential("", "error: no device\n", TEST_USER)


# ---------------------------------------------------------------- enroll change
def test_u2f_enroll_argv():
    c = pam.U2fEnrollChange("/x", "alice", "pam://o", False, False)
    assert c.argv() == ["pamu2fcfg", "-u", "alice", "-o", "pam://o", "-i", "pam://o"]
    assert pam.U2fEnrollChange("/x", "alice", "pam://o", True, False).argv()[-1] == "-N"
    assert "alice" in c.describe() and "/x" in c.describe()


def test_u2f_enroll_apply_new_file_and_rollback(tmp_path):
    path = tmp_path / "cfg" / "u2f_keys"
    r = ScriptedRunner().add(["pamu2fcfg"], f"{TEST_USER}:{CRED}\n")
    c = pam.U2fEnrollChange(str(path), TEST_USER, ORIGIN, False, False)
    c.apply(r)
    assert path.read_text() == f"{TEST_USER}:{CRED}\n"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert r.calls[0].timeout == 90 and r.calls[0].check
    rec = c.to_record()
    assert rec == {"type": "file", "path": str(path), "existed": False, "previous": None, "requires_root": False}
    c.rollback(r)
    assert not path.exists()


def test_u2f_enroll_apply_existing_file_and_rollback(tmp_path):
    path = tmp_path / "u2f_keys"
    path.write_text("other:A,B\n")
    r = ScriptedRunner().add(["pamu2fcfg"], f"{TEST_USER}:{CRED}\n")
    c = pam.U2fEnrollChange(str(path), TEST_USER, ORIGIN, False, False)
    c.apply(r)
    assert path.read_text() == f"other:A,B\n{TEST_USER}:{CRED}\n"
    assert list(tmp_path.glob("u2f_keys.ykl-*.bak"))
    c.rollback(r)
    assert path.read_text() == "other:A,B\n"


def test_u2f_enroll_rollback_before_apply_is_noop(tmp_path):
    c = pam.U2fEnrollChange(str(tmp_path / "f"), "u", ORIGIN, False, False)
    c.rollback(ScriptedRunner())
    assert not (tmp_path / "f").exists()


def test_u2f_enroll_failure_leaves_file(tmp_path):
    path = tmp_path / "u2f_keys"
    path.write_text("other:A,B\n")
    r = ScriptedRunner().add(["pamu2fcfg"], "", returncode=1)
    with pytest.raises(Exception):
        pam.U2fEnrollChange(str(path), TEST_USER, ORIGIN, False, False).apply(r)
    assert path.read_text() == "other:A,B\n"


# ---------------------------------------------------------------- usage fixtures
@pytest.fixture
def pamdir(tmp_path):
    d = tmp_path / "pam.d"
    d.mkdir()
    (d / "sudo").write_text(DEBIAN_SUDO)
    (d / "su").write_text(DEBIAN_SUDO)
    (d / "polkit-1").write_text(DEBIAN_SUDO)
    (d / "common-auth").write_text("auth [success=1 default=ignore] pam_unix.so nullok\n")
    return d


def mkctx(tmp_path, family="debian", **kw):
    kw.setdefault("present", ["pam_u2f", "pamu2fcfg"])
    return ctx(tmp_path, family=family, exists=os.path.exists, **kw)


def enrolled(tmp_path, user=TEST_USER):
    p = tmp_path / "etc-yubico" / "u2f_keys"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(f"{user}:{CRED}\n")
    return p


def test_options_defaults_from_context(tmp_path):
    c = mkctx(tmp_path)
    opts = {o.name: o for o in pam.PamUsage().options(c)}
    assert opts["user"].default == TEST_USER
    assert opts["authfile"].default == str(tmp_path / "etc-yubico" / "u2f_keys")
    assert opts["mode"].default == "key_and_password"
    assert opts["services"].default == ["sudo"]
    assert set(opts["services"].choices) == set(pam.SERVICES)


def test_options_without_context():
    opts = {o.name: o for o in pam.PamUsage().options(None)}
    assert opts["authfile"].default == "/etc/Yubico/u2f_keys"
    assert opts["user"].default == ""


def test_validate_requires_service_file(tmp_path, pamdir):
    with pytest.raises(ValidationError, match="PAM service file not found"):
        pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path), {"services": "lightdm"})


def test_validate_empty_services(tmp_path, pamdir):
    with pytest.raises(ValidationError, match="at least one"):
        pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path), {"services": ""})


def test_validate_user_required(tmp_path, pamdir):
    with pytest.raises(ValidationError, match="user name"):
        pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path), {"user": ""})


def test_validate_yubico_needs_module(tmp_path, pamdir):
    with pytest.raises(ValidationError, match="pam_yubico is not installed"):
        pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path), {"backend": "yubico"})


# ---------------------------------------------------------------- lock-out guard
@pytest.mark.parametrize("mode", ["key_only", "key_and_password"])
def test_strict_without_credential_refused(tmp_path, pamdir, mode):
    with pytest.raises(SafetyError) as ei:
        pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path), {"mode": mode, "fallback": "no", "enroll": "no"})
    assert TEST_USER in ei.value.message and ei.value.exit_code == 10


@pytest.mark.parametrize("mode", ["key_only", "key_and_password"])
def test_strict_with_force_allowed(tmp_path, pamdir, mode):
    plan = pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path), {"mode": mode, "fallback": "no", "enroll": "no",
                                                            "force": "yes"})
    assert plan.changes


@pytest.mark.parametrize("mode", ["key_only", "key_and_password"])
def test_strict_with_enrolled_credential_allowed(tmp_path, pamdir, mode):
    enrolled(tmp_path)
    plan = pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path), {"mode": mode, "fallback": "no", "enroll": "no"})
    assert len(plan.changes) == 1


def test_strict_with_enrollment_in_plan_allowed(tmp_path, pamdir):
    plan = pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path), {"mode": "key_only", "fallback": "no"})
    assert isinstance(plan.changes[0], pam.U2fEnrollChange)


def test_strict_credential_of_other_user_does_not_count(tmp_path, pamdir):
    enrolled(tmp_path, user="someone-else")
    with pytest.raises(SafetyError):
        pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path), {"fallback": "no", "enroll": "no"})


def test_strict_user_scope_reads_home_authfile(tmp_path, pamdir):
    c = mkctx(tmp_path)
    with pytest.raises(SafetyError):
        pam.PamUsage(str(pamdir)).plan(c, {"fallback": "no", "enroll": "no", "authfile_scope": "user"})
    f = c.user.home / ".config" / "Yubico" / "u2f_keys"
    f.parent.mkdir(parents=True)
    f.write_text(f"{TEST_USER}:{CRED}\n")
    plan = pam.PamUsage(str(pamdir)).plan(c, {"fallback": "no", "enroll": "no", "authfile_scope": "user"})
    assert "authfile=" not in managed_block.get_block(  # user scope: pam_u2f default location
        plan.changes[0]._render(DEBIAN_SUDO), "pam-u2f")


def test_strict_yubico_not_guarded(tmp_path, pamdir):
    c = mkctx(tmp_path, present=["pam_u2f", "pamu2fcfg", "pam_yubico"])
    plan = pam.PamUsage(str(pamdir)).plan(c, {"backend": "yubico", "fallback": "no", "mode": "key_only"})
    assert any("ykpamcfg" in s for s in plan.manual_steps)
    assert any("chalresp" in s for s in plan.manual_steps)
    assert not any(isinstance(ch, pam.U2fEnrollChange) for ch in plan.changes)


def test_fallback_never_guarded(tmp_path, pamdir):
    plan = pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path), {"fallback": "yes", "enroll": "no"})
    assert len(plan.changes) == 1


# ---------------------------------------------------------------- plan content
def test_plan_enroll_change_central_authfile(tmp_path, pamdir):
    plan = pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path), {"require_pin": "yes"})
    enroll = plan.changes[0]
    assert isinstance(enroll, pam.U2fEnrollChange)
    assert enroll.authfile == str(tmp_path / "etc-yubico" / "u2f_keys")
    assert enroll.require_pin and enroll.requires_root is False
    assert "-N" in enroll.argv()


def test_plan_enroll_change_etc_requires_root(tmp_path, pamdir):
    plan = pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path), {"authfile": "/etc/Yubico/u2f_keys"})
    assert plan.changes[0].requires_root is True


def test_plan_enroll_user_scope(tmp_path, pamdir):
    c = mkctx(tmp_path)
    plan = pam.PamUsage(str(pamdir)).plan(c, {"authfile_scope": "user"})
    assert plan.changes[0].authfile == str(c.user.home / ".config" / "Yubico" / "u2f_keys")


@pytest.mark.parametrize("services", [["sudo"], ["sudo", "su"], ["sudo", "su", "polkit-1"]])
def test_plan_one_block_per_service_only_service_files(tmp_path, pamdir, services):
    plan = pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path), {"services": ",".join(services), "enroll": "no"})
    blocks = [c for c in plan.changes if isinstance(c, ManagedBlockChange)]
    assert [c.path for c in blocks] == [str(pamdir / s) for s in services]
    assert all(c.requires_root and c.block_id == "pam-u2f" for c in blocks)
    for c in plan.changes:
        path = getattr(c, "path", "")
        assert "common-auth" not in path and "system-auth" not in path and "password-auth" not in path
    assert plan.requires_root


def test_plan_block_body(tmp_path, pamdir):
    plan = pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path), {"mode": "key_only", "enroll": "no"})
    body = plan.changes[0].body
    first, line = body.splitlines()
    assert first == "# key_only, fallback=yes -- managed by yubikey-linux"
    assert line == pam.module_line("u2f", "key_only", True, str(tmp_path / "etc-yubico" / "u2f_keys"))


def test_plan_summary(tmp_path, pamdir):
    plan = pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path), {"mode": "key_only", "enroll": "no"})
    assert plan.summary == "passwordless authentication (with password fallback) for sudo using pam_u2f"
    enrolled(tmp_path)
    plan = pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path), {"fallback": "no", "enroll": "no"})
    assert plan.summary == "two-factor authentication (without password fallback) for sudo using pam_u2f"


def test_plan_removes_other_backend_block(tmp_path, pamdir):
    text = managed_block.upsert_block(DEBIAN_SUDO, "pam-yubico", "auth sufficient pam_yubico.so")
    (pamdir / "sudo").write_text(text)
    plan = pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path), {"enroll": "no"})
    removal = [c for c in plan.changes if isinstance(c, ManagedBlockChange) and c.body is None]
    assert len(removal) == 1 and removal[0].block_id == "pam-yubico"


@pytest.mark.parametrize("service,critical", [("sudo", True), ("su", True), ("polkit-1", False)])
def test_plan_strict_critical_warning(tmp_path, pamdir, service, critical):
    plan = pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path), {"services": service, "fallback": "no"})
    has = any(w.startswith(f"'{service}' will refuse logins") for w in plan.warnings)
    assert has is critical


def test_plan_no_critical_warning_with_fallback(tmp_path, pamdir):
    plan = pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path), {"services": "sudo", "enroll": "no"})
    assert not any("will refuse logins" in w for w in plan.warnings)
    assert any("root shell" in w for w in plan.warnings)


@pytest.mark.parametrize("family,authselect", [("debian", False), ("fedora", True), ("rhel", True),
                                               ("gentoo", False)])
def test_plan_authselect_warning(tmp_path, pamdir, family, authselect):
    plan = pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path, family=family), {"enroll": "no"})
    assert any("authselect" in w for w in plan.warnings) is authselect


def test_plan_backup_key_manual_step(tmp_path, pamdir):
    plan = pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path), {"enroll": "no"})
    assert any("backup key" in s for s in plan.manual_steps)


def test_plan_render_and_dict_have_no_secret_options(tmp_path, pamdir):
    plan = pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path), {"require_pin": "yes", "enroll": "no"})
    d = plan.to_dict()
    assert "require_pin" not in d["options"]
    assert d["options"]["services"] == ["sudo"]
    assert d["requires_root"] is True
    json.dumps(d)
    text = plan.render()
    assert text.startswith("Plan for 'pam':") and "[root]" in text
    assert "@include common-auth" in d["changes"][0]["preview"]


# ---------------------------------------------------------------- placement (real file edits in tmp)
def _apply(plan):
    Transaction(plan, DryRunRunner()).execute()


def _lines(path):
    return [l.strip() for l in open(path, encoding="utf-8").read().splitlines()]


def test_debian_key_only_block_before_common_auth(tmp_path, pamdir):
    _apply(pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path), {"mode": "key_only", "enroll": "no"}))
    lines = _lines(pamdir / "sudo")
    begin = lines.index("# BEGIN yubikey-linux:pam-u2f")
    assert lines.index("@include common-auth") == lines.index("# END yubikey-linux:pam-u2f") + 1
    assert lines[begin + 2].startswith("auth sufficient pam_u2f.so")


def test_debian_2fa_block_after_common_auth(tmp_path, pamdir):
    _apply(pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path), {"mode": "key_and_password", "enroll": "no"}))
    lines = _lines(pamdir / "sudo")
    assert lines.index("# BEGIN yubikey-linux:pam-u2f") == lines.index("@include common-auth") + 1
    assert lines.index("@include common-account") == lines.index("# END yubikey-linux:pam-u2f") + 1


def test_debian_common_auth_never_touched(tmp_path, pamdir):
    before = (pamdir / "common-auth").read_text()
    _apply(pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path), {"services": "sudo,su", "enroll": "no"}))
    assert (pamdir / "common-auth").read_text() == before
    assert "pam-u2f" in (pamdir / "su").read_text()
    assert "pam-u2f" not in (pamdir / "polkit-1").read_text()


def test_fedora_key_only_before_first_auth(tmp_path, pamdir):
    (pamdir / "sudo").write_text(FEDORA_SUDO)
    _apply(pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path, family="fedora"), {"mode": "key_only", "enroll": "no"}))
    lines = _lines(pamdir / "sudo")
    assert lines[1] == "# BEGIN yubikey-linux:pam-u2f"
    assert lines[lines.index("# END yubikey-linux:pam-u2f") + 1].startswith("auth       include")


def test_fedora_2fa_after_last_auth(tmp_path, pamdir):
    (pamdir / "gdm-password").write_text(FEDORA_GDM)
    _apply(pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path, family="fedora"),
                                          {"services": "gdm-password", "enroll": "no"}))
    lines = _lines(pamdir / "gdm-password")
    begin = lines.index("# BEGIN yubikey-linux:pam-u2f")
    assert lines[begin - 1].startswith("auth        include       postlogin")
    assert lines[lines.index("# END yubikey-linux:pam-u2f") + 1].startswith("account")


def test_reapply_replaces_block_in_place(tmp_path, pamdir):
    u = pam.PamUsage(str(pamdir))
    _apply(u.plan(mkctx(tmp_path), {"mode": "key_and_password", "enroll": "no"}))
    _apply(u.plan(mkctx(tmp_path), {"mode": "key_only", "enroll": "no"}))
    text = (pamdir / "sudo").read_text()
    assert text.count("BEGIN yubikey-linux:pam-u2f") == 1
    assert "auth sufficient pam_u2f.so" in text


def test_switch_backend_removes_old_block(tmp_path, pamdir):
    c = mkctx(tmp_path, present=["pam_u2f", "pamu2fcfg", "pam_yubico"])
    u = pam.PamUsage(str(pamdir))
    _apply(u.plan(c, {"backend": "yubico"}))
    assert "pam-yubico" in (pamdir / "sudo").read_text()
    _apply(u.plan(c, {"backend": "u2f", "enroll": "no"}))
    text = (pamdir / "sudo").read_text()
    assert "pam-yubico" not in text and "pam-u2f" in text


def test_transaction_with_enrollment_and_full_rollback(tmp_path, pamdir):
    runner = ScriptedRunner().add(["pamu2fcfg"], f"{TEST_USER}:{CRED}\n")
    j = Journal(tmp_path / "journal.json")
    plan = pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path), {"services": "sudo,su", "fallback": "no"})
    before = {s: (pamdir / s).read_text() for s in ("sudo", "su")}
    Transaction(plan, runner, j).execute()
    authfile = tmp_path / "etc-yubico" / "u2f_keys"
    assert authfile.read_text() == f"{TEST_USER}:{CRED}\n"
    assert "auth required pam_u2f.so" in (pamdir / "sudo").read_text()
    entry = j.active("pam")[0]
    assert revert_entry(entry, runner) == []
    assert {s: (pamdir / s).read_text() for s in ("sudo", "su")} == before
    assert not authfile.exists()


def test_failed_service_edit_rolls_back_enrollment(tmp_path, pamdir, monkeypatch):
    runner = ScriptedRunner().add(["pamu2fcfg"], f"{TEST_USER}:{CRED}\n")
    plan = pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path), {"services": "sudo,su"})
    (pamdir / "su").write_text("# BEGIN yubikey-linux:pam-u2f\n")  # corrupted: no END marker
    from yubikey_linux.core.errors import TransactionError
    sudo_before = (pamdir / "sudo").read_text()
    with pytest.raises(TransactionError) as ei:
        Transaction(plan, runner).execute()
    assert ei.value.rolled_back
    assert (pamdir / "sudo").read_text() == sudo_before
    assert not (tmp_path / "etc-yubico" / "u2f_keys").exists()


# ---------------------------------------------------------------- status / tests
def test_is_configured_detects_managed_and_foreign(tmp_path, pamdir):
    u = pam.PamUsage(str(pamdir))
    assert u.is_configured(mkctx(tmp_path)) == []
    (pamdir / "sudo").write_text(managed_block.upsert_block(DEBIAN_SUDO, "pam-u2f", "auth sufficient pam_u2f.so"))
    (pamdir / "su").write_text(DEBIAN_SUDO + "auth required pam_yubico.so mode=challenge-response\n")
    ev = u.is_configured(mkctx(tmp_path))
    assert "sudo: pam_u2f" in ev
    assert "su: pam_yubico (configured outside yubikey-linux)" in ev
    assert u.status(mkctx(tmp_path)).state is UsageState.CONFIGURED


def test_status_states(tmp_path, pamdir):
    from helpers_usages import device
    u = pam.PamUsage(str(pamdir))
    assert u.status(ctx(tmp_path)).state is UsageState.MISSING_DEPENDENCY
    assert u.status(mkctx(tmp_path)).state is UsageState.NO_DEVICE
    assert u.status(mkctx(tmp_path, devices=[device(["challenge_response"])])).state is UsageState.READY


def test_tests_report(tmp_path, pamdir):
    u = pam.PamUsage(str(pamdir))
    enrolled(tmp_path)
    _apply(u.plan(mkctx(tmp_path), {"enroll": "no"}))
    c = mkctx(tmp_path, runner=ScriptedRunner(programs=["pamtester"]))
    res = u.tests(c, u.parse_options(c, {}))
    assert res[0].name == "sudo: module configured" and res[0].ok
    assert res[1].ok and res[1].name == f"credential enrolled for {TEST_USER}"
    assert res[2].skipped and "pamtester sudo" in res[2].name


def test_tests_without_pamtester(tmp_path, pamdir):
    u = pam.PamUsage(str(pamdir))
    c = mkctx(tmp_path)
    res = u.tests(c, u.parse_options(c, {}))
    assert not res[0].ok and not res[1].ok
    assert res[-1].name == "pamtester" and res[-1].skipped


def test_live_test_command():
    assert pam.PamUsage.live_test_command("sudo", "bob") == ["pamtester", "sudo", "bob", "authenticate"]


def test_critical_services_subset_of_services():
    assert pam.CRITICAL_SERVICES <= set(pam.SERVICES)


def test_other_backend_removal_precedes_new_block(tmp_path, pamdir):
    """Regression: the old block's 'auth' line must not anchor the new block (it was removed with it)."""
    text = managed_block.upsert_block(DEBIAN_SUDO, "pam-yubico", "auth required pam_yubico.so",
                                      position="after_last", anchor=pam._AUTH_ANCHOR)
    (pamdir / "sudo").write_text(text)
    plan = pam.PamUsage(str(pamdir)).plan(mkctx(tmp_path), {"enroll": "no"})
    assert [(c.block_id, c.body is None) for c in plan.changes] == [("pam-yubico", True), ("pam-u2f", False)]
    _apply(plan)
    lines = _lines(pamdir / "sudo")
    assert lines.index("# BEGIN yubikey-linux:pam-u2f") == lines.index("@include common-auth") + 1
