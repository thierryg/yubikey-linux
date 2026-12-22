"""SSH usage: server parsing, Host blocks, ssh-keygen argv and plans per mode."""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers_usages import ctx, english_translator  # noqa: E402,F401

from yubikey_linux.core.errors import TransactionError, ValidationError  # noqa: E402
from yubikey_linux.core.runner import DryRunRunner, ScriptedRunner  # noqa: E402
from yubikey_linux.core.transaction import (CaptureToFileChange, CommandChange, ManagedBlockChange,  # noqa: E402
                                            Transaction)
from yubikey_linux.usages import ssh  # noqa: E402
from yubikey_linux.usages.base import UsageState  # noqa: E402


@pytest.mark.parametrize("spec,expected", [
    ("host", {"user": "", "host": "host", "port": ""}),
    ("alice@host.example.com", {"user": "alice", "host": "host.example.com", "port": ""}),
    ("alice@10.0.0.1:2222", {"user": "alice", "host": "10.0.0.1", "port": "2222"}),
    ("srv:22", {"user": "", "host": "srv", "port": "22"}),
    ("  a.b-c_d@h  ", {"user": "a.b-c_d", "host": "h", "port": ""}),
    ("h:65535", {"user": "", "host": "h", "port": "65535"}),
])
def test_parse_server(spec, expected):
    assert ssh.parse_server(spec) == expected


@pytest.mark.parametrize("spec", ["", "@host", "user@", "bad host", "a@b@c", "host;rm -rf /", "h/x", "h:0",
                                  "h:65536", "h:99999"])
def test_parse_server_invalid(spec):
    with pytest.raises(ValidationError):
        ssh.parse_server(spec)


def test_host_block_full():
    body = ssh.host_block("srv", "srv.example.com", "alice", "2222", "/k", "", True)
    assert body.splitlines() == ["Host srv", "    HostName srv.example.com", "    User alice", "    Port 2222",
                                 "    IdentityFile /k", "    IdentitiesOnly yes", "    PubkeyAuthentication yes",
                                 "    ForwardAgent no"]


def test_host_block_minimal_no_identities_only():
    assert ssh.host_block("a", "h").splitlines() == ["Host a", "    HostName h", "    PubkeyAuthentication yes",
                                                     "    ForwardAgent no"]


def test_host_block_pkcs11():
    body = ssh.host_block("a", "h", pkcs11="/lib/p11.so")
    assert "    PKCS11Provider /lib/p11.so" in body and "IdentitiesOnly yes" in body


def test_host_block_identities_only_disabled():
    assert "IdentitiesOnly" not in ssh.host_block("a", "h", identity="/k", identities_only=False)


@pytest.mark.parametrize("resident,verify,extra", [
    (False, False, []),
    (True, False, ["-O", "resident", "-O", "application=ssh:lbl"]),
    (False, True, ["-O", "verify-required"]),
    (True, True, ["-O", "resident", "-O", "application=ssh:lbl", "-O", "verify-required"]),
])
@pytest.mark.parametrize("key_type", ["ed25519-sk", "ecdsa-sk"])
def test_keygen_argv(key_type, resident, verify, extra):
    argv = ssh.keygen_argv(key_type, "/p", "lbl", resident, verify, "me@host")
    assert argv == ["ssh-keygen", "-t", key_type, "-f", "/p", "-C", "me@host", "-N", ""] + extra


def test_gpg_agent_env_block():
    b = ssh.gpg_agent_env_block()
    assert "SSH_AUTH_SOCK" in b and "gpgconf --launch gpg-agent" in b and "GPG_TTY" in b


# ---------------------------------------------------------------- options
def test_options_defaults(tmp_path):
    c = ctx(tmp_path, shell="/usr/bin/zsh")
    o = {x.name: x for x in ssh.SshUsage().options(c)}
    assert o["key_path"].default == f"{c.user.home}/.ssh/id_ed25519_sk_yubikey"
    assert o["shell_rc"].default == f"{c.user.home}/.zshrc"
    c2 = ctx(tmp_path, shell="/bin/bash")
    assert {x.name: x for x in ssh.SshUsage().options(c2)}["shell_rc"].default.endswith(".bashrc")
    assert {x.name: x for x in ssh.SshUsage().options(None)}["key_path"].default.startswith("~/")


# ---------------------------------------------------------------- validation
@pytest.mark.parametrize("raw,msg", [
    ({"server": "bad host"}, "invalid server"),
    ({"alias": "a b"}, "alias"),
    ({"label": "bad label"}, "label"),
    ({"mode": "gpg-agent"}, "gpg_key is required"),
])
def test_validation_errors(tmp_path, raw, msg):
    with pytest.raises(ValidationError, match=msg):
        ssh.SshUsage().plan(ctx(tmp_path), raw)


def test_label_not_checked_when_not_resident(tmp_path):
    plan = ssh.SshUsage().plan(ctx(tmp_path), {"label": "bad label", "resident": "no"})
    assert plan.changes


# ---------------------------------------------------------------- fido mode
def test_fido_plan_creates_key(tmp_path):
    c = ctx(tmp_path)
    plan = ssh.SshUsage().plan(c, {})
    gen = plan.changes[0]
    path = f"{c.user.home}/.ssh/id_ed25519_sk_yubikey"
    assert gen.argv == ssh.keygen_argv("ed25519-sk", path, "yubikey-linux", True, True,
                                       f"{c.user.name}@testhost yubikey")
    assert gen.undo == ["rm", "-f", path, path + ".pub"]
    assert gen.interactive
    assert any("ykman fido credentials delete" in s for s in plan.manual_steps)
    assert plan.summary == "SSH key on the device (fido)"
    assert not plan.requires_root


def test_fido_plan_reuses_existing_key(tmp_path):
    c = ctx(tmp_path)
    key = tmp_path / "existing"
    key.write_text("x")
    plan = ssh.SshUsage().plan(c, {"key_path": str(key), "resident": "no"})
    assert plan.changes == []
    assert any("is reused" in w for w in plan.warnings)


def test_fido_with_server_block_and_deploy(tmp_path):
    c = ctx(tmp_path)
    plan = ssh.SshUsage().plan(c, {"server": "alice@srv.example.com:2222", "resident": "no"})
    blk = [x for x in plan.changes if isinstance(x, ManagedBlockChange)][0]
    path = f"{c.user.home}/.ssh/id_ed25519_sk_yubikey"
    assert blk.path == str(c.user.home / ".ssh" / "config") and blk.block_id == "ssh-srv" and blk.mode == 0o600
    assert blk.body == ssh.host_block("srv", "srv.example.com", "alice", "2222", path)
    deploy = plan.changes[-1]
    assert deploy.argv == ["ssh-copy-id", "-f", "-i", path + ".pub", "-p", "2222", "alice@srv.example.com"]
    assert deploy.interactive and deploy.undo is None
    assert any("authorized_keys" in s for s in plan.manual_steps)
    assert any("'ssh srv'" in s for s in plan.manual_steps)


def test_server_without_deploy_and_custom_alias(tmp_path):
    plan = ssh.SshUsage().plan(ctx(tmp_path), {"server": "srv", "alias": "work", "deploy": "no"})
    assert not any(isinstance(x, CommandChange) and x.argv[0] == "ssh-copy-id" for x in plan.changes)
    blk = [x for x in plan.changes if isinstance(x, ManagedBlockChange)][0]
    assert blk.block_id == "ssh-work" and blk.body.startswith("Host work\n    HostName srv")


def test_deploy_without_user_or_port(tmp_path):
    plan = ssh.SshUsage().plan(ctx(tmp_path), {"server": "srv"})
    assert plan.changes[-1].argv[-1] == "srv" and "-p" not in plan.changes[-1].argv


# ---------------------------------------------------------------- gpg-agent mode
def test_gpg_agent_plan(tmp_path):
    c = ctx(tmp_path)
    plan = ssh.SshUsage().plan(c, {"mode": "gpg-agent", "gpg_key": "alice@example.com"})
    conf, rc, kill, export = plan.changes
    assert conf.path == str(c.user.home / ".gnupg" / "gpg-agent.conf") and conf.body == "enable-ssh-support"
    assert rc.path == f"{c.user.home}/.bashrc" and rc.block_id == "gpg-agent-ssh"
    assert kill.argv == ["gpgconf", "--kill", "gpg-agent"]
    assert isinstance(export, CaptureToFileChange)
    assert export.argv == ["gpg", "--export-ssh-key", "alice@example.com"]
    assert export.inner.path == str(c.user.home / ".ssh" / "yubikey_gpg.pub")


def test_gpg_agent_apply_and_rollback_restores_files(tmp_path):
    c = ctx(tmp_path)
    rcfile = c.user.home / ".bashrc"
    rcfile.write_text("alias ll='ls -l'\n")
    (c.user.home / ".gnupg").mkdir()
    agent = c.user.home / ".gnupg" / "gpg-agent.conf"
    agent.write_text("default-cache-ttl 60\n")
    plan = ssh.SshUsage().plan(c, {"mode": "gpg-agent", "gpg_key": "k"})
    r = ScriptedRunner().add(["gpgconf"]).add(["gpg", "--export-ssh-key"], "ssh-rsa AAAA card\n")
    Transaction(plan, r).execute()
    assert "enable-ssh-support" in agent.read_text()
    assert (c.user.home / ".ssh" / "yubikey_gpg.pub").read_text() == "ssh-rsa AAAA card\n"
    # DryRunRunner returns no stdout: the export fails and everything is rolled back
    rcfile.write_text("alias ll='ls -l'\n")
    agent.write_text("default-cache-ttl 60\n")
    (c.user.home / ".ssh" / "yubikey_gpg.pub").unlink()
    plan = ssh.SshUsage().plan(c, {"mode": "gpg-agent", "gpg_key": "k"})
    with pytest.raises(TransactionError) as ei:
        Transaction(plan, DryRunRunner()).execute()
    assert ei.value.rolled_back
    assert rcfile.read_text() == "alias ll='ls -l'\n"
    assert agent.read_text() == "default-cache-ttl 60\n"
    assert not (c.user.home / ".ssh" / "yubikey_gpg.pub").exists()


# ---------------------------------------------------------------- pkcs11 mode
def test_pkcs11_plan(tmp_path):
    c = ctx(tmp_path)
    mod = tmp_path / "libykcs11.so"
    mod.write_text("")
    plan = ssh.SshUsage().plan(c, {"mode": "pkcs11", "pkcs11_module": str(mod), "server": "h"})
    exp = plan.changes[0]
    assert exp.argv == ["ssh-keygen", "-D", str(mod)]
    blk = [x for x in plan.changes if isinstance(x, ManagedBlockChange)][0]
    assert f"PKCS11Provider {mod}" in blk.body and "IdentityFile" not in blk.body
    assert plan.changes[-1].argv[3] == str(c.user.home / ".ssh" / "yubikey_piv.pub")


def test_pkcs11_missing_module(tmp_path):
    with pytest.raises(ValidationError, match="PKCS#11 module not found"):
        ssh.SshUsage().plan(ctx(tmp_path), {"mode": "pkcs11", "pkcs11_module": str(tmp_path / "none.so")})


# ---------------------------------------------------------------- status / tests
def test_is_configured(tmp_path):
    c = ctx(tmp_path)
    u = ssh.SshUsage()
    assert u.is_configured(c) == []
    (c.user.home / ".ssh").mkdir()
    (c.user.home / ".ssh" / "config").write_text("# BEGIN yubikey-linux:ssh-srv\nHost srv\n"
                                                 "# END yubikey-linux:ssh-srv\n")
    assert u.is_configured(c) == ["~/.ssh/config: srv"]
    assert u.status(c).state is UsageState.CONFIGURED


def test_tests(tmp_path):
    c = ctx(tmp_path, runner=ScriptedRunner().add(["ssh", "-G", "srv"], "hostname srv.example.com\n"))
    res = ssh.SshUsage().tests(c, {"mode": "fido", "key_path": str(tmp_path / "nope"), "server": "srv.example.com"})
    assert [r.ok for r in res] == [False, True, True]
    assert res[2].skipped
