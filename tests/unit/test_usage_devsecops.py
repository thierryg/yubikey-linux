"""DevSecOps usages: Ansible Vault, pass, SOPS, package signing, cosign."""

import os
import stat
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers_usages import FPR40, ctx, english_translator  # noqa: E402,F401

from yubikey_linux.core.errors import CommandError, ValidationError  # noqa: E402
from yubikey_linux.core.runner import DryRunRunner, ScriptedRunner  # noqa: E402
from yubikey_linux.core.transaction import (FileContentChange, Journal, ManagedBlockChange, Transaction,  # noqa: E402
                                            revert_entry)
from yubikey_linux.usages import devsecops as ds  # noqa: E402

ARMOR = "-----BEGIN PGP MESSAGE-----\nhQIMA\n-----END PGP MESSAGE-----\n"


# ================================================================ encrypted secret change
def test_gpg_encrypted_secret_change(tmp_path, monkeypatch):
    monkeypatch.setattr(ds.secrets, "token_urlsafe", lambda n: "S3CR3T-VALUE")
    r = ScriptedRunner().add(["gpg"], ARMOR)
    ch = ds.GpgEncryptedSecretChange(str(tmp_path / "a" / "v.gpg"), "alice", 16)
    assert ch.describe() == f"generate a 128-bit secret encrypted to alice -> {tmp_path / 'a' / 'v.gpg'}"
    ch.apply(r)
    spec = r.calls[0]
    assert spec.argv == ["gpg", "--batch", "--yes", "--armor", "--trust-model", "always", "--encrypt",
                         "--recipient", "alice"]
    assert spec.input_text == "S3CR3T-VALUE\n" and list(spec.secrets) == ["S3CR3T-VALUE"]
    f = tmp_path / "a" / "v.gpg"
    assert f.read_text() == ARMOR and stat.S_IMODE(f.stat().st_mode) == 0o600
    assert "S3CR3T-VALUE" not in str(ch.to_record())
    ch.rollback(r)
    assert not f.exists()


def test_gpg_encrypted_secret_random_each_time(tmp_path):
    r = ScriptedRunner().add(["gpg"], ARMOR)
    for i in range(2):
        ds.GpgEncryptedSecretChange(str(tmp_path / f"{i}.gpg"), "a").apply(r)
    a, b = (c.input_text for c in r.calls)
    assert a != b and len(a.strip()) >= 40


def test_gpg_encrypted_secret_refuses_clear_output(tmp_path):
    ch = ds.GpgEncryptedSecretChange(str(tmp_path / "v.gpg"), "alice")
    with pytest.raises(CommandError):
        ch.apply(ScriptedRunner().add(["gpg"], "plaintext"))
    assert not (tmp_path / "v.gpg").exists()


def test_gpg_encrypted_secret_dry_run_fails_safely(tmp_path):
    with pytest.raises(CommandError):
        ds.GpgEncryptedSecretChange(str(tmp_path / "v.gpg"), "a").apply(DryRunRunner())


# ================================================================ vault client script
def test_vault_client_script():
    s = ds.vault_client_script("/home/u/.config/yubikey-linux/ansible")
    assert s.startswith("#!/bin/sh\n")
    assert 'exec gpg --quiet --batch --decrypt "/home/u/.config/yubikey-linux/ansible/$vault_id.gpg"' in s
    assert "--vault-id) vault_id=${2:?}; shift 2 ;;" in s
    assert "--vault-id=*) vault_id=${1#--vault-id=}; shift ;;" in s
    assert '*[!A-Za-z0-9_.-]*) echo "invalid vault id"' in s
    assert "{" not in s.replace("${", "")   # f-string braces fully rendered


# ================================================================ Ansible Vault
def test_ansible_plan_new_cfg(tmp_path):
    c = ctx(tmp_path)
    plan = ds.AnsibleVaultUsage().plan(c, {"recipient": "alice"})
    base = c.user.home / ".config" / "yubikey-linux" / "ansible"
    gen, script, cfg = plan.changes
    assert isinstance(gen, ds.GpgEncryptedSecretChange) and gen.file.path == str(base / "default.gpg")
    assert gen.recipient == "alice"
    assert isinstance(script, FileContentChange) and script.path == str(base / "vault-pass-client")
    assert script.mode == 0o700 and script.content == ds.vault_client_script(str(base))
    assert isinstance(cfg, ManagedBlockChange) and cfg.path == str(c.user.home / ".ansible.cfg")
    assert cfg.body == f"[defaults]\nvault_identity_list = default@{base / 'vault-pass-client'}"
    assert cfg.position == "end"


def test_ansible_plan_existing_defaults_section(tmp_path):
    c = ctx(tmp_path)
    cfgfile = tmp_path / "ansible.cfg"
    cfgfile.write_text("[defaults]\ninventory = hosts\nvault_password_file = ~/.vault\n[ssh_connection]\n")
    plan = ds.AnsibleVaultUsage().plan(c, {"recipient": "a", "vault_id": "prod", "ansible_cfg": str(cfgfile)})
    blk = plan.changes[-1]
    assert blk.position == "after" and blk.anchor == r"^\s*\[defaults\]\s*$"
    assert blk.body.startswith("vault_identity_list = prod@")
    assert any("already sets a vault" in w for w in plan.warnings)
    Transaction(plan, ScriptedRunner().add(["gpg"], ARMOR)).execute()
    lines = cfgfile.read_text().splitlines()
    assert lines[0] == "[defaults]" and lines[1] == "# BEGIN yubikey-linux:ansible-vault"


def test_ansible_plan_no_generate_no_cfg(tmp_path):
    plan = ds.AnsibleVaultUsage().plan(ctx(tmp_path), {"recipient": "alice", "generate": "no", "ansible_cfg": ""})
    assert len(plan.changes) == 1 and isinstance(plan.changes[0], FileContentChange)
    assert any("gpg -e -a -r alice" in s for s in plan.manual_steps)


def test_ansible_extra_recipients_warning(tmp_path):
    plan = ds.AnsibleVaultUsage().plan(ctx(tmp_path), {"recipient": "a", "extra_recipients": "b, c,,"})
    w = [x for x in plan.warnings if "Only the first recipient" in x]
    assert w and w[0].endswith("-r a -r b -r c")


@pytest.mark.parametrize("vid", ["", "a b", "x/y", "a" * 41, "../etc"])
def test_ansible_invalid_vault_id(tmp_path, vid):
    with pytest.raises(ValidationError, match="vault id"):
        ds.AnsibleVaultUsage().plan(ctx(tmp_path), {"recipient": "a", "vault_id": vid})


def test_ansible_recipient_required(tmp_path):
    with pytest.raises(ValidationError, match="recipient"):
        ds.AnsibleVaultUsage().plan(ctx(tmp_path), {})


def test_ansible_full_apply_and_revert(tmp_path, monkeypatch):
    monkeypatch.setattr(ds.secrets, "token_urlsafe", lambda n: "VAULTPASSWORD123")
    c = ctx(tmp_path)
    cfg = c.user.home / ".ansible.cfg"
    cfg.write_text("[defaults]\nforks = 5\n")
    j = Journal(tmp_path / "j.json")
    Transaction(ds.AnsibleVaultUsage().plan(c, {"recipient": "a"}), ScriptedRunner().add(["gpg"], ARMOR), j).execute()
    for root, _, files in os.walk(c.user.home):
        for f in files:
            assert "VAULTPASSWORD123" not in open(os.path.join(root, f), encoding="utf-8").read()
    assert "VAULTPASSWORD123" not in (tmp_path / "j.json").read_text()
    assert revert_entry(j.active()[0], DryRunRunner()) == []
    assert cfg.read_text() == "[defaults]\nforks = 5\n"
    assert not (c.user.home / ".config/yubikey-linux/ansible/default.gpg").exists()


def test_ansible_tests(tmp_path):
    c = ctx(tmp_path)
    res = ds.AnsibleVaultUsage().tests(c, {"vault_id": "x"})
    assert not res[0].ok and res[1].skipped


# ================================================================ pass
@pytest.mark.parametrize("sub,git_exists,expected", [
    ("", False, [["pass", "init", "K"], ["pass", "git", "init"]]),
    ("work", False, [["pass", "init", "-p", "work", "K"], ["pass", "git", "init"]]),
    ("", True, [["pass", "init", "K"]]),
])
def test_password_store(tmp_path, sub, git_exists, expected):
    c = ctx(tmp_path)
    if git_exists:
        (c.user.home / ".password-store" / ".git").mkdir(parents=True)
    plan = ds.PasswordStoreUsage().plan(c, {"key": "K", "subfolder": sub})
    assert [x.argv for x in plan.changes] == expected


def test_password_store_without_git(tmp_path):
    plan = ds.PasswordStoreUsage().plan(ctx(tmp_path), {"key": "K", "git": "no"})
    assert [x.argv for x in plan.changes] == [["pass", "init", "K"]]


# ================================================================ SOPS
def test_sops_rule():
    assert ds.sops_rule(r"secrets/.*\.yaml$", ["A", "B"], "^(data)$") == (
        "  - path_regex: secrets/.*\\.yaml$\n    pgp: >-\n      A,B\n    encrypted_regex: '^(data)$'")
    assert "encrypted_regex" not in ds.sops_rule("x", ["A"])


@pytest.mark.parametrize("fprs", [FPR40, FPR40.lower(), "0123 4567 89AB CDEF 0123 4567 89AB CDEF 0123 4567",
                                  f"{FPR40}, {FPR40[::-1]}", "0123456789ABCDEF"])
def test_sops_valid_fingerprints(tmp_path, fprs):
    plan = ds.SopsUsage().plan(ctx(tmp_path), {"repo": str(tmp_path), "fingerprints": fprs})
    body = plan.changes[0].body
    first = fprs.split(",")[0].replace(" ", "").upper()
    assert first in body and body.startswith("creation_rules:\n")


@pytest.mark.parametrize("fprs", ["", ",", "XYZ", FPR40 + "0", FPR40[:-1], "0123456789ABCDE"])
def test_sops_invalid_fingerprints(tmp_path, fprs):
    with pytest.raises(ValidationError):
        ds.SopsUsage().plan(ctx(tmp_path), {"repo": str(tmp_path), "fingerprints": fprs})


def test_sops_repo_must_exist(tmp_path):
    with pytest.raises(ValidationError, match="not a directory"):
        ds.SopsUsage().plan(ctx(tmp_path), {"repo": str(tmp_path / "nope"), "fingerprints": FPR40})


def test_sops_invalid_regex_is_a_validation_error(tmp_path):
    with pytest.raises(ValidationError, match="path_regex"):
        ds.SopsUsage().plan(ctx(tmp_path), {"repo": str(tmp_path), "fingerprints": FPR40, "path_regex": "(["})


def test_sops_plan_and_existing_file(tmp_path):
    plan = ds.SopsUsage().plan(ctx(tmp_path), {"repo": str(tmp_path), "fingerprints": FPR40, "kubernetes": "no"})
    blk = plan.changes[0]
    assert blk.path == str(tmp_path / ".sops.yaml") and blk.block_id == "sops"
    assert "encrypted_regex" not in blk.body and plan.warnings == []
    (tmp_path / ".sops.yaml").write_text("creation_rules: []\n")
    plan = ds.SopsUsage().plan(ctx(tmp_path), {"repo": str(tmp_path), "fingerprints": FPR40})
    assert "'^(data|stringData)$'" in plan.changes[0].body
    assert any(".sops.yaml exists" in w for w in plan.warnings)


# ================================================================ package signing / cosign
@pytest.mark.parametrize("formats,files", [("rpm,deb", [".rpmmacros", ".devscripts"]), ("rpm", [".rpmmacros"]),
                                           ("deb", [".devscripts"]), ("", [])])
def test_package_signing(tmp_path, formats, files):
    c = ctx(tmp_path)
    plan = ds.PackageSigningUsage().plan(c, {"key": "ABCD", "formats": formats})
    assert [os.path.basename(x.path) for x in plan.changes] == files
    bodies = {os.path.basename(x.path): x.body for x in plan.changes}
    if ".rpmmacros" in bodies:
        assert bodies[".rpmmacros"] == "%_signature gpg\n%_gpg_name ABCD"
    if ".devscripts" in bodies:
        assert bodies[".devscripts"] == 'DEBSIGN_KEYID="ABCD"'


def test_package_signing_apply_rollback_exact(tmp_path):
    c = ctx(tmp_path)
    macros = c.user.home / ".rpmmacros"
    macros.write_text("%_topdir %(echo $HOME)/rpmbuild\n")
    tx = Transaction(ds.PackageSigningUsage().plan(c, {"key": "K", "formats": "rpm,deb"}), DryRunRunner())
    tx.execute()
    assert "%_gpg_name K" in macros.read_text()
    for ch in reversed(tx.applied):
        ch.rollback(DryRunRunner())
    assert macros.read_text() == "%_topdir %(echo $HOME)/rpmbuild\n"
    assert not (c.user.home / ".devscripts").exists()


@pytest.mark.parametrize("generate", [True, False])
def test_cosign(tmp_path, generate):
    c = ctx(tmp_path)
    plan = ds.CosignUsage().plan(c, {"generate": "yes" if generate else "no"})
    argvs = [x.argv for x in plan.changes]
    pub = str(c.user.home / "cosign.pub")
    assert argvs == ([["cosign", "piv-tool", "generate-key"]] if generate else []) + \
        [["cosign", "public-key", "--sk", "--outfile", pub]]
    assert plan.changes[-1].undo == ["rm", "-f", pub]
