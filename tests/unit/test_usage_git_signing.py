"""Git signing usage (gpg / ssh, global / repo, reversible git config)."""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers_usages import ctx, english_translator  # noqa: E402,F401

from yubikey_linux.core.errors import TransactionError, ValidationError  # noqa: E402
from yubikey_linux.core.runner import ScriptedRunner  # noqa: E402
from yubikey_linux.core.transaction import CommandChange, ManagedBlockChange, Transaction  # noqa: E402
from yubikey_linux.usages import git_signing as gs  # noqa: E402
from yubikey_linux.usages.base import UsageState  # noqa: E402

COLONS = """sec:u:4096:1:AAAA1111BBBB2222:1600000000:::u:::scESC:::D2760001240100000006123456780000::::
fpr:::::::::FPRPRIMARY0000000000000000000000000000:
uid:u::::1600000000::HASH::Alice <alice@example.com>::::::::::0:
ssb:u:4096:1:CCCC3333DDDD4444:1600000000::::::s:::D2760001240100000006123456780000::::
fpr:::::::::FPRSUB000000000000000000000000000000000:
ssb:u:4096:1:EEEE5555FFFF6666:1600000000::::::e:::#::::
ssb:e:4096:1:9999000011112222:1500000000::::::s:::D2760001240100000006123456780000::::
"""


# ---------------------------------------------------------------- parsing
def test_parse_secret_keys():
    keys = gs.parse_secret_keys(COLONS)
    assert [k["keyid"] for k in keys] == ["AAAA1111BBBB2222", "CCCC3333DDDD4444", "EEEE5555FFFF6666",
                                          "9999000011112222"]
    assert keys[0]["fingerprint"] == "FPRPRIMARY0000000000000000000000000000"
    assert keys[1]["fingerprint"] == "FPRSUB000000000000000000000000000000000"
    assert keys[0]["uid"] == "Alice <alice@example.com>"
    assert keys[1]["uid"] == "Alice <alice@example.com>"
    assert keys[3]["expired"] is True and keys[0]["expired"] is False
    assert keys[2]["card"] == "#"


def test_card_signing_keys_filters():
    ids = [k["keyid"] for k in gs.card_signing_keys(COLONS)]
    assert ids == ["AAAA1111BBBB2222", "CCCC3333DDDD4444"]


def test_parse_secret_keys_empty_and_short_lines():
    assert gs.parse_secret_keys("") == []
    assert gs.parse_secret_keys("sec:u:1\nfpr:x\n") == []


# ---------------------------------------------------------------- git config argv
@pytest.mark.parametrize("scope,repo,expected", [
    ("global", "", ["git", "config", "--global", "user.signingkey", "K"]),
    ("repo", "/r", ["git", "-C", "/r", "config", "--local", "user.signingkey", "K"]),
])
def test_git_config_argv(scope, repo, expected):
    assert gs.git_config_argv(scope, repo, "user.signingkey", "K") == expected


def test_git_set_undo_restores_previous_value():
    ch = gs.git_set("global", "", "user.signingkey", "NEW")
    r = ScriptedRunner().add(["git", "config", "--global", "--get", "user.signingkey"], "OLD\n").add(["git"])
    ch.apply(r)
    assert ch.undo == ["git", "config", "--global", "user.signingkey", "OLD"]
    ch.rollback(r)
    assert r.commands()[-1] == ["git", "config", "--global", "user.signingkey", "OLD"]


def test_git_set_undo_unsets_absent_key():
    ch = gs.git_set("repo", "/r", "commit.gpgsign", "true")
    r = ScriptedRunner().add(["git", "-C", "/r", "config", "--local", "--get"], "", returncode=1) \
        .add(["git", "-C", "/r", "config", "--local", "commit.gpgsign"])
    ch.apply(r)
    assert ch.undo == ["git", "-C", "/r", "config", "--local", "--unset", "commit.gpgsign"]
    assert ch.describe() == "git config commit.gpgsign: git -C /r config --local commit.gpgsign true"


def test_git_set_undo_empty_value_unsets():
    ch = gs.git_set("global", "", "gpg.format", "ssh")
    r = ScriptedRunner().add(["git"], "  \n")
    ch.apply(r)
    assert ch.undo[-2:] == ["--unset", "gpg.format"]


# ---------------------------------------------------------------- options
def test_options_autodetect(tmp_path):
    c = ctx(tmp_path, runner=ScriptedRunner().add(["gpg", "--batch", "--list-secret-keys"], COLONS))
    ssh = c.user.home / ".ssh"
    ssh.mkdir()
    for n in ("id_rsa.pub", "id_ed25519_sk.pub", "my-YubiKey.pub", "id_ed25519_sk"):
        (ssh / n).write_text("x")
    opts = {o.name: o for o in gs.GitSigningUsage().options(c)}
    assert opts["key"].default == "AAAA1111BBBB2222"
    assert opts["ssh_key"].default == str(ssh / "id_ed25519_sk.pub")


def test_options_no_tools(tmp_path):
    opts = {o.name: o for o in gs.GitSigningUsage().options(ctx(tmp_path))}
    assert opts["key"].default == "" and opts["ssh_key"].default == ""


def test_options_gpg_failure(tmp_path):
    c = ctx(tmp_path, runner=ScriptedRunner().add(["gpg"], "", returncode=2))
    assert {o.name: o for o in gs.GitSigningUsage().options(c)}["key"].default == ""


# ---------------------------------------------------------------- plans
def keys_of(plan):
    return [c.argv[-2] for c in plan.changes if isinstance(c, CommandChange)]


def test_gpg_global_plan(tmp_path):
    plan = gs.GitSigningUsage().plan(ctx(tmp_path), {"key": "ABCDEF"})
    argvs = [c.argv for c in plan.changes]
    assert argvs == [["git", "config", "--global", "gpg.format", "openpgp"],
                     ["git", "config", "--global", "user.signingkey", "ABCDEF"],
                     ["git", "config", "--global", "commit.gpgsign", "true"],
                     ["git", "config", "--global", "tag.gpgSign", "true"]]
    assert plan.summary == "sign Git objects with the gpg key (all repositories)"
    assert any("gpg --armor --export ABCDEF" in s for s in plan.manual_steps)


def test_gpg_repo_plan(tmp_path):
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    plan = gs.GitSigningUsage().plan(ctx(tmp_path), {"key": "K", "scope": "repo", "repo": str(repo),
                                                     "sign_tags": "no"})
    assert all(c.argv[:5] == ["git", "-C", str(repo), "config", "--local"] for c in plan.changes)
    assert keys_of(plan) == ["gpg.format", "user.signingkey", "commit.gpgsign"]
    assert str(repo) in plan.summary


def test_repo_scope_requires_git_dir(tmp_path):
    with pytest.raises(ValidationError, match="not a Git repository"):
        gs.GitSigningUsage().plan(ctx(tmp_path), {"key": "K", "scope": "repo", "repo": str(tmp_path)})


def test_repo_scope_requires_repo_option(tmp_path):
    with pytest.raises(ValidationError, match="'repo' is required"):
        gs.GitSigningUsage().plan(ctx(tmp_path), {"key": "K", "scope": "repo"})


def test_gpg_requires_key(tmp_path):
    with pytest.raises(ValidationError, match="'key' is required"):
        gs.GitSigningUsage().plan(ctx(tmp_path), {})


def test_no_sign_commits_no_tags(tmp_path):
    plan = gs.GitSigningUsage().plan(ctx(tmp_path), {"key": "K", "sign_commits": "no", "sign_tags": "no"})
    assert keys_of(plan) == ["gpg.format", "user.signingkey"]


def test_ssh_plan(tmp_path):
    c = ctx(tmp_path)
    pub = tmp_path / "id_ed25519_sk.pub"
    pub.write_text("sk-ssh-ed25519@openssh.com AAAAKEY comment here\n")
    plan = gs.GitSigningUsage().plan(c, {"method": "ssh", "ssh_key": str(pub), "email": "a@b.c"})
    signers = str(c.user.home / ".config" / "git" / "allowed_signers")
    blk = [x for x in plan.changes if isinstance(x, ManagedBlockChange)][0]
    assert blk.path == signers and blk.block_id == "git-id_ed25519_sk.pub"
    assert blk.body == 'a@b.c namespaces="git" sk-ssh-ed25519@openssh.com AAAAKEY'
    cmd = [x.argv for x in plan.changes if isinstance(x, CommandChange)]
    assert ["git", "config", "--global", "gpg.format", "ssh"] in cmd
    assert ["git", "config", "--global", "user.signingkey", str(pub)] in cmd
    assert ["git", "config", "--global", "gpg.ssh.allowedSignersFile", signers] in cmd


def test_ssh_plan_principal_defaults_to_user(tmp_path):
    c = ctx(tmp_path)
    pub = tmp_path / "k.pub"
    pub.write_text("ssh-ed25519 AAAA\n")
    plan = gs.GitSigningUsage().plan(c, {"method": "ssh", "ssh_key": str(pub)})
    blk = [x for x in plan.changes if isinstance(x, ManagedBlockChange)][0]
    assert blk.body.startswith(c.user.name + " ")


def test_ssh_missing_key(tmp_path):
    with pytest.raises(ValidationError, match="SSH public key not found"):
        gs.GitSigningUsage().plan(ctx(tmp_path), {"method": "ssh", "ssh_key": str(tmp_path / "nope.pub")})


def test_transaction_rollback_restores_previous_git_values(tmp_path):
    """Apply then a failure: every git config change is undone to its previous value."""
    r = ScriptedRunner()
    r.add(["git", "config", "--global", "--get", "user.signingkey"], "PREVIOUS\n")
    r.add(["git", "config", "--global", "--get"], "", returncode=1)
    r.add(["git", "config", "--global"])
    r.add(["git", "config", "--global", "tag.gpgSign"], "", returncode=1)   # last change fails
    plan = gs.GitSigningUsage().plan(ctx(tmp_path), {"key": "NEWKEY"})
    with pytest.raises(TransactionError) as ei:
        Transaction(plan, r).execute()
    assert ei.value.rolled_back
    cmds = r.commands()
    undo = cmds[cmds.index(["git", "config", "--global", "tag.gpgSign", "true"]) + 1:]
    assert undo == [["git", "config", "--global", "--unset", "commit.gpgsign"],
                    ["git", "config", "--global", "user.signingkey", "PREVIOUS"],
                    ["git", "config", "--global", "--unset", "gpg.format"]]


def test_is_configured(tmp_path):
    u = gs.GitSigningUsage()
    assert u.is_configured(ctx(tmp_path)) == []
    r = ScriptedRunner().add(["git", "config", "--global", "--get", "user.signingkey"], "ABC\n")
    assert u.is_configured(ctx(tmp_path, runner=r)) == ["global user.signingkey = ABC"]
    assert u.status(ctx(tmp_path, runner=r)).state is UsageState.CONFIGURED


def test_tests(tmp_path):
    r = ScriptedRunner().add(["git", "config", "--global", "--get", "user.signingkey"], "ABC\n") \
        .add(["git", "config", "--global", "--get", "gpg.format"], "openpgp\n")
    res = gs.GitSigningUsage().tests(ctx(tmp_path, runner=r), {})
    assert [x.ok for x in res[:3]] == [True, True, False]
    assert res[3].skipped
