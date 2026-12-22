"""Transactions driven by real usage plans: dry-run apply, journal, revert restores files exactly."""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers_usages import DEBIAN_SUDO, FPR40, ctx, device, english_translator  # noqa: E402,F401

from yubikey_linux.core.errors import TransactionError  # noqa: E402
from yubikey_linux.core.runner import DryRunRunner  # noqa: E402
from yubikey_linux.core.transaction import CommandChange, Journal, Transaction, revert_entry  # noqa: E402
from yubikey_linux.usages import hardening, network  # noqa: E402
from yubikey_linux.usages.registry import default_usages  # noqa: E402


def snapshot(root):
    """Content and permission bits of every file (the journal and its lock excluded)."""
    out = {}
    for d, _, files in os.walk(root):
        for f in files:
            p = os.path.join(d, f)
            if ".ykl-" in f or f in ("journal.json", "journal.json.lock"):
                continue
            with open(p, "rb") as fh:
                out[os.path.relpath(p, root)] = (fh.read(), os.stat(p).st_mode & 0o7777)
    return out


@pytest.fixture
def env(tmp_path, monkeypatch):
    etc = tmp_path / "etc"
    for name in ("LOCK_RULES", "SSHD_DROPIN", "SUDOERS_DROPIN", "SYSCTL_DROPIN", "AUDIT_RULES"):
        monkeypatch.setattr(hardening, name, str(etc / name.lower() / "file"))
    monkeypatch.setattr(network, "WG_DIR", str(etc / "wireguard"))
    pamdir = etc / "pam.d"
    pamdir.mkdir(parents=True)
    (pamdir / "sudo").write_text(DEBIAN_SUDO)
    (pamdir / "su").write_text(DEBIAN_SUDO)
    reg = default_usages()
    reg.get("pam").pam_dir = str(pamdir)
    c = ctx(tmp_path, runner=DryRunRunner(), present=["pam_u2f", "pamu2fcfg"], devices=[device()],
            exists=os.path.exists)
    home = c.user.home
    (home / ".rpmmacros").write_text("%_topdir /tmp/rpm\n")
    (home / ".ssh").mkdir()
    (home / ".ssh" / "config").write_text("Host *\n    ServerAliveInterval 30\n")
    (etc / "sysctl_dropin").mkdir()
    (etc / "sysctl_dropin" / "file").write_text("kernel.sysrq = 1\n")
    os.chmod(etc / "sysctl_dropin" / "file", 0o640)
    ovpn = tmp_path / "corp.ovpn"
    ovpn.write_text("client\nremote vpn 1194\n")
    mod = tmp_path / "libmod.so"
    mod.write_text("")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".sops.yaml").write_text("# existing\n")
    return {"reg": reg, "ctx": c, "ovpn": str(ovpn), "mod": str(mod), "repo": str(repo), "root": tmp_path}


CASES = [
    ("pam", {"services": "sudo,su", "enroll": "no"}),
    ("pam", {"services": "sudo", "mode": "key_only", "enroll": "no", "fallback": "no", "force": "yes"}),
    ("package-signing", {"key": "ABCD"}),
    ("pkcs11", {"module": "custom", "path": "{mod}", "openssl": "yes"}),
    ("sudo-hardening", {}),
    ("sysctl-hardening", {"optional": "kernel.kexec_load_disabled", "router": "yes"}),
    ("audit-rules", {}),
    ("lock-on-removal", {}),
    ("sops", {"repo": "{repo}", "fingerprints": FPR40}),
    ("openvpn", {"config": "{ovpn}", "pkcs11_id": "x"}),
    ("ssh", {"server": "alice@srv.example.com:2200", "resident": "no"}),
    ("ansible-vault", {"recipient": "a", "generate": "no"}),
    ("static-password", {}),
    ("device-hardening", {"disable": "OTP,OATH"}),
]


@pytest.mark.parametrize("uid,raw", CASES, ids=[f"{u}-{i}" for i, (u, _) in enumerate(CASES)])
def test_dry_run_apply_then_revert_restores_files(env, uid, raw):
    raw = {k: v.format(**env) if isinstance(v, str) else v for k, v in raw.items()}
    root = env["root"]
    before = snapshot(root)
    plan = env["reg"].get(uid).plan(env["ctx"], raw)
    runner = DryRunRunner()
    j = Journal(root / "journal.json")
    tx_id = Transaction(plan, runner, j).execute()
    # every command of the plan was only recorded, in order
    assert runner.recorded == [c.argv for c in plan.changes if isinstance(c, CommandChange)]
    entry = j.active(uid)[0]
    assert entry["id"] == tx_id and len(entry["changes"]) == len(plan.changes)
    if any(not isinstance(c, CommandChange) for c in plan.changes):
        assert snapshot(root) != before
    assert revert_entry(entry, DryRunRunner()) == []
    assert snapshot(root) == before


def test_revert_runs_undo_commands_in_reverse(env):
    plan = env["reg"].get("device-hardening").plan(env["ctx"], {"disable": "OTP,OATH"})
    j = Journal(env["root"] / "journal.json")
    Transaction(plan, DryRunRunner(), j).execute()
    r = DryRunRunner()
    revert_entry(j.active()[0], r)
    assert r.recorded == [["ykman", "config", "usb", "--force", "--enable", "OATH"],
                          ["ykman", "config", "usb", "--force", "--enable", "OTP"]]


def test_failure_mid_plan_restores_everything(env):
    """ssh gpg-agent mode: the key export yields nothing under dry-run, so the transaction rolls back."""
    home = env["ctx"].user.home
    (home / ".bashrc").write_text("export X=1\n")
    before = snapshot(env["root"])
    plan = env["reg"].get("ssh").plan(env["ctx"], {"mode": "gpg-agent", "gpg_key": "k", "server": "h"})
    with pytest.raises(TransactionError) as ei:
        Transaction(plan, DryRunRunner(), Journal(env["root"] / "journal.json")).execute()
    assert ei.value.rolled_back
    assert snapshot(env["root"]) == before
    assert not (env["root"] / "journal.json").exists()


def test_events_published(env):
    events = []
    plan = env["reg"].get("audit-rules").plan(env["ctx"], {})
    Transaction(plan, DryRunRunner(), on_event=lambda t, p: events.append((t, p))).execute()
    assert events[0][0] == "transaction.applied" and events[0][1]["usage"] == "audit-rules"
