"""Git commit/tag signing with a key held by the hardware device.

Two backends:

* ``gpg`` -- the OpenPGP signing key on the card (``user.signingkey`` = key id,
  ``gpg.format=openpgp``). Matches the procedure where keys are generated
  on the card with ``gpg --card-edit``.
* ``ssh`` -- an OpenSSH FIDO (``sk-``) or gpg-agent SSH key
  (``gpg.format=ssh``, ``user.signingkey`` = public key file,
  ``gpg.ssh.allowedSignersFile`` for local verification).

Each ``git config`` change captures the previous value at apply time so
rollback restores it exactly (or unsets the key when it was absent).
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

from ..core.errors import ValidationError
from ..core.runner import CommandRunner, CommandSpec
from ..core.transaction import CommandChange, ManagedBlockChange, Plan
from .base import CheckResult, OptionSpec, Usage, UsageContext


def parse_secret_keys(colons: str) -> List[Dict[str, str]]:
    """Parse ``gpg --list-secret-keys --with-colons``.

    Returns one entry per ``sec``/``ssb`` record with ``keyid``, ``capabilities``,
    ``card`` (serial when the key lives on a token), ``fingerprint`` and the
    primary ``uid``.
    """
    keys: List[Dict[str, str]] = []
    uid = ""
    for line in colons.splitlines():
        f = line.split(":")
        if f[0] in ("sec", "ssb") and len(f) > 11:
            keys.append({"type": f[0], "keyid": f[4], "capabilities": f[11],
                         "card": f[14] if len(f) > 14 else "", "fingerprint": "", "uid": uid,
                         "expired": "e" == f[1]})
        elif f[0] == "fpr" and keys and not keys[-1]["fingerprint"] and len(f) > 9:
            keys[-1]["fingerprint"] = f[9]
        elif f[0] == "uid" and len(f) > 9:
            if not uid:
                uid = f[9]
            for k in keys:
                if not k["uid"]:
                    k["uid"] = uid
    return keys


def card_signing_keys(colons: str) -> List[Dict[str, str]]:
    """Signing-capable, non-expired keys that live on a card (card serial present, not ``#``)."""
    return [k for k in parse_secret_keys(colons)
            if "s" in k["capabilities"].lower() and k["card"] and k["card"] != "#" and not k["expired"]]


def git_config_argv(scope: str, repo: str, *args: str) -> List[str]:
    """``git config`` argv for the scope (``global`` or ``repo``)."""
    if scope == "global":
        return ["git", "config", "--global", *args]
    return ["git", "-C", repo, "config", "--local", *args]


def git_set(scope: str, repo: str, key: str, value: str) -> CommandChange:
    """Reversible ``git config key value``."""
    def undo(runner: CommandRunner) -> Optional[List[str]]:
        r = runner.run(CommandSpec(git_config_argv(scope, repo, "--get", key), timeout=10))
        if r.ok and r.stdout.strip():
            return git_config_argv(scope, repo, key, r.stdout.strip())
        return git_config_argv(scope, repo, "--unset", key)
    return CommandChange(git_config_argv(scope, repo, key, value), description=f"git config {key}",
                         undo_factory=undo)


class GitSigningUsage(Usage):
    """Sign Git commits and tags with the device."""

    id = "git-signing"
    title_key = "usage.git.title"
    description_key = "usage.git.description"
    group = "development"
    required_dependencies = ("git",)
    required_capabilities = ("openpgp", "fido2", "piv")

    def _detect_gpg(self, ctx: UsageContext) -> List[Dict[str, str]]:
        if not ctx.runner.which("gpg"):
            return []
        r = ctx.runner.run(CommandSpec(["gpg", "--batch", "--list-secret-keys", "--with-colons"], timeout=20))
        return card_signing_keys(r.stdout) if r.ok else []

    def _detect_ssh(self, ctx: UsageContext) -> List[str]:
        d = ctx.user.home / ".ssh"
        try:
            return sorted(str(d / f) for f in os.listdir(d) if f.endswith(".pub") and
                          ("sk" in f or "yubikey" in f.lower()))
        except OSError:
            return []

    def options(self, ctx: Optional[UsageContext] = None) -> List[OptionSpec]:
        gpg_default = ""
        ssh_default = ""
        if ctx:
            keys = self._detect_gpg(ctx)
            gpg_default = keys[0]["keyid"] if keys else ""
            pubs = self._detect_ssh(ctx)
            ssh_default = pubs[0] if pubs else ""
        return [
            OptionSpec("method", "choice", "Signature format",
                       "gpg = OpenPGP key on the card; ssh = FIDO/agent SSH key.", "gpg", ("gpg", "ssh")),
            OptionSpec("scope", "choice", "Scope", "global = every repository; repo = one repository.",
                       "global", ("global", "repo")),
            OptionSpec("repo", "path", "Repository path", "", "", depends_on={"scope": "repo"}, required=True),
            OptionSpec("key", "str", "OpenPGP key id", "Auto-detected signing key on the card.",
                       gpg_default, depends_on={"method": "gpg"}, required=True),
            OptionSpec("ssh_key", "path", "SSH public key", "e.g. ~/.ssh/id_ed25519_sk.pub",
                       ssh_default, depends_on={"method": "ssh"}, required=True),
            OptionSpec("email", "str", "E-mail for allowed signers", "", "", depends_on={"method": "ssh"}),
            OptionSpec("sign_commits", "bool", "Sign every commit", "commit.gpgsign=true", True),
            OptionSpec("sign_tags", "bool", "Sign every annotated tag", "tag.gpgSign=true", True),
        ]

    def validate(self, ctx: UsageContext, opts: Dict[str, Any]) -> None:
        if opts["scope"] == "repo" and not os.path.isdir(os.path.join(opts["repo"], ".git")):
            raise ValidationError(f"not a Git repository: {opts['repo']}")
        if opts["method"] == "ssh" and not os.path.isfile(opts["ssh_key"]):
            raise ValidationError(f"SSH public key not found: {opts['ssh_key']}",
                                  hint="create one with the 'ssh' usage first")

    def build_plan(self, ctx: UsageContext, opts: Dict[str, Any]) -> Plan:
        scope, repo = opts["scope"], opts.get("repo", "")
        where = "all repositories" if scope == "global" else repo
        plan = Plan(self.id, f"sign Git objects with the {opts['method']} key ({where})")
        if opts["method"] == "gpg":
            plan.changes.append(git_set(scope, repo, "gpg.format", "openpgp"))
            plan.changes.append(git_set(scope, repo, "user.signingkey", opts["key"]))
            plan.manual_steps.append("Publish the public key on GitLab/GitHub: 'gpg --armor --export "
                                     f"{opts['key']}' -> profile -> GPG keys.")
        else:
            plan.changes.append(git_set(scope, repo, "gpg.format", "ssh"))
            plan.changes.append(git_set(scope, repo, "user.signingkey", opts["ssh_key"]))
            signers = str(ctx.user.home / ".config" / "git" / "allowed_signers")
            try:
                pub = open(opts["ssh_key"], encoding="utf-8").read().strip().split()
            except OSError:
                pub = ["ssh-key", "UNREADABLE"]
            principal = opts.get("email") or ctx.user.name
            plan.changes.append(ManagedBlockChange(signers, f"git-{os.path.basename(opts['ssh_key'])}",
                                                   f'{principal} namespaces="git" {" ".join(pub[:2])}'))
            plan.changes.append(git_set(scope, repo, "gpg.ssh.allowedSignersFile", signers))
            plan.manual_steps.append("Add the public key as a *signing* key on GitLab/GitHub.")
        if opts["sign_commits"]:
            plan.changes.append(git_set(scope, repo, "commit.gpgsign", "true"))
        if opts["sign_tags"]:
            plan.changes.append(git_set(scope, repo, "tag.gpgSign", "true"))
        plan.manual_steps.append("Verify: 'git commit --allow-empty -m test && git log --show-signature -1'.")
        return plan

    def is_configured(self, ctx: UsageContext) -> List[str]:
        if not ctx.runner.which("git"):
            return []
        r = ctx.runner.run(CommandSpec(["git", "config", "--global", "--get", "user.signingkey"], timeout=10))
        return [f"global user.signingkey = {r.stdout.strip()}"] if r.ok and r.stdout.strip() else []

    def tests(self, ctx: UsageContext, opts: Dict[str, Any]) -> List[CheckResult]:
        scope, repo = opts.get("scope", "global"), opts.get("repo", "")
        out = []
        for key in ("user.signingkey", "gpg.format", "commit.gpgsign"):
            r = ctx.runner.run(CommandSpec(git_config_argv(scope, repo, "--get", key), timeout=10))
            out.append(CheckResult(f"git config {key}", r.ok and bool(r.stdout.strip()), r.stdout.strip()))
        out.append(CheckResult("sign a test buffer (touch / PIN required)", True,
                               "echo test | gpg --clearsign  |  ssh-keygen -Y sign -n git -f KEY", skipped=True))
        return out
