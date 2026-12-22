"""DevSecOps secrets and signing with the OpenPGP card / PIV key.

* :class:`AnsibleVaultUsage` -- the Ansible Vault password is generated in
  memory, stored only **encrypted to the card**, and handed to Ansible by a
  ``vault_password_file`` client script (``gpg --decrypt``: PIN/touch at each
  run). Supports vault ids (``prod@script``) for several environments.
* :class:`PasswordStoreUsage` -- ``pass`` (password-store) initialised with
  the card key: every secret is a GPG file decryptable only with the card.
* :class:`SopsUsage` -- Mozilla SOPS ``.sops.yaml`` rule encrypting YAML/JSON
  secrets (Kubernetes, GitOps, Helm values) to the card fingerprint.
* :class:`PackageSigningUsage` -- RPM (``~/.rpmmacros``) and Debian
  (``~/.devscripts``) package signing with the card key.
* :class:`CosignUsage` -- container image signing with a PIV key
  (``cosign --sk``).
"""

from __future__ import annotations

import os
import re
import secrets
from typing import Any, Dict, List, Optional

from ..core.errors import CommandError, ValidationError
from ..core.runner import CommandRunner, CommandSpec
from ..core.transaction import Change, CommandChange, FileContentChange, ManagedBlockChange, Plan
from .base import CheckResult, OptionSpec, Usage, UsageContext

_ID_RX = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")
_FPR_RX = re.compile(r"^[0-9A-Fa-f]{16}([0-9A-Fa-f]{24})?$")


class GpgEncryptedSecretChange(Change):
    """Generate a random secret in memory and store it encrypted to a GPG recipient.

    The clear value never touches the disk; rollback restores the previous file.
    """

    def __init__(self, path: str, recipient: str, nbytes: int = 32, user: Optional[str] = None) -> None:
        self.file = FileContentChange(path, "", 0o600)
        self.user = user
        self.recipient = recipient
        self.nbytes = nbytes
        self.requires_root = False

    def describe(self) -> str:
        return f"generate a {self.nbytes * 8}-bit secret encrypted to {self.recipient} -> {self.file.path}"

    def apply(self, runner: CommandRunner) -> None:
        value = secrets.token_urlsafe(self.nbytes)
        try:
            out = runner.run(CommandSpec(["gpg", "--batch", "--yes", "--armor", "--trust-model", "always",
                                          "--encrypt", "--recipient", self.recipient], input_text=value + "\n",
                                         secrets=[value], check=True, timeout=30, run_as=self.user)).stdout
        finally:
            value = ""
        if "BEGIN PGP MESSAGE" not in out:
            raise CommandError("gpg did not produce an encrypted message", argv=["gpg", "--encrypt"])
        self.file.content = out
        self.file.apply(runner)

    def rollback(self, runner: CommandRunner) -> None:
        self.file.rollback(runner)

    def to_record(self) -> Dict[str, Any]:
        return self.file.to_record()


def vault_client_script(secret_dir: str) -> str:
    """Ansible vault password *client* script (supports ``--vault-id``).

    Ansible calls ``script --vault-id NAME`` for client scripts whose name ends
    with ``-client``; the script prints the password of that vault id.
    """
    return f"""#!/bin/sh
# ansible-vault-client -- managed by yubikey-linux.
# Prints the vault password decrypted by the OpenPGP card (PIN / touch required).
set -eu
vault_id=default
while [ $# -gt 0 ]; do
  case $1 in
    --vault-id) vault_id=${{2:?}}; shift 2 ;;
    --vault-id=*) vault_id=${{1#--vault-id=}}; shift ;;
    *) shift ;;
  esac
done
case $vault_id in *[!A-Za-z0-9_.-]*) echo "invalid vault id" >&2; exit 2 ;; esac
exec gpg --quiet --batch --decrypt "{secret_dir}/$vault_id.gpg"
"""


class AnsibleVaultUsage(Usage):
    """Ansible Vault password protected by the hardware key."""

    id = "ansible-vault"
    title_key = "usage.ansible.title"
    description_key = "usage.ansible.description"
    group = "devsecops"
    required_dependencies = ("gpg",)
    required_capabilities = ("openpgp",)

    def options(self, ctx: Optional[UsageContext] = None) -> List[OptionSpec]:
        return [
            OptionSpec("recipient", "str", "OpenPGP recipient", "E-mail or fingerprint of the card key.", "",
                       required=True),
            OptionSpec("vault_id", "str", "Vault id", "One password per environment (dev, prod...).", "default"),
            OptionSpec("generate", "bool", "Generate a new random password",
                       "No = encrypt an existing password yourself (see manual steps).", True),
            OptionSpec("ansible_cfg", "path", "ansible.cfg to update", "Empty = do not touch any ansible.cfg.",
                       str(ctx.user.home / ".ansible.cfg") if ctx else "~/.ansible.cfg"),
            OptionSpec("extra_recipients", "str", "Additional recipients",
                       "Comma-separated (backup key, team members) -- strongly recommended.", "", advanced=True),
        ]

    def validate(self, ctx: UsageContext, opts: Dict[str, Any]) -> None:
        if not _ID_RX.match(opts["vault_id"]):
            raise ValidationError("vault id: letters, digits, '.', '_' and '-' only")

    def build_plan(self, ctx: UsageContext, opts: Dict[str, Any]) -> Plan:
        base = ctx.user.home / ".config" / "yubikey-linux" / "ansible"
        secret = str(base / f"{opts['vault_id']}.gpg")
        script = str(base / "vault-pass-client")
        plan = Plan(self.id, f"Ansible vault id '{opts['vault_id']}' unlocked by the card")
        recipients = [opts["recipient"]] + [r.strip() for r in opts["extra_recipients"].split(",") if r.strip()]
        if opts["generate"]:
            ch = GpgEncryptedSecretChange(secret, recipients[0], user=ctx.user.name)
            plan.changes.append(ch)
            if len(recipients) > 1:
                plan.warnings.append("Only the first recipient is used for generation; re-encrypt to the "
                                     "others: gpg -d FILE | gpg -e -a " + " ".join(f"-r {r}" for r in recipients))
        else:
            plan.manual_steps.append(f"Encrypt your existing password: printf '%s' 'PASSWORD' | gpg -e -a "
                                     f"-r {opts['recipient']} > {secret}")
        plan.changes.append(FileContentChange(script, vault_client_script(str(base)), 0o700))
        if opts["ansible_cfg"]:
            cfg = opts["ansible_cfg"]
            line = f"vault_identity_list = {opts['vault_id']}@{script}"
            text = open(cfg, encoding="utf-8").read() if os.path.exists(cfg) else ""
            if re.search(r"^\s*\[defaults\]\s*$", text, re.MULTILINE):
                if re.search(r"^\s*vault_(identity_list|password_file)\s*=", text, re.MULTILINE):
                    plan.warnings.append(f"{cfg} already sets a vault identity/password file: "
                                         "the managed line takes precedence only if it comes last.")
                plan.changes.append(ManagedBlockChange(cfg, "ansible-vault", line, position="after",
                                                       anchor=r"^\s*\[defaults\]\s*$"))
            else:
                plan.changes.append(ManagedBlockChange(cfg, "ansible-vault", "[defaults]\n" + line))
        plan.manual_steps += [
            f"Use: ansible-playbook --vault-id {opts['vault_id']}@{script} site.yml",
            f"Encrypt: ansible-vault encrypt_string --vault-id {opts['vault_id']}@{script} 's3cret' --name var",
            "Rotate: generate a new id, then 'ansible-vault rekey --vault-id old@... --new-vault-id new@...'.",
        ]
        return plan

    def tests(self, ctx: UsageContext, opts: Dict[str, Any]) -> List[CheckResult]:
        secret = ctx.user.home / ".config/yubikey-linux/ansible" / f"{opts.get('vault_id', 'default')}.gpg"
        return [CheckResult("encrypted vault password present", secret.exists(), str(secret)),
                CheckResult("decrypt test (PIN/touch)", True, f"gpg -d {secret} >/dev/null", skipped=True)]


class PasswordStoreUsage(Usage):
    """Initialise ``pass`` with the card key."""

    id = "password-store"
    title_key = "usage.pass.title"
    description_key = "usage.pass.description"
    group = "devsecops"
    required_dependencies = ("gpg", "pass")
    required_capabilities = ("openpgp",)

    def options(self, ctx: Optional[UsageContext] = None) -> List[OptionSpec]:
        return [OptionSpec("key", "str", "OpenPGP key id/fingerprint", "", "", required=True),
                OptionSpec("subfolder", "str", "Sub-folder", "Empty = whole store (pass init -p).", "", advanced=True),
                OptionSpec("git", "bool", "Version the store with git", "", True)]

    def build_plan(self, ctx: UsageContext, opts: Dict[str, Any]) -> Plan:
        plan = Plan(self.id, f"password-store encrypted to {opts['key']}")
        argv = ["pass", "init"] + (["-p", opts["subfolder"]] if opts["subfolder"] else []) + [opts["key"]]
        plan.changes.append(CommandChange(argv, description="initialise / re-encrypt the store"))
        store = ctx.user.home / ".password-store"
        if opts["git"] and not (store / ".git").exists():
            plan.changes.append(CommandChange(["pass", "git", "init"], description="version the store"))
        plan.manual_steps.append("Add the backup key: 'pass init KEY1 KEY2' re-encrypts everything to both.")
        return plan


def sops_rule(path_regex: str, fingerprints: List[str], encrypted_regex: str = "") -> str:
    """One ``creation_rules`` entry of ``.sops.yaml``."""
    lines = [f"  - path_regex: {path_regex}", f"    pgp: >-\n      {','.join(fingerprints)}"]
    if encrypted_regex:
        lines.append(f"    encrypted_regex: '{encrypted_regex}'")
    return "\n".join(lines)


class SopsUsage(Usage):
    """SOPS rules encrypting repository secrets to the card key."""

    id = "sops"
    title_key = "usage.sops.title"
    description_key = "usage.sops.description"
    group = "devsecops"
    required_dependencies = ("gpg", "sops")
    required_capabilities = ("openpgp",)

    def options(self, ctx: Optional[UsageContext] = None) -> List[OptionSpec]:
        return [OptionSpec("repo", "path", "Repository root", "", "", required=True),
                OptionSpec("fingerprints", "str", "PGP fingerprints", "Comma-separated (card + backup).", "",
                           required=True),
                OptionSpec("path_regex", "str", "Files to encrypt", "", r"secrets/.*\.ya?ml$"),
                OptionSpec("kubernetes", "bool", "Only encrypt data/stringData", "encrypted_regex for K8s Secrets.",
                           True)]

    def validate(self, ctx: UsageContext, opts: Dict[str, Any]) -> None:
        fprs = [f.strip().replace(" ", "") for f in opts["fingerprints"].split(",") if f.strip()]
        if not fprs or not all(_FPR_RX.match(f) for f in fprs):
            raise ValidationError("fingerprints: 40 hexadecimal characters each")
        if not os.path.isdir(opts["repo"]):
            raise ValidationError(f"not a directory: {opts['repo']}")
        try:
            re.compile(opts["path_regex"])
        except re.error as exc:
            raise ValidationError(f"path_regex is not a valid regular expression: {exc}") from None

    def build_plan(self, ctx: UsageContext, opts: Dict[str, Any]) -> Plan:
        fprs = [f.strip().replace(" ", "").upper() for f in opts["fingerprints"].split(",") if f.strip()]
        path = os.path.join(opts["repo"], ".sops.yaml")
        plan = Plan(self.id, f"SOPS rule for {opts['path_regex']} in {opts['repo']}")
        body = "creation_rules:\n" + sops_rule(opts["path_regex"], fprs,
                                               "^(data|stringData)$" if opts["kubernetes"] else "")
        if os.path.exists(path):
            plan.warnings.append(".sops.yaml exists: the rule is added as a managed block; merge the "
                                 "creation_rules lists if needed.")
        plan.changes.append(ManagedBlockChange(path, "sops", body))
        plan.manual_steps += ["Encrypt: sops -e -i secrets/app.yaml   Edit: sops secrets/app.yaml (PIN/touch)",
                              "CI: give the pipeline its own key (KMS/age), never the card."]
        return plan


class PackageSigningUsage(Usage):
    """Sign RPM and Debian packages with the card key."""

    id = "package-signing"
    title_key = "usage.pkgsign.title"
    description_key = "usage.pkgsign.description"
    group = "devsecops"
    required_dependencies = ("gpg",)
    required_capabilities = ("openpgp",)

    def options(self, ctx: Optional[UsageContext] = None) -> List[OptionSpec]:
        return [OptionSpec("key", "str", "Signing key id / fingerprint", "", "", required=True),
                OptionSpec("formats", "multichoice", "Formats", "", ["rpm", "deb"], ("rpm", "deb"))]

    def build_plan(self, ctx: UsageContext, opts: Dict[str, Any]) -> Plan:
        plan = Plan(self.id, "package signing with " + opts["key"])
        if "rpm" in opts["formats"]:
            plan.changes.append(ManagedBlockChange(str(ctx.user.home / ".rpmmacros"), "rpm-signing",
                                                   f"%_signature gpg\n%_gpg_name {opts['key']}"))
            plan.manual_steps.append("RPM: rpm --addsign pkg.rpm ; verify: rpm -K pkg.rpm (import the public key "
                                     "with rpm --import first).")
        if "deb" in opts["formats"]:
            plan.changes.append(ManagedBlockChange(str(ctx.user.home / ".devscripts"), "deb-signing",
                                                   f'DEBSIGN_KEYID="{opts["key"]}"'))
            plan.manual_steps.append("Debian: debsign pkg.changes ; repositories: reprepro/aptly SignWith: "
                                     + opts["key"])
        plan.warnings.append("For automated pipelines use a network HSM or a signing service: a USB key "
                             "needs a human for every PIN/touch.")
        return plan


class CosignUsage(Usage):
    """Container image signing with a PIV key (sigstore cosign)."""

    id = "cosign"
    title_key = "usage.cosign.title"
    description_key = "usage.cosign.description"
    group = "devsecops"
    required_dependencies = ("cosign",)
    required_capabilities = ("piv",)

    def options(self, ctx: Optional[UsageContext] = None) -> List[OptionSpec]:
        return [OptionSpec("generate", "bool", "Generate the signing key on the device",
                           "cosign piv-tool generate-key (slot 9c; overwrites it).", True),
                OptionSpec("public_key", "path", "Public key output", "",
                           str(ctx.user.home / "cosign.pub") if ctx else "~/cosign.pub")]

    def build_plan(self, ctx: UsageContext, opts: Dict[str, Any]) -> Plan:
        plan = Plan(self.id, "cosign signing key in PIV")
        if opts["generate"]:
            plan.changes.append(CommandChange(["cosign", "piv-tool", "generate-key"], interactive=True,
                                              description="generate the key (management key, PIN)"))
        plan.changes.append(CommandChange(["cosign", "public-key", "--sk", "--outfile", opts["public_key"]],
                                          undo=["rm", "-f", opts["public_key"]], interactive=True,
                                          description="export the public key"))
        plan.manual_steps += ["Sign: cosign sign --sk registry.example/app@sha256:...",
                              f"Verify: cosign verify --key {opts['public_key']} registry.example/app@sha256:...",
                              "cosign must be built with PIV support (the 'pivkey' build tag) -- verify "
                              "with 'cosign piv-tool --help'."]
        return plan
