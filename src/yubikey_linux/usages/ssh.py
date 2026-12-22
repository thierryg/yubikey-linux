"""SSH authentication to remote servers with a key held by the device.

Modes:

* ``fido`` -- OpenSSH FIDO key (``ed25519-sk`` / ``ecdsa-sk``, OpenSSH >= 8.2).
  ``resident`` stores the credential on the key (recoverable with
  ``ssh-keygen -K``); ``verify_required`` asks for the FIDO2 PIN at each use.
* ``gpg-agent`` -- the OpenPGP *authentication* subkey served by gpg-agent
  (``enable-ssh-support``), the usual setup for RSA-4096 card keys.
* ``pkcs11`` -- the PIV key in slot 9a through ``PKCS11Provider`` (ykcs11/OpenSC).

Optionally deploys the public key to a server (``ssh-copy-id``) and writes a
``Host`` block in ``~/.ssh/config``.
"""

from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional

from ..core.errors import ValidationError
from ..core.runner import CommandSpec
from ..core.transaction import CaptureToFileChange, CommandChange, ManagedBlockChange, Plan
from .base import CheckResult, OptionSpec, Usage, UsageContext
from ..system.libpaths import MULTIARCH_LIB

_SERVER_RX = re.compile(r"^(?:(?P<user>[A-Za-z0-9._-]+)@)?(?P<host>[A-Za-z0-9.:_-]+?)(?::(?P<port>\d{1,5}))?$")
_ALIAS_RX = re.compile(r"^[A-Za-z0-9._-]+$")
PKCS11_CANDIDATES = [f"{MULTIARCH_LIB}/libykcs11.so.2", "/usr/lib64/libykcs11.so.2",
                     "/usr/lib/libykcs11.so", f"{MULTIARCH_LIB}/opensc-pkcs11.so",
                     "/usr/lib64/opensc-pkcs11.so"]


def parse_server(spec: str) -> Dict[str, str]:
    """Parse ``[user@]host[:port]``.

    :raises ValidationError: on an invalid specification.
    """
    m = _SERVER_RX.match(spec.strip())
    if not m or not m.group("host"):
        raise ValidationError(f"invalid server '{spec}' (expected [user@]host[:port])")
    port = m.group("port") or ""
    if port and not 0 < int(port) < 65536:
        raise ValidationError(f"invalid port in '{spec}'")
    return {"user": m.group("user") or "", "host": m.group("host"), "port": port}


def host_block(alias: str, host: str, user: str = "", port: str = "", identity: str = "",
               pkcs11: str = "", identities_only: bool = True) -> str:
    """Body of the ``Host`` block written to ``~/.ssh/config``."""
    lines = [f"Host {alias}", f"    HostName {host}"]
    if user:
        lines.append(f"    User {user}")
    if port:
        lines.append(f"    Port {port}")
    if identity:
        lines.append(f"    IdentityFile {identity}")
    if pkcs11:
        lines.append(f"    PKCS11Provider {pkcs11}")
    if identities_only and (identity or pkcs11):
        lines.append("    IdentitiesOnly yes")
    lines.append("    PubkeyAuthentication yes")
    lines.append("    ForwardAgent no")
    return "\n".join(lines)


def keygen_argv(key_type: str, path: str, label: str, resident: bool, verify_required: bool,
                comment: str) -> List[str]:
    """``ssh-keygen`` argv creating a FIDO key."""
    argv = ["ssh-keygen", "-t", key_type, "-f", path, "-C", comment, "-N", ""]
    if resident:
        argv += ["-O", "resident", "-O", f"application=ssh:{label}"]
    if verify_required:
        argv += ["-O", "verify-required"]
    return argv


def gpg_agent_env_block() -> str:
    """Shell snippet routing SSH through gpg-agent (bash/zsh)."""
    return "\n".join([
        'export GPG_TTY="$(tty)"',
        'export SSH_AUTH_SOCK="$(gpgconf --list-dirs agent-ssh-socket)"',
        "gpgconf --launch gpg-agent",
    ])


class SshUsage(Usage):
    """SSH keys on the hardware device."""

    id = "ssh"
    title_key = "usage.ssh.title"
    description_key = "usage.ssh.description"
    group = "remote-access"
    required_dependencies = ("ssh-keygen",)
    required_capabilities = ("fido2", "openpgp", "piv")

    def options(self, ctx: Optional[UsageContext] = None) -> List[OptionSpec]:
        home = str(ctx.user.home) if ctx else "~"
        return [
            OptionSpec("mode", "choice", "Key type",
                       "fido = OpenSSH FIDO key (recommended); gpg-agent = OpenPGP authentication key; "
                       "pkcs11 = PIV slot 9a.", "fido", ("fido", "gpg-agent", "pkcs11")),
            OptionSpec("server", "str", "Server", "[user@]host[:port] -- leave empty to only create the key.", ""),
            OptionSpec("alias", "str", "Host alias", "Short name used as 'ssh ALIAS'.", ""),
            OptionSpec("deploy", "bool", "Copy the public key to the server",
                       "Runs ssh-copy-id (asks the server password once).", True),
            OptionSpec("key_type", "choice", "Algorithm", "ed25519-sk needs firmware >= 5.2.3.",
                       "ed25519-sk", ("ed25519-sk", "ecdsa-sk"), depends_on={"mode": "fido"}),
            OptionSpec("label", "str", "Credential label", "application=ssh:LABEL", "yubikey-linux",
                       depends_on={"mode": "fido"}, advanced=True),
            OptionSpec("resident", "bool", "Resident (discoverable) key",
                       "Store the handle on the key; recover it on any PC with 'ssh-keygen -K'.", True,
                       depends_on={"mode": "fido"}),
            OptionSpec("verify_required", "bool", "Require the FIDO2 PIN",
                       "verify-required: PIN + touch for each login.", True, depends_on={"mode": "fido"}),
            OptionSpec("key_path", "path", "Private key handle file", "",
                       f"{home}/.ssh/id_ed25519_sk_yubikey", depends_on={"mode": "fido"}, advanced=True),
            OptionSpec("gpg_key", "str", "OpenPGP key (e-mail or id)", "", "", depends_on={"mode": "gpg-agent"}),
            OptionSpec("pkcs11_module", "path", "PKCS#11 module", "",
                       next((p for p in PKCS11_CANDIDATES if os.path.exists(p)), PKCS11_CANDIDATES[0]),
                       depends_on={"mode": "pkcs11"}, advanced=True),
            OptionSpec("shell_rc", "path", "Shell start-up file", "",
                       f"{home}/.zshrc" if ctx and ctx.user.shell.endswith("zsh") else f"{home}/.bashrc",
                       depends_on={"mode": "gpg-agent"}, advanced=True),
        ]

    def validate(self, ctx: UsageContext, opts: Dict[str, Any]) -> None:
        if opts.get("server"):
            parse_server(opts["server"])
        if opts.get("alias") and not _ALIAS_RX.match(opts["alias"]):
            raise ValidationError("alias may only contain letters, digits, '.', '_' and '-'")
        if opts["mode"] == "fido" and opts["resident"] and not re.fullmatch(r"[A-Za-z0-9._-]+", opts["label"]):
            raise ValidationError("label may only contain letters, digits, '.', '_' and '-'")
        if opts["mode"] == "gpg-agent" and not opts.get("gpg_key"):
            raise ValidationError("gpg_key is required in gpg-agent mode")

    def build_plan(self, ctx: UsageContext, opts: Dict[str, Any]) -> Plan:
        mode = opts["mode"]
        ssh_dir = ctx.user.home / ".ssh"
        plan = Plan(self.id, f"SSH key on the device ({mode})"
                    + (f" for {opts['server']}" if opts.get("server") else ""))
        pub, identity, pkcs11 = "", "", ""
        if mode == "fido":
            path = opts["key_path"]
            if os.path.exists(path):
                plan.warnings.append(f"{path} exists: it is reused, no new credential is created.")
            else:
                plan.changes.append(CommandChange(
                    keygen_argv(opts["key_type"], path, opts["label"], opts["resident"],
                                opts["verify_required"], f"{ctx.user.name}@{ctx.hostname} yubikey"),
                    undo=["rm", "-f", path, path + ".pub"], interactive=True, timeout=120,
                    description="create the FIDO SSH key (PIN + touch)"))
                if opts["resident"]:
                    plan.manual_steps.append("Rollback cannot erase the resident credential from the key: "
                                             "'ykman fido credentials delete' if needed.")
            pub, identity = path + ".pub", path
        elif mode == "gpg-agent":
            conf = str(ctx.user.home / ".gnupg" / "gpg-agent.conf")
            plan.changes.append(ManagedBlockChange(conf, "ssh-support", "enable-ssh-support", mode=0o600))
            plan.changes.append(ManagedBlockChange(opts["shell_rc"], "gpg-agent-ssh", gpg_agent_env_block()))
            plan.changes.append(CommandChange(["gpgconf", "--kill", "gpg-agent"],
                                              description="restart gpg-agent"))
            pub = str(ssh_dir / "yubikey_gpg.pub")
            plan.changes.append(CaptureToFileChange(["gpg", "--export-ssh-key", opts["gpg_key"]], pub,
                                                    description="export the SSH public key"))
            plan.manual_steps.append("Open a new terminal (or 'source' the shell file) so SSH_AUTH_SOCK "
                                     "points to gpg-agent; do not set IdentityFile for these hosts.")
        else:
            pkcs11 = opts["pkcs11_module"]
            if not os.path.exists(pkcs11):
                raise ValidationError(f"PKCS#11 module not found: {pkcs11}", hint="install ykcs11 or opensc")
            pub = str(ssh_dir / "yubikey_piv.pub")
            plan.changes.append(CaptureToFileChange(["ssh-keygen", "-D", pkcs11], pub,
                                                    description="export the PIV public key"))
        if opts.get("server"):
            srv = parse_server(opts["server"])
            alias = opts.get("alias") or srv["host"].split(".")[0]
            plan.changes.append(ManagedBlockChange(str(ssh_dir / "config"), f"ssh-{alias}",
                                                   host_block(alias, srv["host"], srv["user"], srv["port"],
                                                              identity, pkcs11), mode=0o600))
            if opts["deploy"]:
                argv = ["ssh-copy-id", "-f", "-i", pub]
                if srv["port"]:
                    argv += ["-p", srv["port"]]
                argv.append(f"{srv['user']}@{srv['host']}" if srv["user"] else srv["host"])
                plan.changes.append(CommandChange(argv, interactive=True, timeout=180,
                                                  description="install the public key on the server"))
                plan.manual_steps.append("Rollback does not remove the key from the server's "
                                         "~/.ssh/authorized_keys: delete that line by hand if needed.")
            plan.manual_steps.append(f"Test: 'ssh {alias}' (touch the key when it blinks).")
        plan.manual_steps.append("Enroll a backup key the same way and deploy both public keys.")
        return plan

    def is_configured(self, ctx: UsageContext) -> List[str]:
        cfg = ctx.user.home / ".ssh" / "config"
        try:
            text = cfg.read_text(encoding="utf-8")
        except OSError:
            return []
        return [f"~/.ssh/config: {h}" for h in re.findall(r"BEGIN yubikey-linux:ssh-(\S+)", text)]

    def tests(self, ctx: UsageContext, opts: Dict[str, Any]) -> List[CheckResult]:
        out = []
        if opts.get("mode") == "fido":
            p = opts.get("key_path", "")
            out.append(CheckResult("key handle present", os.path.exists(p), p))
        if opts.get("server"):
            alias = opts.get("alias") or parse_server(opts["server"])["host"].split(".")[0]
            r = ctx.runner.run(CommandSpec(["ssh", "-G", alias], timeout=10))
            out.append(CheckResult(f"ssh -G {alias}", r.ok and "hostname" in r.stdout, ""))
            out.append(CheckResult(f"connect: ssh {alias} true", True, "interactive (touch)", skipped=True))
        return out
