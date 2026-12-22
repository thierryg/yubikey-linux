"""PIV (NIST SP 800-73) key and X.509 certificate management through ``ykman piv``."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from ..core.errors import ValidationError
from ..core.transaction import CommandChange, Plan
from .base import CheckResult, OptionSpec, Usage, UsageContext

SLOTS = {"9a": "authentication (SSH, mTLS, smart-card login)", "9c": "digital signature",
         "9d": "key management (decryption)", "9e": "card authentication (no PIN)"}
ALGORITHMS = ("ECCP256", "ECCP384", "RSA2048", "RSA3072", "RSA4096", "ED25519", "X25519")
_DN_RX = re.compile(r"^(?:[A-Za-z]+=[^,=]+)(?:,\s*[A-Za-z]+=[^,=]+)*$")


def validate_subject(subject: str) -> str:
    """Accept ``CN=name`` / RFC 4514-like DNs (or a bare common name)."""
    s = subject.strip()
    if not s:
        raise ValidationError("subject is required")
    if "=" not in s:
        return f"CN={s}"
    if not _DN_RX.match(s):
        raise ValidationError(f"invalid distinguished name: {subject}")
    return s


class PivUsage(Usage):
    """Generate a PIV key and a self-signed certificate or a CSR."""

    id = "piv"
    title_key = "usage.piv.title"
    description_key = "usage.piv.description"
    group = "cryptography"
    required_dependencies = ("ykman", "pcscd")
    required_capabilities = ("piv",)

    def options(self, ctx: Optional[UsageContext] = None) -> List[OptionSpec]:
        home = str(ctx.user.home) if ctx else "~"
        return [
            OptionSpec("slot", "choice", "Slot", "; ".join(f"{k} = {v}" for k, v in SLOTS.items()),
                       "9a", tuple(SLOTS)),
            OptionSpec("algorithm", "choice", "Algorithm",
                       "RSA3072/4096 and ED25519/X25519 need firmware >= 5.7.", "ECCP256", ALGORITHMS),
            OptionSpec("subject", "str", "Certificate subject", "e.g. CN=alice,O=Example", "", required=True),
            OptionSpec("output", "choice", "Certificate", "self-signed (stored in the slot) or a CSR to send "
                       "to your CA.", "self-signed", ("self-signed", "csr")),
            OptionSpec("csr_path", "path", "CSR file", "", f"{home}/piv-request.csr",
                       depends_on={"output": "csr"}),
            OptionSpec("pin_policy", "choice", "PIN policy", "", "default",
                       ("default", "never", "once", "always"), advanced=True),
            OptionSpec("touch_policy", "choice", "Touch policy", "", "default",
                       ("default", "never", "always", "cached"), advanced=True),
            OptionSpec("valid_days", "int", "Validity (days)", "Self-signed certificates only.", 365,
                       advanced=True),
        ]

    def validate(self, ctx: UsageContext, opts: Dict[str, Any]) -> None:
        opts["subject"] = validate_subject(opts["subject"])
        if not 1 <= opts["valid_days"] <= 3650:
            raise ValidationError("valid_days must be between 1 and 3650")

    def build_plan(self, ctx: UsageContext, opts: Dict[str, Any]) -> Plan:
        slot = opts["slot"]
        pub = str(ctx.user.home / f".cache/yubikey-linux/piv-{slot}.pem")
        plan = Plan(self.id, f"PIV slot {slot}: {opts['algorithm']} key, {opts['output']} certificate")
        plan.changes.append(CommandChange(["mkdir", "-p", str(ctx.user.home / ".cache/yubikey-linux")],
                                          description="prepare work directory"))
        gen = ["ykman", "piv", "keys", "generate", "--algorithm", opts["algorithm"]]
        if opts["pin_policy"] != "default":
            gen += ["--pin-policy", opts["pin_policy"].upper()]
        if opts["touch_policy"] != "default":
            gen += ["--touch-policy", opts["touch_policy"].upper()]
        gen += [slot, pub]
        plan.changes.append(CommandChange(gen, interactive=True, timeout=300,
                                          description="generate the key on the device (management key)"))
        if opts["output"] == "self-signed":
            plan.changes.append(CommandChange(
                ["ykman", "piv", "certificates", "generate", "--subject", opts["subject"],
                 "--valid-days", str(opts["valid_days"]), slot, pub],
                undo=["ykman", "piv", "certificates", "delete", slot], interactive=True,
                description="create a self-signed certificate (PIN)"))
        else:
            plan.changes.append(CommandChange(
                ["ykman", "piv", "certificates", "request", "--subject", opts["subject"], slot, pub,
                 opts["csr_path"]], interactive=True, description="create the CSR (PIN)"))
            plan.manual_steps.append(f"Send {opts['csr_path']} to your CA, then import the certificate: "
                                     f"'ykman piv certificates import {slot} cert.pem'.")
        plan.warnings.append(f"Any key already in slot {slot} is replaced.")
        plan.manual_steps.append("Change the default PIN/PUK/management key: 'ykman piv access change-pin', "
                                 "'change-puk', 'change-management-key --generate --protect'.")
        return plan

    def tests(self, ctx: UsageContext, opts: Dict[str, Any]) -> List[CheckResult]:
        from ..core.runner import CommandSpec
        r = ctx.runner.run(CommandSpec(["ykman", "piv", "info"], timeout=20, input_text=""))
        slot = opts.get("slot", "9a").upper()
        ok = r.ok and re.search(rf"Slot\s+{slot}", r.stdout, re.IGNORECASE) is not None
        return [CheckResult(f"slot {slot} populated", ok, "ykman piv info")]
