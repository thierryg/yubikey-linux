"""UEFI Secure Boot signing key (MOK) protected by the PIV application.

Workflow:

1. generate an RSA-2048 key in PIV slot 9c (digital signature) -- the shim
   and UEFI firmware verify RSA-2048/SHA-256 signatures;
2. create a self-signed certificate with the code-signing extended key usage
   is not possible through ``ykman`` defaults, so a plain self-signed
   certificate is used (accepted by shim for MOK);
3. export it in **DER** (``MOK.der``), the format ``mokutil`` and the UEFI
   ``db`` expect;
4. ``mokutil --import MOK.der`` (asks a one-time password, confirmed in the
   MokManager screen at the next reboot);
5. sign EFI binaries / kernels with ``sbsign`` through the PKCS#11 engine and
   kernel modules with ``sign-file`` / ``kmodsign`` using a ``pkcs11:`` URI.

The private key never leaves the device: every signature needs the PIN.
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

from ..core.runner import CommandSpec
from ..core.transaction import CommandChange, Plan
from .base import CheckResult, OptionSpec, Usage, UsageContext

PKCS11_URI = "pkcs11:token=YubiKey%20PIV%20%23{serial};id=%02;type=private"


def sbsign_argv(cert_pem: str, efi: str, uri: str = "pkcs11:id=%02;type=private") -> List[str]:
    """``sbsign`` argv signing ``efi`` with the PIV key (OpenSSL pkcs11 engine)."""
    return ["sbsign", "--engine", "pkcs11", "--key", uri, "--cert", cert_pem,
            "--output", efi + ".signed", efi]


class SecureBootUsage(Usage):
    """Machine Owner Key for Secure Boot held in PIV slot 9c."""

    id = "secureboot"
    title_key = "usage.secureboot.title"
    description_key = "usage.secureboot.description"
    group = "platform"
    required_dependencies = ("ykman", "mokutil")
    required_capabilities = ("piv",)

    def options(self, ctx: Optional[UsageContext] = None) -> List[OptionSpec]:
        home = str(ctx.user.home) if ctx else "~"
        return [
            OptionSpec("subject", "str", "Certificate subject", "", "CN=Secure Boot MOK (yubikey-linux)"),
            OptionSpec("valid_days", "int", "Validity (days)", "", 3650, advanced=True),
            OptionSpec("out_dir", "path", "Output directory (MOK.der, MOK.pem)", "", f"{home}/secureboot"),
            OptionSpec("enroll", "bool", "Import into MOK now (mokutil)", "Confirm in MokManager at reboot.", True),
            OptionSpec("generate", "bool", "Generate a new key in slot 9c",
                       "No = reuse the certificate already in 9c.", True),
        ]

    def build_plan(self, ctx: UsageContext, opts: Dict[str, Any]) -> Plan:
        out = opts["out_dir"]
        pub, pem, der = (os.path.join(out, n) for n in ("MOK.pub.pem", "MOK.pem", "MOK.der"))
        plan = Plan(self.id, "Secure Boot signing key in PIV slot 9c, certificate exported as DER")
        plan.changes.append(CommandChange(["mkdir", "-p", out], description="output directory"))
        if opts["generate"]:
            plan.changes.append(CommandChange(["ykman", "piv", "keys", "generate", "--algorithm", "RSA2048",
                                               "--pin-policy", "ALWAYS", "9c", pub], interactive=True,
                                              description="generate RSA-2048 in slot 9c (management key)"))
            plan.changes.append(CommandChange(["ykman", "piv", "certificates", "generate", "--subject",
                                               opts["subject"], "--valid-days", str(opts["valid_days"]), "9c", pub],
                                              interactive=True, description="self-signed certificate (PIN)"))
            plan.warnings.append("Slot 9c is overwritten (any signature key there is lost).")
        plan.changes.append(CommandChange(["ykman", "piv", "certificates", "export", "--format", "PEM", "9c", pem],
                                          undo=["rm", "-f", pem], description="export the certificate (PEM)"))
        plan.changes.append(CommandChange(["ykman", "piv", "certificates", "export", "--format", "DER", "9c", der],
                                          undo=["rm", "-f", der], description="export the certificate (DER)"))
        if opts["enroll"]:
            plan.changes.append(CommandChange(["mokutil", "--import", der], undo=["mokutil", "--delete", der],
                                              interactive=True, requires_root=True,
                                              description="queue the MOK enrollment (one-time password)"))
            plan.manual_steps.append("Reboot: MokManager appears -> Enroll MOK -> Continue -> type the password.")
        plan.manual_steps += [
            "Sign an EFI binary or kernel: " + " ".join(sbsign_argv(pem, "/boot/vmlinuz-X")),
            "Sign a kernel module: /usr/src/linux-headers-$(uname -r)/scripts/sign-file sha256 "
            "'pkcs11:id=%02;type=private' " + pem + " module.ko  (PIN asked)",
            "Check: 'mokutil --list-enrolled' and 'mokutil --sb-state'.",
        ]
        return plan

    def tests(self, ctx: UsageContext, opts: Dict[str, Any]) -> List[CheckResult]:
        der = os.path.join(opts.get("out_dir", ""), "MOK.der")
        out = [CheckResult("MOK.der exported", os.path.exists(der), der)]
        r = ctx.runner.run(CommandSpec(["mokutil", "--sb-state"], timeout=10))
        out.append(CheckResult("Secure Boot state", r.ok, (r.stdout or r.stderr).strip()))
        if os.path.exists(der):
            r = ctx.runner.run(CommandSpec(["mokutil", "--test-key", der], timeout=10))
            out.append(CheckResult("key enrolled or pending", r.ok and "not enrolled" not in r.stdout.lower(),
                                   r.stdout.strip()))
        return out
