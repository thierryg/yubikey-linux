"""LUKS2 unlocking with a FIDO2 key (``systemd-cryptenroll``, systemd >= 248)."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from ..core.errors import ValidationError
from ..core.runner import CommandSpec
from ..core.transaction import CommandChange, Plan
from .base import CheckResult, OptionSpec, Usage, UsageContext


def systemd_version(text: str) -> int:
    """Parse ``systemctl --version`` -> major version (0 when unknown)."""
    m = re.search(r"systemd\s+(\d+)", text)
    return int(m.group(1)) if m else 0


class LuksUsage(Usage):
    """Enroll the key as an additional LUKS2 unlock method (the passphrase keeps working)."""

    id = "luks"
    title_key = "usage.luks.title"
    description_key = "usage.luks.description"
    group = "storage"
    required_dependencies = ("systemd-cryptenroll", "cryptsetup")
    required_capabilities = ("fido2",)

    def options(self, ctx: Optional[UsageContext] = None) -> List[OptionSpec]:
        return [
            OptionSpec("device", "path", "LUKS2 block device", "e.g. /dev/nvme0n1p3", "", required=True),
            OptionSpec("client_pin", "bool", "Require the FIDO2 PIN", "", True),
            OptionSpec("user_presence", "bool", "Require a touch", "", True),
            OptionSpec("user_verification", "bool", "Require user verification (Bio)", "", False, advanced=True),
        ]

    def validate(self, ctx: UsageContext, opts: Dict[str, Any]) -> None:
        if not re.fullmatch(r"/dev/[A-Za-z0-9/_.-]+", opts["device"]):
            raise ValidationError("device must be a /dev path")
        r = ctx.runner.run(CommandSpec(["systemctl", "--version"], timeout=10))
        if r.ok and systemd_version(r.stdout) < 248:
            raise ValidationError("systemd >= 248 is required for FIDO2 LUKS enrollment")
        r = ctx.runner.run(CommandSpec(["cryptsetup", "isLuks", "--type", "luks2", opts["device"]], timeout=10))
        if not r.ok:
            raise ValidationError(f"{opts['device']} is not a LUKS2 volume")

    def build_plan(self, ctx: UsageContext, opts: Dict[str, Any]) -> Plan:
        dev = opts["device"]
        yn = lambda b: "yes" if b else "no"  # noqa: E731
        plan = Plan(self.id, f"add a FIDO2 unlock slot to {dev}")
        plan.changes.append(CommandChange(
            ["systemd-cryptenroll", "--fido2-device=auto", f"--fido2-with-client-pin={yn(opts['client_pin'])}",
             f"--fido2-with-user-presence={yn(opts['user_presence'])}",
             f"--fido2-with-user-verification={yn(opts['user_verification'])}", dev],
            undo=["systemd-cryptenroll", "--wipe-slot=fido2", dev], interactive=True, requires_root=True,
            timeout=300, description="enroll (asks the current passphrase, PIN and touch)"))
        plan.warnings.append("Keep the passphrase (and a recovery key: 'systemd-cryptenroll "
                             "--recovery-key') -- never remove the last non-FIDO2 slot.")
        plan.manual_steps.append(f"Add 'fido2-device=auto' to the options of {dev} in /etc/crypttab.")
        if ctx.distro.family == "debian":
            plan.manual_steps.append("initramfs-tools does not handle FIDO2 tokens: use dracut or a systemd "
                                     "initrd for the root volume, then rebuild the initramfs.")
        else:
            plan.manual_steps.append("Rebuild the initramfs: 'dracut -f'.")
        return plan

    def tests(self, ctx: UsageContext, opts: Dict[str, Any]) -> List[CheckResult]:
        r = ctx.runner.run(CommandSpec(["cryptsetup", "luksDump", opts.get("device", "")], timeout=15))
        return [CheckResult("systemd-fido2 token present", r.ok and "systemd-fido2" in r.stdout,
                            "cryptsetup luksDump (root)")]
