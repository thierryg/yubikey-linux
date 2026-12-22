"""Static password in a YubiKey OTP slot (typed by the key, as a keyboard).

Useful for one long, random secret (e.g. the second half of a LUKS or
password-manager passphrase: type a memorised prefix, touch the key for the
rest). It is *not* a second factor -- anyone holding the key gets it -- and it
overwrites the chosen OTP slot.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..core.errors import ValidationError
from ..core.transaction import CommandChange, Plan
from .base import OptionSpec, Usage, UsageContext


class StaticPasswordUsage(Usage):
    """Program a generated static password in OTP slot 1 or 2."""

    id = "static-password"
    title_key = "usage.static.title"
    description_key = "usage.static.description"
    group = "authentication"
    required_dependencies = ("ykman",)
    required_capabilities = ("static_password",)

    def options(self, ctx: Optional[UsageContext] = None) -> List[OptionSpec]:
        return [
            OptionSpec("slot", "choice", "Slot", "1 = short touch, 2 = long touch.", "2", ("1", "2")),
            OptionSpec("length", "int", "Length", "Generated password length (max 38).", 38),
            OptionSpec("keyboard_layout", "choice", "Keyboard layout", "Layout the key emulates.", "US",
                       ("US", "UK", "DE", "FR", "IT", "BEPO", "NORMAN", "MODHEX"), advanced=True),
        ]

    def validate(self, ctx: UsageContext, opts: Dict[str, Any]) -> None:
        if not 1 <= opts["length"] <= 38:
            raise ValidationError("length must be between 1 and 38")

    def build_plan(self, ctx: UsageContext, opts: Dict[str, Any]) -> Plan:
        plan = Plan(self.id, f"generated static password ({opts['length']} chars) in slot {opts['slot']}")
        plan.changes.append(CommandChange(
            ["ykman", "otp", "static", "--generate", "--length", str(opts["length"]),
             "--keyboard-layout", opts["keyboard_layout"], opts["slot"]],
            undo=["ykman", "otp", "delete", "--force", opts["slot"]], interactive=True,
            description="program the slot (confirm in the terminal)"))
        plan.warnings.append(f"OTP slot {opts['slot']} is overwritten (Yubico OTP / challenge-response there is lost).")
        plan.manual_steps.append("Touch the key in a text field once to record the password in your vault.")
        return plan
