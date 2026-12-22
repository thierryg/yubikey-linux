"""FIDO2 authenticator management: PIN and information."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..core.transaction import CommandChange, Plan
from .base import CheckResult, OptionSpec, Usage, UsageContext


class Fido2Usage(Usage):
    """Set or change the FIDO2 PIN (required for passkeys, verify-required SSH, pinverification PAM)."""

    id = "fido2"
    title_key = "usage.fido2.title"
    description_key = "usage.fido2.description"
    group = "authentication"
    required_dependencies = ("fido2-token",)
    required_capabilities = ("fido2",)

    def _pin_state(self, ctx: UsageContext) -> str:
        for d in ctx.devices:
            for r in d.reports:
                fido = r.properties.get("fido")
                if fido:
                    return str(fido.get("pin", "unknown"))
        return "unknown"

    def _node(self, ctx: UsageContext) -> str:
        for d in ctx.devices_with(["fido2"]):
            for r in d.reports:
                if r.properties.get("fido", {}).get("device"):
                    return r.properties["fido"]["device"]
            if d.usb and d.usb.hidraw:
                return d.usb.hidraw[0]
        return ""

    def options(self, ctx: Optional[UsageContext] = None) -> List[OptionSpec]:
        return [OptionSpec("action", "choice", "Action", "set = first PIN; change = replace the PIN.",
                           "set" if ctx is None or self._pin_state(ctx) != "set" else "change", ("set", "change")),
                OptionSpec("device", "str", "hidraw node", "", self._node(ctx) if ctx else "", advanced=True)]

    def build_plan(self, ctx: UsageContext, opts: Dict[str, Any]) -> Plan:
        dev = opts.get("device") or self._node(ctx)
        plan = Plan(self.id, f"{opts['action']} the FIDO2 PIN")
        flag = "-S" if opts["action"] == "set" else "-C"
        plan.changes.append(CommandChange(["fido2-token", flag, dev], interactive=True,
                                          description="FIDO2 PIN (typed in the terminal)"))
        plan.warnings.append("8 wrong PINs in a row block FIDO2 until a reset, which deletes every credential.")
        return plan

    def is_configured(self, ctx: UsageContext) -> List[str]:
        return ["FIDO2 PIN is set"] if self._pin_state(ctx) == "set" else []

    def tests(self, ctx: UsageContext, opts: Dict[str, Any]) -> List[CheckResult]:
        st = self._pin_state(ctx)
        return [CheckResult("FIDO2 PIN set", st == "set", st)]
