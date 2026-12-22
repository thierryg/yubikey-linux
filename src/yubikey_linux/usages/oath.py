"""OATH TOTP/HOTP accounts stored on the device (replaces a software authenticator).

Secrets are passed to ``ykman`` on standard input, never on the command line,
and are never logged or journaled. ``otpauth://`` URIs are parsed locally.
"""

from __future__ import annotations

import base64
import binascii
import re
import urllib.parse
from typing import Any, Dict, List, Optional

from ..core.errors import ValidationError
from ..core.runner import CommandSpec
from ..core.transaction import CommandChange, Plan
from .base import CheckResult, OptionSpec, Usage, UsageContext


def normalize_secret(secret: str) -> str:
    """Upper-case base32 without spaces/padding; validates the alphabet."""
    s = re.sub(r"[\s-]", "", secret or "").upper().rstrip("=")
    if not s:
        raise ValidationError("the secret is empty")
    try:
        base64.b32decode(s + "=" * (-len(s) % 8))
    except (binascii.Error, ValueError):
        raise ValidationError("the secret is not valid base32") from None
    return s


def parse_otpauth(uri: str) -> Dict[str, Any]:
    """Parse ``otpauth://totp/Issuer:account?secret=...&issuer=...&digits=6&period=30``."""
    u = urllib.parse.urlparse(uri.strip())
    if u.scheme != "otpauth" or u.netloc not in ("totp", "hotp"):
        raise ValidationError("not an otpauth:// URI")
    q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
    label = urllib.parse.unquote(u.path.lstrip("/"))
    issuer, _, account = label.partition(":") if ":" in label else ("", "", label)
    out = {"type": u.netloc.upper(), "account": account.strip(),
           "issuer": q.get("issuer", issuer).strip(), "secret": normalize_secret(q.get("secret", "")),
           "digits": int(q.get("digits", 6)), "period": int(q.get("period", 30)),
           "algorithm": q.get("algorithm", "SHA1").upper()}
    if out["digits"] not in (6, 7, 8):
        raise ValidationError("digits must be 6, 7 or 8")
    if out["algorithm"] not in ("SHA1", "SHA256", "SHA512"):
        raise ValidationError(f"unsupported algorithm {out['algorithm']}")
    return out


def add_argv(acc: Dict[str, Any], touch: bool) -> List[str]:
    """``ykman oath accounts add`` argv (secret omitted: read from stdin)."""
    argv = ["ykman", "oath", "accounts", "add", "--oath-type", acc["type"], "--digits", str(acc["digits"]),
            "--algorithm", acc["algorithm"]]
    if acc["type"] == "TOTP":
        argv += ["--period", str(acc["period"])]
    if acc.get("issuer"):
        argv += ["--issuer", acc["issuer"]]
    if touch:
        argv.append("--touch")
    argv.append(acc["account"])
    return argv


def account_name(acc: Dict[str, Any]) -> str:
    """Name used by ykman (``issuer:account``)."""
    return f"{acc['issuer']}:{acc['account']}" if acc.get("issuer") else acc["account"]


class OathUsage(Usage):
    """Store TOTP/HOTP secrets on the device."""

    id = "oath"
    title_key = "usage.oath.title"
    description_key = "usage.oath.description"
    group = "authentication"
    required_dependencies = ("ykman", "pcscd")
    required_capabilities = ("oath_totp", "oath_hotp")

    def options(self, ctx: Optional[UsageContext] = None) -> List[OptionSpec]:
        return [
            OptionSpec("uri", "secret", "otpauth:// URI", "From the QR code (preferred).", ""),
            OptionSpec("account", "str", "Account", "Used when no URI is given.", ""),
            OptionSpec("issuer", "str", "Issuer", "", ""),
            OptionSpec("secret", "secret", "Base32 secret", "", ""),
            OptionSpec("type", "choice", "Type", "", "TOTP", ("TOTP", "HOTP"), advanced=True),
            OptionSpec("digits", "int", "Digits", "", 6, advanced=True),
            OptionSpec("touch", "bool", "Require touch", "Code generated only after a touch.", False),
        ]

    def account(self, opts: Dict[str, Any]) -> Dict[str, Any]:
        """Account description from either the URI or the individual fields."""
        if opts.get("uri"):
            return parse_otpauth(opts["uri"])
        if not opts.get("account") or not opts.get("secret"):
            raise ValidationError("give an otpauth:// URI, or account + secret")
        return {"type": opts["type"], "account": opts["account"], "issuer": opts.get("issuer", ""),
                "secret": normalize_secret(opts["secret"]), "digits": opts["digits"], "period": 30,
                "algorithm": "SHA1"}

    def validate(self, ctx: UsageContext, opts: Dict[str, Any]) -> None:
        self.account(opts)

    def build_plan(self, ctx: UsageContext, opts: Dict[str, Any]) -> Plan:
        acc = self.account(opts)
        name = account_name(acc)
        plan = Plan(self.id, f"store the {acc['type']} account '{name}' on the device")
        plan.changes.append(CommandChange(add_argv(acc, opts["touch"]), input_text=acc["secret"] + "\n",
                                          secrets=[acc["secret"]], timeout=30,
                                          undo=["ykman", "oath", "accounts", "delete", "--force", name],
                                          description="add the OATH account"))
        plan.manual_steps.append("Codes: 'ykman oath accounts code' or the Yubico Authenticator app.")
        plan.warnings.append("Keep the original secret/QR code in a safe place to enroll a backup key.")
        return plan

    def is_configured(self, ctx: UsageContext) -> List[str]:
        if not ctx.runner.which("ykman") or not ctx.devices_with(["oath_totp"]):
            return []
        r = ctx.runner.run(CommandSpec(["ykman", "oath", "accounts", "list"], timeout=15, input_text=""))
        n = len([l for l in r.stdout.splitlines() if l.strip()]) if r.ok else 0
        return [f"{n} OATH account(s) on the device"] if n else []

    def tests(self, ctx: UsageContext, opts: Dict[str, Any]) -> List[CheckResult]:
        r = ctx.runner.run(CommandSpec(["ykman", "oath", "accounts", "list"], timeout=15, input_text=""))
        try:
            name = account_name(self.account(opts))
        except ValidationError:
            name = ""
        found = r.ok and (not name or any(name in l for l in r.stdout.splitlines()))
        return [CheckResult("account listed", found, name)]
