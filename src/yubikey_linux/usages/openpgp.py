"""OpenPGP card provisioning (GnuPG).

Implements the workstation procedure used for corporate keys:

1. pre-check that the card holds no key (refused otherwise unless ``force``);
2. optionally fix the GnuPG / pcscd conflict in ``~/.gnupg/scdaemon.conf``
   (``disable-ccid``, optionally ``pcsc-shared`` to share the card with other
   agents such as age-plugin-yubikey);
3. scripted ``kdf-setup`` + ``key-attr`` (RSA-4096 / RSA-2048 / Curve25519)
   through ``gpg --command-fd 0 --pinentry-mode loopback`` with the admin PIN
   on standard input (never on the command line);
4. interactive on-card generation (``gpg --card-edit`` -> ``admin`` ->
   ``generate``) -- PIN prompts and identity questions stay in GnuPG's hands;
5. optional touch policy (YubiKey, ``ykman openpgp keys set-touch``);
6. export of the public key.

Default PINs are 123456 (user) and 12345678 (admin); the plan reminds the
operator to change them (``gpg --change-pin``) and to store them in a vault.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from ..core.errors import SafetyError, ValidationError
from ..core.runner import CommandSpec
from ..core.transaction import CaptureToFileChange, CommandChange, ManagedBlockChange, Plan
from ..devices.providers.gpgcard import GpgCardProvider, parse_card_status
from .base import CheckResult, OptionSpec, Usage, UsageContext

#: Expected ``keyattr`` rendering per algorithm choice (see gpgcard.parse_card_status).
EXPECTED_ATTRS = {"rsa4096": ["rsa4096"] * 3, "rsa2048": ["rsa2048"] * 3,
                  "curve25519": ["ed25519", "cv25519", "ed25519"]}


def card_edit_script(algorithm: str, admin_pin: str, kdf: bool) -> str:
    """Command-fd script for ``gpg --card-edit`` (kdf-setup + key-attr).

    The RSA sequence is the one validated by the internal procedure
    (``admin``, ``kdf-setup``, PIN, ``key-attr`` then per slot: type, size,
    PIN). For Curve25519 the per-slot answers are ``2`` (ECC) and ``1``
    (Curve 25519).
    """
    if algorithm not in EXPECTED_ATTRS:
        raise ValidationError(f"unsupported algorithm: {algorithm}")
    lines = ["admin"]
    if kdf:
        lines += ["kdf-setup", admin_pin]
    lines.append("key-attr")
    for _ in range(3):
        if algorithm.startswith("rsa"):
            lines += ["1", algorithm[3:], admin_pin]
        else:
            lines += ["2", "1", admin_pin]
    lines.append("quit")
    return "\n".join(lines) + "\n"


def scdaemon_body(mode: str) -> str:
    """Body of the scdaemon.conf managed block."""
    if mode == "disable-ccid":
        return "disable-ccid"
    if mode == "pcsc-shared":
        return "disable-ccid\npcsc-shared"
    raise ValidationError(f"invalid scdaemon mode: {mode}")


class OpenPgpUsage(Usage):
    """Provision the OpenPGP application of the card."""

    id = "openpgp"
    title_key = "usage.openpgp.title"
    description_key = "usage.openpgp.description"
    group = "cryptography"
    required_dependencies = ("gpg", "scdaemon")
    required_capabilities = ("openpgp",)

    def options(self, ctx: Optional[UsageContext] = None) -> List[OptionSpec]:
        home = str(ctx.user.home) if ctx else "~"
        return [
            OptionSpec("algorithm", "choice", "Key algorithm",
                       "rsa4096 = maximum compatibility (slow generation); curve25519 = fast, "
                       "needs firmware >= 5.2.3.", "rsa4096", ("rsa4096", "rsa2048", "curve25519")),
            OptionSpec("kdf", "bool", "Enable KDF-DO",
                       "PINs are hashed before being sent to the card (kdf-setup). Do it before "
                       "changing the PINs.", True),
            OptionSpec("admin_pin", "secret", "Current admin PIN", "Factory default: 12345678.", "",
                       required=True),
            OptionSpec("generate", "bool", "Generate the keys on the card",
                       "Interactive: GnuPG asks name, e-mail, expiry and the PINs.", True),
            OptionSpec("touch", "choice", "Touch policy (YubiKey)",
                       "Require a touch for each signature/decryption/authentication.", "off",
                       ("off", "on", "cached"), advanced=True),
            OptionSpec("scdaemon", "choice", "scdaemon access mode",
                       "none = GnuPG talks CCID directly (default); disable-ccid = go through pcscd; "
                       "pcsc-shared = share the card with other PC/SC clients.", "none",
                       ("none", "disable-ccid", "pcsc-shared"), advanced=True),
            OptionSpec("export_path", "path", "Public key export file", "", f"{home}/openpgp-public.asc"),
            OptionSpec("identity", "str", "E-mail of the key (for the export)", "", ""),
            OptionSpec("force", "bool", "Overwrite existing keys",
                       "The card already holds keys: regenerating destroys them.", False, advanced=True),
        ]

    def _card(self, ctx: UsageContext) -> Optional[Dict[str, object]]:
        if not ctx.runner.which("gpg"):
            return None
        r = ctx.runner.run(CommandSpec(["gpg", "--batch", "--card-status", "--with-colons"], timeout=20,
                                       input_text=""))
        return parse_card_status(r.stdout) if r.ok else None

    def validate(self, ctx: UsageContext, opts: Dict[str, Any]) -> None:
        pin = opts["admin_pin"]
        if not re.fullmatch(r"\S{8,127}", pin or ""):
            raise ValidationError("the admin PIN has 8 to 127 characters")

    def build_plan(self, ctx: UsageContext, opts: Dict[str, Any]) -> Plan:
        plan = Plan(self.id, f"OpenPGP card: {opts['algorithm']} keys"
                    + (" generated on the card" if opts["generate"] else ""))
        card = self._card(ctx)
        if card is None:
            plan.warnings.append("the card could not be read now; the plan assumes an empty card")
        elif GpgCardProvider.has_keys(card) and not opts["force"]:
            raise SafetyError("the card already holds keys (" + ", ".join(GpgCardProvider.has_keys(card)) + ")",
                              hint="check 'gpg --card-status'; set force=yes only to replace them")
        if opts["scdaemon"] != "none":
            conf = str(ctx.user.home / ".gnupg" / "scdaemon.conf")
            plan.changes.append(ManagedBlockChange(conf, "scdaemon", scdaemon_body(opts["scdaemon"]), mode=0o600))
            plan.changes.append(CommandChange(["gpgconf", "--kill", "scdaemon"], description="restart scdaemon"))
        plan.changes.append(CommandChange(
            ["gpg", "--batch", "--pinentry-mode", "loopback", "--command-fd", "0", "--status-fd", "2",
             "--card-edit"],
            input_text=card_edit_script(opts["algorithm"], opts["admin_pin"], opts["kdf"]),
            secrets=[opts["admin_pin"]], timeout=120,
            description="set KDF and key attributes"))
        if opts["generate"]:
            plan.changes.append(CommandChange(["gpg", "--card-edit"], interactive=True, timeout=1800,
                                              description="generate keys: type 'admin', 'generate', answer "
                                                          "'n' to the off-card backup, then 'quit'"))
            if opts["algorithm"] == "rsa4096":
                plan.warnings.append("RSA-4096 generation takes several minutes per key (card entropy).")
        if opts["touch"] != "off":
            for slot in ("sig", "dec", "aut"):
                plan.changes.append(CommandChange(["ykman", "openpgp", "keys", "set-touch", slot, opts["touch"]],
                                                  interactive=True, description=f"touch policy {slot}"))
        if opts.get("identity"):
            plan.changes.append(CaptureToFileChange(["gpg", "--armor", "--export", opts["identity"]],
                                                    opts["export_path"], description="export the public key"))
        plan.manual_steps += [
            "Change the PINs now: 'gpg --change-pin' (1 = PIN, 3 = admin PIN); store them in your vault.",
            "Next steps: 'git-signing' usage (gpg) and 'ssh' usage (gpg-agent).",
        ]
        return plan

    def is_configured(self, ctx: UsageContext) -> List[str]:
        card = self._card(ctx)
        if card and GpgCardProvider.has_keys(card):
            return [f"card {card.get('serial', '')}: keys in " + ", ".join(GpgCardProvider.has_keys(card))]
        return []

    def tests(self, ctx: UsageContext, opts: Dict[str, Any]) -> List[CheckResult]:
        card = self._card(ctx)
        if card is None:
            return [CheckResult("card readable", False, "gpg --card-status failed")]
        out = [CheckResult("card readable", True, f"serial {card.get('serial', '?')}")]
        want = EXPECTED_ATTRS.get(opts.get("algorithm", "rsa4096"), [])
        got = card.get("key_attributes", [])
        out.append(CheckResult("key attributes", list(got) == want, " ".join(got)))  # type: ignore[arg-type]
        out.append(CheckResult("keys present", bool(GpgCardProvider.has_keys(card)),
                               ", ".join(GpgCardProvider.has_keys(card))))
        return out
