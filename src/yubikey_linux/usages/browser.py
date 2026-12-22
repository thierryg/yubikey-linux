"""Web browser integration (Firefox, Google Chrome / Chromium).

* **WebAuthn / FIDO2** works natively in both browsers as soon as udev grants
  the user access to the ``hidraw`` node: nothing to configure, the usage
  only checks it.
* **Client certificates (PIV / PKCS#11)**: the PKCS#11 module is registered in
  the NSS databases with ``modutil`` -- one database per Firefox profile
  (``~/.mozilla/firefox/<profile>``, also the Snap/Flatpak locations) and the
  shared ``~/.pki/nssdb`` used by Chrome and Chromium on Linux. Rollback runs
  ``modutil -delete``.

The browsers must be closed while ``modutil`` edits their databases.
"""

from __future__ import annotations

import glob
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..core.errors import ValidationError
from ..core.runner import CommandSpec
from ..core.transaction import CommandChange, Plan
from .base import CheckResult, OptionSpec, Usage, UsageContext
from .pkcs11 import MODULES, Pkcs11Usage

MODULE_NAME = "yubikey-linux"

FIREFOX_ROOTS = [".mozilla/firefox", "snap/firefox/common/.mozilla/firefox",
                 ".var/app/org.mozilla.firefox/.mozilla/firefox"]


def firefox_profiles(home: Path) -> List[str]:
    """Firefox profile directories holding an NSS SQL database (``cert9.db``)."""
    out: List[str] = []
    for root in FIREFOX_ROOTS:
        for db in sorted(glob.glob(str(home / root / "*" / "cert9.db"))):
            out.append(os.path.dirname(db))
    return out


def chrome_nssdb(home: Path) -> str:
    """Shared NSS database used by Chrome/Chromium on Linux."""
    return str(home / ".pki" / "nssdb")


def modutil_add(dbdir: str, module: str, name: str = MODULE_NAME) -> List[str]:
    """argv registering ``module`` in ``dbdir``."""
    return ["modutil", "-force", "-dbdir", f"sql:{dbdir}", "-add", name, "-libfile", module]


def modutil_delete(dbdir: str, name: str = MODULE_NAME) -> List[str]:
    """argv removing the module from ``dbdir``."""
    return ["modutil", "-force", "-dbdir", f"sql:{dbdir}", "-delete", name]


class BrowserUsage(Usage):
    """Use the device in Firefox and Chrome (client certificates, WebAuthn)."""

    id = "browser"
    title_key = "usage.browser.title"
    description_key = "usage.browser.description"
    group = "web"
    required_dependencies = ("modutil",)
    required_capabilities = ("piv", "pkcs11", "smartcard_hsm", "fido2", "fido_u2f")

    def options(self, ctx: Optional[UsageContext] = None) -> List[OptionSpec]:
        return [
            OptionSpec("browsers", "multichoice", "Browsers", "", ["firefox", "chrome"], ("firefox", "chrome")),
            OptionSpec("module", "choice", "PKCS#11 module", "ykcs11 for YubiKey PIV, opensc for other cards "
                       "and Nitrokey/SmartCard-HSM.", "ykcs11", tuple(MODULES) + ("custom",)),
            OptionSpec("path", "path", "Module path", "", "", depends_on={"module": "custom"}, required=True),
        ]

    def _targets(self, ctx: UsageContext, browsers: List[str]) -> List[str]:
        dbs: List[str] = []
        if "firefox" in browsers:
            dbs += firefox_profiles(ctx.user.home)
        if "chrome" in browsers:
            dbs.append(chrome_nssdb(ctx.user.home))
        return dbs

    def validate(self, ctx: UsageContext, opts: Dict[str, Any]) -> None:
        path = Pkcs11Usage.resolve(opts["module"], opts.get("path", ""))
        if not os.path.exists(path):
            raise ValidationError(f"PKCS#11 module not found: {path}")
        if not self._targets(ctx, opts["browsers"]):
            raise ValidationError("no Firefox profile found (start Firefox once) and Chrome not selected")

    def build_plan(self, ctx: UsageContext, opts: Dict[str, Any]) -> Plan:
        path = Pkcs11Usage.resolve(opts["module"], opts.get("path", ""))
        plan = Plan(self.id, f"load {os.path.basename(path)} in " + ", ".join(opts["browsers"]))
        for db in self._targets(ctx, opts["browsers"]):
            if db == chrome_nssdb(ctx.user.home) and not os.path.exists(os.path.join(db, "cert9.db")):
                plan.changes.append(CommandChange(["mkdir", "-p", db], description="create ~/.pki/nssdb"))
                plan.changes.append(CommandChange(["certutil", "-N", "-d", f"sql:{db}", "--empty-password"],
                                                  description="initialise the NSS database"))
            plan.changes.append(CommandChange(modutil_add(db, path), undo=modutil_delete(db),
                                              description=f"register the module in {db}"))
        plan.warnings.append("Close Firefox and Chrome before applying (NSS databases are locked).")
        plan.manual_steps += [
            "Firefox: Settings -> Privacy & Security -> Security Devices shows 'yubikey-linux'.",
            "Chrome: chrome://settings/certificates lists the device certificates (PIN asked on use).",
            "WebAuthn/passkeys need no configuration: register the key on each site.",
        ]
        return plan

    def is_configured(self, ctx: UsageContext) -> List[str]:
        if not ctx.runner.which("modutil"):
            return []
        out = []
        for db in self._targets(ctx, ["firefox", "chrome"]):
            if not os.path.exists(os.path.join(db, "pkcs11.txt")):
                continue
            try:
                if MODULE_NAME in open(os.path.join(db, "pkcs11.txt"), encoding="utf-8").read():
                    out.append(f"NSS module registered in {db}")
            except OSError:
                pass
        return out

    def tests(self, ctx: UsageContext, opts: Dict[str, Any]) -> List[CheckResult]:
        out = []
        for db in self._targets(ctx, opts.get("browsers") or ["firefox", "chrome"]):
            r = ctx.runner.run(CommandSpec(["modutil", "-dbdir", f"sql:{db}", "-list"], timeout=20, input_text="\n"))
            out.append(CheckResult(f"module listed in {db}", r.ok and MODULE_NAME in r.stdout))
        fido = ctx.devices_with(["fido2", "fido_u2f"])
        denied = [n for d in fido for n in (d.usb.hidraw if d.usb else ()) if not os.access(n, os.R_OK | os.W_OK)]
        out.append(CheckResult("WebAuthn: hidraw accessible", bool(fido) and not denied,
                               ", ".join(denied) or "ok"))
        return out
