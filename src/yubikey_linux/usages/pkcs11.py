"""PKCS#11 integration: p11-kit module registration and an OpenSSL 3 provider configuration."""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

from ..core.errors import ValidationError
from ..core.runner import CommandSpec
from ..core.transaction import FileContentChange, Plan
from .base import CheckResult, OptionSpec, Usage, UsageContext
from ..system.libpaths import MULTIARCH_LIB

MODULES = {
    "ykcs11": [f"{MULTIARCH_LIB}/libykcs11.so.2", "/usr/lib64/libykcs11.so.2", "/usr/lib/libykcs11.so"],
    "opensc": [f"{MULTIARCH_LIB}/opensc-pkcs11.so", "/usr/lib64/opensc-pkcs11.so",
               "/usr/lib/opensc-pkcs11.so"],
    "yubihsm": [f"{MULTIARCH_LIB}/pkcs11/yubihsm_pkcs11.so", "/usr/lib64/pkcs11/yubihsm_pkcs11.so",
                "/usr/lib/pkcs11/yubihsm_pkcs11.so"],
    "softhsm2": ["/usr/lib/softhsm/libsofthsm2.so", "/usr/lib64/pkcs11/libsofthsm2.so",
                 f"{MULTIARCH_LIB}/softhsm/libsofthsm2.so"],
}
PROVIDERS = [f"{MULTIARCH_LIB}/ossl-modules/pkcs11.so", "/usr/lib64/ossl-modules/pkcs11.so"]


def module_file(path: str) -> str:
    """p11-kit ``.module`` file content (pkcs11.conf(5))."""
    return f"# managed by yubikey-linux\nmodule: {path}\ncritical: no\n"


def openssl_conf(module: str, provider_so: str) -> str:
    """OpenSSL 3 configuration loading pkcs11-provider next to the default provider."""
    return "\n".join([
        "# managed by yubikey-linux -- use with: export OPENSSL_CONF=<this file>",
        "openssl_conf = openssl_init", "", "[openssl_init]", "providers = provider_sect", "",
        "[provider_sect]", "default = default_sect", "pkcs11 = pkcs11_sect", "",
        "[default_sect]", "activate = 1", "", "[pkcs11_sect]", f"module = {provider_so}",
        f"pkcs11-module-path = {module}", "activate = 1", ""])


class Pkcs11Usage(Usage):
    """Register a PKCS#11 module for every p11-kit aware application and for OpenSSL 3."""

    id = "pkcs11"
    title_key = "usage.pkcs11.title"
    description_key = "usage.pkcs11.description"
    group = "cryptography"
    required_dependencies = ("p11-kit",)
    required_capabilities = ()

    def options(self, ctx: Optional[UsageContext] = None) -> List[OptionSpec]:
        return [
            OptionSpec("module", "choice", "Module", "ykcs11 = YubiKey PIV; opensc = generic cards and "
                       "SmartCard-HSM/Nitrokey HSM; yubihsm = YubiHSM 2; softhsm2 = software lab token; "
                       "custom = path below.", "ykcs11", tuple(MODULES) + ("custom",)),
            OptionSpec("path", "path", "Module path", "", "", depends_on={"module": "custom"}, required=True),
            OptionSpec("openssl", "bool", "OpenSSL 3 provider configuration",
                       "Write ~/.config/yubikey-linux/openssl-pkcs11.cnf (needs pkcs11-provider).", False),
        ]

    @staticmethod
    def resolve(name: str, custom: str = "") -> str:
        """Absolute path of the selected module."""
        if name == "custom":
            return custom
        return next((p for p in MODULES[name] if os.path.exists(p)), MODULES[name][0])

    def validate(self, ctx: UsageContext, opts: Dict[str, Any]) -> None:
        path = self.resolve(opts["module"], opts.get("path", ""))
        if not os.path.exists(path):
            raise ValidationError(f"PKCS#11 module not found: {path}", hint="install the package providing it")

    def build_plan(self, ctx: UsageContext, opts: Dict[str, Any]) -> Plan:
        path = self.resolve(opts["module"], opts.get("path", ""))
        name = opts["module"] if opts["module"] != "custom" else os.path.basename(path).split(".")[0]
        plan = Plan(self.id, f"register PKCS#11 module {path}")
        target = ctx.user.home / ".config" / "pkcs11" / "modules" / f"yubikey-linux-{name}.module"
        plan.changes.append(FileContentChange(str(target), module_file(path), 0o644))
        if opts["openssl"]:
            prov = next((p for p in PROVIDERS if os.path.exists(p)), PROVIDERS[0])
            if not os.path.exists(prov):
                plan.warnings.append("pkcs11-provider is not installed (package pkcs11-provider)")
            cnf = ctx.user.home / ".config" / "yubikey-linux" / "openssl-pkcs11.cnf"
            plan.changes.append(FileContentChange(str(cnf), openssl_conf(path, prov), 0o644))
            plan.manual_steps.append(f"export OPENSSL_CONF={cnf}; openssl pkey -in 'pkcs11:object=...' -pubout")
        plan.manual_steps.append("Firefox/Thunderbird: Settings -> Security Devices -> Load "
                                 "(or rely on p11-kit-proxy).")
        return plan

    def tests(self, ctx: UsageContext, opts: Dict[str, Any]) -> List[CheckResult]:
        r = ctx.runner.run(CommandSpec(["p11-kit", "list-modules"], timeout=20))
        path = self.resolve(opts.get("module", "ykcs11"), opts.get("path", ""))
        return [CheckResult("p11-kit lists the module", r.ok and os.path.basename(path) in r.stdout
                            or "yubikey-linux" in r.stdout, path)]
