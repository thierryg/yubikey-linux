"""Built-in usage registry (order = order shown to the operator)."""

from __future__ import annotations

from .base import UsageRegistry
from .browser import BrowserUsage
from .devsecops import (AnsibleVaultUsage, CosignUsage, PackageSigningUsage, PasswordStoreUsage,
                        SopsUsage)
from .fido2 import Fido2Usage
from .git_signing import GitSigningUsage
from .hardening import (AuditRulesUsage, ChallengeResponseUsage, DeviceHardeningUsage, LockOnRemovalUsage,
                         SshCaUsage, SshdHardeningUsage, SudoHardeningUsage, SysctlHardeningUsage, UsbGuardUsage)
from .luks import LuksUsage
from .network import EapTlsUsage, OpenVpnUsage, WireGuardUsage
from .oath import OathUsage
from .openpgp import OpenPgpUsage
from .pam import PamUsage
from .piv import PivUsage
from .secureboot import SecureBootUsage
from .pkcs11 import Pkcs11Usage
from .ssh import SshUsage
from .static_password import StaticPasswordUsage


def default_usages() -> UsageRegistry:
    """Registry with every built-in usage."""
    return UsageRegistry([
        PamUsage(), SudoHardeningUsage(), LockOnRemovalUsage(), SshUsage(), SshdHardeningUsage(), SshCaUsage(),
        GitSigningUsage(), OpenPgpUsage(), Fido2Usage(), PivUsage(), OathUsage(), ChallengeResponseUsage(),
        StaticPasswordUsage(), Pkcs11Usage(), BrowserUsage(), SecureBootUsage(), LuksUsage(), EapTlsUsage(),
        OpenVpnUsage(), WireGuardUsage(), AnsibleVaultUsage(), PasswordStoreUsage(), SopsUsage(),
        PackageSigningUsage(), CosignUsage(), DeviceHardeningUsage(), SysctlHardeningUsage(), UsbGuardUsage(),
        AuditRulesUsage(),
    ])
