"""Shared helpers for the usage / CLI / API / GUI unit tests.

Nothing here touches the host: contexts are built by hand, the user's home
lives in ``tmp_path`` and commands go through scripted or dry-run runners.
Import with::

    import os, sys
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from helpers_usages import ...
"""

from __future__ import annotations

import io
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence

import pytest

from yubikey_linux import i18n
from yubikey_linux.core.capability import Capability, CapabilitySet, CapabilityState
from yubikey_linux.core.runner import CommandResult, DryRunRunner, ScriptedRunner
from yubikey_linux.core.settings import Settings
from yubikey_linux.core.transaction import Journal
from yubikey_linux.devices.model import ProviderReport, SecurityDevice, UsbDevice
from yubikey_linux.system.dependencies import Dependency, DependencyReport, DependencyStatus
from yubikey_linux.system.distro import DistroInfo
from yubikey_linux.usages.base import UsageContext, UserInfo

#: A user name that cannot exist on the host (so pwd lookups fall back to ctx.user).
TEST_USER = "ykl-unit-tester-zz"

DISTROS = {
    "debian": DistroInfo("debian", "Debian GNU/Linux", "12", [], "Debian GNU/Linux 12", "debian"),
    "ubuntu": DistroInfo("ubuntu", "Ubuntu", "24.04", ["debian"], "Ubuntu 24.04", "debian"),
    "fedora": DistroInfo("fedora", "Fedora Linux", "40", [], "Fedora Linux 40", "fedora"),
    "rhel": DistroInfo("rocky", "Rocky Linux", "9.4", ["rhel", "centos", "fedora"], "Rocky Linux 9.4", "rhel"),
    "gentoo": DistroInfo("gentoo", "Gentoo", "", [], "Gentoo Linux", "gentoo"),
    "unknown": DistroInfo("plan9", "Plan 9", "", [], "Plan 9", "unknown"),
}

DEBIAN_SUDO = """#%PAM-1.0

# Set up user limits from /etc/security/limits.conf.
session    required   pam_limits.so

session    required   pam_env.so readenv=1 user_readenv=0
@include common-auth
@include common-account
@include common-session-noninteractive
"""

FEDORA_SUDO = """#%PAM-1.0
auth       include      system-auth
account    include      system-auth
password   include      system-auth
session    optional     pam_keyinit.so revoke
session    required     pam_limits.so
session    include      system-auth
"""

FEDORA_GDM = """auth     [success=done ignore=ignore default=bad] pam_selinux_permit.so
auth        substack      password-auth
auth        optional      pam_gnome_keyring.so
auth        include       postlogin
account     required      pam_nologin.so
session     include       postlogin
"""

#: A syntactically valid WireGuard public key (44 base64 characters, ends with '=').
WG_PUB = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="

FPR40 = "0123456789ABCDEF0123456789ABCDEF01234567"


def distro(family: str = "debian") -> DistroInfo:
    """A fake distribution of ``family``."""
    return DISTROS[family]


def deps(*present: str, missing: Sequence[str] = ()) -> DependencyReport:
    """Dependency report where ``present`` ids are installed and ``missing`` ones are not."""
    statuses = []
    for dep_id in present:
        statuses.append(DependencyStatus(Dependency(dep_id, "binary", (dep_id,), dep_id, {}), True,
                                         f"/usr/bin/{dep_id}"))
    for dep_id in missing:
        statuses.append(DependencyStatus(Dependency(dep_id, "binary", (dep_id,), dep_id, {}), False))
    return DependencyReport(statuses)


def device(caps: Iterable[str] = ("fido2", "fido_u2f"), *, vid: str = "1050", pid: str = "0407",
           model: str = "YubiKey 5 NFC", vendor: str = "Yubico", category: str = "security_key",
           serial: str = "12345678", hidraw: Sequence[str] = ("/dev/hidraw0",),
           unavailable: Iterable[str] = (), reports: Optional[List[ProviderReport]] = None,
           usb: bool = True) -> SecurityDevice:
    """A fake plugged security device."""
    cs = CapabilitySet.from_names(caps, CapabilityState.AVAILABLE)
    for c in unavailable:
        cs.set(Capability(c, CapabilityState.UNAVAILABLE, "test", "disabled"))
    u = UsbDevice("1-2", 1, 7, vid, pid, vendor, model, serial, "5.43", "12", 0, (), tuple(hidraw)) if usb else None
    return SecurityDevice(f"usb:{vid}:{pid}:{serial}", vendor, model, category, "usb" if usb else "tpm",
                          usb=u, firmware="5.4.3", serial=serial, capabilities=cs, reports=list(reports or []))


def user(tmp_path: Path, name: str = TEST_USER, shell: str = "/bin/bash") -> UserInfo:
    """Operator whose home is ``tmp_path/home``."""
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    return UserInfo(name, home, 4242, 4242, shell)


def ctx(tmp_path: Path, runner=None, family: str = "debian", present: Sequence[str] = (),
        missing: Sequence[str] = (), devices: Sequence[SecurityDevice] = (),
        exists: Optional[Callable[[str], bool]] = None, settings: Optional[Settings] = None,
        journal: Optional[Journal] = None, shell: str = "/bin/bash", name: str = TEST_USER) -> UsageContext:
    """Build a :class:`UsageContext` that never consults the host."""
    s = settings or Settings(pam_authfile=str(tmp_path / "etc-yubico" / "u2f_keys"))
    return UsageContext(runner=runner if runner is not None else ScriptedRunner(), distro=distro(family),
                        deps=deps(*present, missing=missing), devices=list(devices), settings=s,
                        user=user(tmp_path, name, shell), journal=journal, hostname="testhost",
                        exists=exists or (lambda p: False))


def result(stdout: str = "", rc: int = 0, stderr: str = "") -> CommandResult:
    """Shorthand for a scripted :class:`CommandResult`."""
    return CommandResult((), rc, stdout, stderr)


def gpg_runner(*, keys_on_card: bool = False, card_ok: bool = True) -> ScriptedRunner:
    """Runner answering ``gpg --card-status`` like an empty (or populated) card."""
    fpr = "fpr:" + ("AAAA" * 10 if keys_on_card else "") + ":" + ("BBBB" * 10 if keys_on_card else "") + "::\n"
    status = ("Reader:Yubico YubiKey:AID:D2760001240103040006123456780000:openpgp-card\n"
              "version:0304\nvendor:0006:Yubico\nserial:12345678\n"
              "keyattr:1:1:2048:\nkeyattr:2:1:2048:\nkeyattr:3:1:2048:\n" + fpr)
    r = ScriptedRunner()
    r.add(["gpg", "--batch", "--card-status"], status if card_ok else "", 0 if card_ok else 2)
    return r


class FakeArgs:
    """Minimal argparse.Namespace replacement."""

    def __init__(self, **kw) -> None:
        self.json = False
        self.dry_run = False
        self.lang = None
        self.yes = False
        self.command = None
        self.__dict__.update(kw)


def stream() -> io.StringIO:
    """A non-TTY text stream."""
    return io.StringIO()


class FakeApp:
    """Stand-in for :class:`yubikey_linux.app.Application` (no host access).

    Plans come from the real usages with a context built by :func:`ctx`;
    ``apply`` records the plan; devices/audit/health return canned objects.
    """

    def __init__(self, tmp_path: Path, usages=None, devices: Sequence[SecurityDevice] = (), dry_run: bool = False,
                 present: Sequence[str] = (), audit_report=None, health_report=None) -> None:
        from yubikey_linux.core.settings import Settings as _S
        from yubikey_linux.usages.registry import default_usages
        self.tmp_path = tmp_path
        self.translator = i18n.get_translator()
        self.dry_run = dry_run
        self.runner = DryRunRunner()
        self.usages = usages or default_usages()
        self._devices = list(devices)
        self._present = list(present)
        self.settings = _S()
        self.saved = 0
        self.journal = Journal(tmp_path / "journal.json")
        self.applied: List = []
        self.audit_report = audit_report
        self.health_report = health_report
        self.distro = distro("debian")
        self.reverted: List = []

    def version(self):
        return {"name": "yubikey-linux", "version": "1.0.0"}

    def context(self, devices=None, user=None):
        return ctx(self.tmp_path, runner=ScriptedRunner(), present=self._present,
                   devices=self._devices if devices is None else devices, journal=self.journal)

    def usage(self, usage_id):
        return self.usages.get(usage_id)

    def plan(self, usage_id, options, ctx_=None):
        return self.usage(usage_id).plan(ctx_ or self.context(), options)

    def apply(self, plan):
        self.applied.append(plan)
        return "dry-run" if self.dry_run else "tx0001"

    def test(self, usage_id, options, ctx_=None):
        u = self.usage(usage_id)
        c = ctx_ or self.context()
        return u.tests(c, u.parse_options(c, options))

    def revert(self, usage_id=None, tx_id=None):
        self.reverted.append(usage_id)
        return {"tx0001": []} if usage_id != "broken" else {"tx0002": ["block /x: boom"]}

    def devices(self, probe=True, include_all=False, refresh=False):
        return list(self._devices)

    def device(self, device_id):
        return next((d for d in self._devices if d.id == device_id or d.serial == device_id), None)

    def audit(self, domains=None, devices=None, user=None):
        self.audit_domains = domains
        return self.audit_report

    def health(self):
        return self.health_report

    def save_settings(self):
        self.saved += 1


@pytest.fixture(autouse=True)
def english_translator():
    """Force English messages and restore the process-wide translator afterwards."""
    old = i18n._default
    i18n.set_translator(i18n.Translator("en"))
    yield i18n.get_translator()
    i18n._default = old


__all__ = ["TEST_USER", "DEBIAN_SUDO", "FEDORA_SUDO", "FEDORA_GDM", "WG_PUB", "FPR40", "distro", "deps", "device",
           "user", "ctx", "result", "gpg_runner", "FakeArgs", "FakeApp", "stream", "english_translator", "DryRunRunner",
           "ScriptedRunner", "Journal"]
