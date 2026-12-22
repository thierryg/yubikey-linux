"""yubikey-linux: detect, configure and operate hardware security devices on GNU/Linux.

The package is organised in layers (see ``docs/architecture``):

* :mod:`yubikey_linux.core` -- cross-cutting services (errors, command runner,
  events, settings, transactions, file helpers).
* :mod:`yubikey_linux.system` -- host integration (distribution, desktop,
  packages, dependencies, udev, services, autostart, privileges).
* :mod:`yubikey_linux.devices` -- USB/TPM/PC-SC discovery, identification and
  capability probing through pluggable providers.
* :mod:`yubikey_linux.usages` -- configurable usages (PAM, SSH, Git signing,
  OpenPGP, PIV, OATH, FIDO2, PKCS#11, LUKS) built on reversible transactions.
* :mod:`yubikey_linux.app` -- the facade used by every front end.
* Front ends: :mod:`~yubikey_linux.cli`, :mod:`~yubikey_linux.api`,
  :mod:`~yubikey_linux.gui`, :mod:`~yubikey_linux.tray`.
"""

__all__ = ["__version__", "APP_ID", "APP_NAME"]

__version__ = "1.0.0"
APP_ID = "yubikey-linux"
APP_NAME = "YubiKey-Linux Configurator"
