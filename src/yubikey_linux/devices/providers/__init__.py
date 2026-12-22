"""Device providers: pluggable probes that enrich a :class:`SecurityDevice`.

A provider wraps one external tool (Adapter pattern) and is registered in a
:class:`~yubikey_linux.devices.providers.base.ProviderRegistry`. Third-party
providers can be added through the ``yubikey_linux.providers`` entry-point
group without modifying the package.
"""

from .base import DeviceProvider, ProviderRegistry, default_registry  # noqa: F401

__all__ = ["DeviceProvider", "ProviderRegistry", "default_registry"]
