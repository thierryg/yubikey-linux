"""YubiHSM 2 provider: queries ``yubihsm-connector`` over its local HTTP status endpoint."""

from __future__ import annotations

import glob
import urllib.error
import urllib.request
from typing import Callable, Dict, Optional

from ...core.capability import Capability, CapabilityState
from ..model import ProviderReport, SecurityDevice
from .base import DeviceProvider

CONNECTOR_URL = "http://127.0.0.1:12345/connector/status"


def parse_status(text: str) -> Dict[str, str]:
    """Parse the connector status body (``key=value`` lines)."""
    out = {}
    for line in text.splitlines():
        k, sep, v = line.partition("=")
        if sep:
            out[k.strip()] = v.strip()
    return out


def _fetch(url: str) -> Optional[str]:
    try:
        with urllib.request.urlopen(url, timeout=2) as resp:  # noqa: S310 - fixed loopback URL
            return resp.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError, ValueError):
        return None


class YubiHsmProvider(DeviceProvider):
    """Reports whether the YubiHSM 2 is reachable through its connector."""

    name = "yubihsm"
    programs = ()

    def __init__(self, runner, fetch: Callable[[str], Optional[str]] = _fetch,
                 url: str = CONNECTOR_URL) -> None:
        super().__init__(runner)
        self.fetch = fetch
        self.url = url

    def applies_to(self, device: SecurityDevice) -> bool:
        return device.known_id == "yubihsm2"

    def probe(self, device: SecurityDevice) -> ProviderReport:
        rep = ProviderReport(self.name)
        body = self.fetch(self.url)
        if body is None:
            rep.capabilities.set(Capability("hsm_native", CapabilityState.UNAVAILABLE, self.name,
                                            "yubihsm-connector is not running on 127.0.0.1:12345"))
        else:
            st = parse_status(body)
            rep.properties["connector"] = st
            ok = st.get("status", "").upper() == "OK"
            rep.capabilities.set(Capability("hsm_native", CapabilityState.AVAILABLE if ok
                                            else CapabilityState.UNAVAILABLE, self.name,
                                            f"connector {st.get('version', '')}"))
        mod = glob.glob("/usr/lib*/**/yubihsm_pkcs11.so", recursive=True)
        rep.capabilities.set(Capability("pkcs11", CapabilityState.AVAILABLE if mod else CapabilityState.UNAVAILABLE,
                                        self.name, mod[0] if mod else "install yubihsm2-sdk (yubihsm_pkcs11.so)"))
        return rep
