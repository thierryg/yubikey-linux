"""Network access with the device: 802.1X EAP-TLS (NetworkManager), OpenVPN (PKCS#11) and
WireGuard (private key encrypted to the OpenPGP card, since WireGuard has no token support)."""

from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional

from ..core.errors import CommandError, ValidationError
from ..core.runner import CommandRunner, CommandSpec
from ..core.transaction import Change, CommandChange, FileContentChange, ManagedBlockChange, Plan
from .base import OptionSpec, Usage, UsageContext
from ..system.libpaths import MULTIARCH_LIB

DEFAULT_URI = "pkcs11:token=YubiKey%20PIV;id=%01"


def nmcli_eap_tls(name: str, kind: str, ssid: str, identity: str, ca_cert: str, uri: str,
                  ifname: str = "") -> List[str]:
    """``nmcli connection add`` argv for EAP-TLS with a PKCS#11 client key."""
    argv = ["nmcli", "connection", "add", "type", kind, "con-name", name]
    argv += ["ifname", ifname or "*"]
    if kind == "wifi":
        argv += ["ssid", ssid, "wifi-sec.key-mgmt", "wpa-eap"]
    argv += ["802-1x.eap", "tls", "802-1x.identity", identity, "802-1x.ca-cert", ca_cert,
             "802-1x.client-cert", uri, "802-1x.private-key", uri, "802-1x.private-key-password-flags", "2"]
    return argv


def openvpn_block(module: str, pkcs11_id: str) -> str:
    """OpenVPN directives selecting the token key."""
    return f"pkcs11-providers {module}\npkcs11-id '{pkcs11_id}'\npkcs11-pin-cache 300"


class EapTlsUsage(Usage):
    """Wi-Fi or wired 802.1X with the certificate in PIV slot 9a."""

    id = "eap-tls"
    title_key = "usage.eaptls.title"
    description_key = "usage.eaptls.description"
    group = "network"
    required_dependencies = ("nmcli",)
    required_capabilities = ("piv", "pkcs11")

    def options(self, ctx: Optional[UsageContext] = None) -> List[OptionSpec]:
        return [
            OptionSpec("kind", "choice", "Medium", "", "wifi", ("wifi", "ethernet")),
            OptionSpec("name", "str", "Connection name", "", "corporate-8021x"),
            OptionSpec("ssid", "str", "SSID", "", "", depends_on={"kind": "wifi"}, required=True),
            OptionSpec("identity", "str", "EAP identity", "Usually the certificate CN or e-mail.", "", required=True),
            OptionSpec("ca_cert", "path", "RADIUS server CA certificate", "", "", required=True),
            OptionSpec("uri", "str", "PKCS#11 URI of the key", "See 'p11tool --list-all'.", DEFAULT_URI, advanced=True),
        ]

    def validate(self, ctx: UsageContext, opts: Dict[str, Any]) -> None:
        if not os.path.isfile(opts["ca_cert"]):
            raise ValidationError(f"CA certificate not found: {opts['ca_cert']}")
        if not opts["uri"].startswith("pkcs11:"):
            raise ValidationError("the key must be a pkcs11: URI")

    def build_plan(self, ctx: UsageContext, opts: Dict[str, Any]) -> Plan:
        plan = Plan(self.id, f"802.1X EAP-TLS connection '{opts['name']}'")
        plan.changes.append(CommandChange(nmcli_eap_tls(opts["name"], opts["kind"], opts.get("ssid", ""),
                                                        opts["identity"], opts["ca_cert"], opts["uri"]),
                                          undo=["nmcli", "connection", "delete", opts["name"]],
                                          description="create the NetworkManager profile"))
        plan.manual_steps.append(f"Connect: 'nmcli connection up {opts['name']} --ask' (PIN asked).")
        return plan


class OpenVpnUsage(Usage):
    """OpenVPN client authentication with the token key."""

    id = "openvpn"
    title_key = "usage.openvpn.title"
    description_key = "usage.openvpn.description"
    group = "network"
    required_dependencies = ("openvpn",)
    required_capabilities = ("piv", "pkcs11", "smartcard_hsm")

    def options(self, ctx: Optional[UsageContext] = None) -> List[OptionSpec]:
        return [
            OptionSpec("config", "path", ".ovpn file", "Its cert/key lines must be removed.", "", required=True),
            OptionSpec("module", "path", "PKCS#11 module", "", f"{MULTIARCH_LIB}/libykcs11.so.2"),
            OptionSpec("pkcs11_id", "str", "pkcs11-id", "From 'openvpn --show-pkcs11-ids MODULE'.", "", required=True),
        ]

    def validate(self, ctx: UsageContext, opts: Dict[str, Any]) -> None:
        if not os.path.isfile(opts["config"]):
            raise ValidationError(f"file not found: {opts['config']}")
        if "'" in opts["pkcs11_id"]:
            raise ValidationError("pkcs11-id must not contain quotes")

    def build_plan(self, ctx: UsageContext, opts: Dict[str, Any]) -> Plan:
        plan = Plan(self.id, f"OpenVPN client key from the token in {opts['config']}")
        plan.changes.append(ManagedBlockChange(opts["config"], "openvpn-pkcs11",
                                               openvpn_block(opts["module"], opts["pkcs11_id"])))
        text = open(opts["config"], encoding="utf-8", errors="replace").read()
        if re.search(r"^\s*(key|cert|pkcs12)\s", text, re.MULTILINE) or "<key>" in text:
            plan.warnings.append("The file still has key/cert/pkcs12 directives: remove them.")
        return plan


# ---------------------------------------------------------------- WireGuard
WG_DIR = "/etc/wireguard"
_IFACE_RX = re.compile(r"^[A-Za-z0-9_=+.-]{1,15}$")


def wg_config(address: str, listen_port: str, dns: str, peer_pub: str, endpoint: str, allowed_ips: str,
              keepalive: int, psk_file: str = "") -> str:
    """wg-quick configuration *without* ``PrivateKey`` (injected at bring-up)."""
    lines = ["# Managed by yubikey-linux: the private key is injected from the hardware-encrypted",
             "# file at bring-up -- start with 'yubikey-linux-wg up IFACE', not plain wg-quick.",
             "[Interface]", f"Address = {address}"]
    if listen_port:
        lines.append(f"ListenPort = {listen_port}")
    if dns:
        lines.append(f"DNS = {dns}")
    lines += ["", "[Peer]", f"PublicKey = {peer_pub}", f"Endpoint = {endpoint}", f"AllowedIPs = {allowed_ips}"]
    if keepalive:
        lines.append(f"PersistentKeepalive = {keepalive}")
    return "\n".join(lines) + "\n"


def wg_up_script() -> str:
    """Helper bringing an interface up with the key decrypted by the card (PIN/touch)."""
    return r"""#!/bin/sh
# yubikey-linux-wg -- WireGuard with a private key protected by the OpenPGP card.
# Usage: yubikey-linux-wg up|down IFACE
set -eu
action=${1:?usage: yubikey-linux-wg up|down IFACE}
iface=${2:?interface name required}
keyfile="$HOME/.config/yubikey-linux/wireguard/$iface.key.gpg"
case $action in
  up)
    [ -r "$keyfile" ] || { echo "missing $keyfile" >&2; exit 1; }
    sudo wg-quick up "$iface"
    # decrypted in memory by gpg (card PIN + touch) and piped to the kernel
    gpg --quiet --batch --decrypt "$keyfile" | sudo wg set "$iface" private-key /dev/stdin
    ;;
  down) sudo wg-quick down "$iface" ;;
  *) echo "usage: yubikey-linux-wg up|down IFACE" >&2; exit 2 ;;
esac
"""


class WireGuardKeyChange(Change):
    """Generate a WireGuard key pair in memory and store the private key encrypted to the card.

    The clear private key only exists in this process' memory and in the
    pipes to ``wg pubkey`` and ``gpg --encrypt``; it is never written to disk.
    """

    def __init__(self, enc_path: str, pub_path: str, recipient: str, user: Optional[str] = None) -> None:
        self.enc = FileContentChange(enc_path, "", 0o600)
        self.pub = FileContentChange(pub_path, "", 0o644)
        self.recipient = recipient
        self.user = user
        self.requires_root = False

    def describe(self) -> str:
        return f"generate a WireGuard key, encrypt it to {self.recipient} -> {self.enc.path}"

    def apply(self, runner: CommandRunner) -> None:
        priv = runner.run(CommandSpec(["wg", "genkey"], check=True, timeout=10, run_as=self.user)).stdout.strip()
        try:
            pub = runner.run(CommandSpec(["wg", "pubkey"], input_text=priv + "\n", check=True,
                                         secrets=[priv], timeout=10, run_as=self.user)).stdout.strip()
            armored = runner.run(CommandSpec(["gpg", "--batch", "--yes", "--armor", "--trust-model", "always",
                                              "--encrypt", "--recipient", self.recipient],
                                             input_text=priv + "\n", secrets=[priv], check=True,
                                             timeout=30, run_as=self.user)).stdout
        finally:
            priv = ""   # drop the reference as soon as possible
        if "BEGIN PGP MESSAGE" not in armored:
            raise CommandError("gpg did not produce an encrypted message", argv=["gpg", "--encrypt"])
        self.enc.content, self.pub.content = armored, pub + "\n"
        self.enc.apply(runner)
        self.pub.apply(runner)

    def rollback(self, runner: CommandRunner) -> None:
        self.pub.rollback(runner)
        self.enc.rollback(runner)

    def to_record(self) -> Dict[str, Any]:
        return {"type": "file", "path": self.enc.path, "existed": self.enc._existed,
                "previous": self.enc._previous, "requires_root": False}


class WireGuardUsage(Usage):
    """WireGuard tunnel whose private key is protected by the OpenPGP card."""

    id = "wireguard"
    title_key = "usage.wireguard.title"
    description_key = "usage.wireguard.description"
    group = "network"
    required_dependencies = ("wg", "gpg")
    required_capabilities = ("openpgp",)

    def options(self, ctx: Optional[UsageContext] = None) -> List[OptionSpec]:
        return [
            OptionSpec("iface", "str", "Interface", "", "wg0"),
            OptionSpec("recipient", "str", "OpenPGP recipient", "E-mail or key id of the card's encryption key.",
                       "", required=True),
            OptionSpec("address", "str", "Tunnel address", "e.g. 10.8.0.2/32", "", required=True),
            OptionSpec("peer_public_key", "str", "Server public key", "", "", required=True),
            OptionSpec("endpoint", "str", "Server endpoint", "host:port", "", required=True),
            OptionSpec("allowed_ips", "str", "Allowed IPs", "", "0.0.0.0/0, ::/0"),
            OptionSpec("dns", "str", "DNS", "", "", advanced=True),
            OptionSpec("listen_port", "str", "Listen port", "", "", advanced=True),
            OptionSpec("keepalive", "int", "Persistent keepalive (s)", "", 25, advanced=True),
        ]

    def validate(self, ctx: UsageContext, opts: Dict[str, Any]) -> None:
        if not _IFACE_RX.match(opts["iface"]):
            raise ValidationError("invalid interface name (max 15 characters)")
        if not re.fullmatch(r"[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=", opts["peer_public_key"].strip()):
            raise ValidationError("the server public key is not a WireGuard key (44 base64 characters)")
        if not re.fullmatch(r"\[?[A-Za-z0-9.:_-]+\]?:\d{1,5}", opts["endpoint"]):
            raise ValidationError("endpoint must be host:port")

    def build_plan(self, ctx: UsageContext, opts: Dict[str, Any]) -> Plan:
        iface = opts["iface"]
        base = ctx.user.home / ".config" / "yubikey-linux" / "wireguard"
        plan = Plan(self.id, f"WireGuard {iface}: private key encrypted to the OpenPGP card")
        plan.changes.append(WireGuardKeyChange(str(base / f"{iface}.key.gpg"), str(base / f"{iface}.pub"),
                                               opts["recipient"], ctx.user.name))
        plan.changes.append(FileContentChange(f"{WG_DIR}/{iface}.conf",
                                              wg_config(opts["address"], opts["listen_port"], opts["dns"],
                                                        opts["peer_public_key"].strip(), opts["endpoint"],
                                                        opts["allowed_ips"], opts["keepalive"]),
                                              0o600, requires_root=True))
        plan.changes.append(FileContentChange(str(ctx.user.home / ".local/bin/yubikey-linux-wg"),
                                              wg_up_script(), 0o755))
        plan.manual_steps += [
            f"Add the client public key ({base}/{iface}.pub) as a [Peer] on the server.",
            f"Start: 'yubikey-linux-wg up {iface}' (card PIN asked); stop: 'yubikey-linux-wg down {iface}'.",
            "Back up the .key.gpg file: it is useless without the card (or its off-card backup).",
        ]
        plan.warnings.append("While the tunnel is up the key lives in kernel memory (WireGuard design); "
                             "the card protects it at rest and gates every bring-up.")
        return plan

    def is_configured(self, ctx: UsageContext) -> List[str]:
        d = ctx.user.home / ".config" / "yubikey-linux" / "wireguard"
        try:
            return [f"{f}" for f in os.listdir(d) if f.endswith(".key.gpg")]
        except OSError:
            return []
