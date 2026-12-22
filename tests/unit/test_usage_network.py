"""Network usages: 802.1X EAP-TLS, OpenVPN PKCS#11, WireGuard with a card-encrypted key."""

import os
import stat
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers_usages import WG_PUB, ctx, english_translator  # noqa: E402,F401

from yubikey_linux.core.errors import CommandError, TransactionError, ValidationError  # noqa: E402
from yubikey_linux.core.runner import ScriptedRunner  # noqa: E402
from yubikey_linux.core.transaction import FileContentChange, ManagedBlockChange, Transaction  # noqa: E402
from yubikey_linux.usages import network as n  # noqa: E402

PRIV = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
ARMOR = "-----BEGIN PGP MESSAGE-----\nhQIMA...\n-----END PGP MESSAGE-----\n"


# ================================================================ EAP-TLS
def test_nmcli_wifi():
    argv = n.nmcli_eap_tls("corp", "wifi", "CorpNet", "alice", "/ca.pem", "pkcs11:id=%01")
    assert argv == ["nmcli", "connection", "add", "type", "wifi", "con-name", "corp", "ifname", "*",
                    "ssid", "CorpNet", "wifi-sec.key-mgmt", "wpa-eap", "802-1x.eap", "tls",
                    "802-1x.identity", "alice", "802-1x.ca-cert", "/ca.pem", "802-1x.client-cert", "pkcs11:id=%01",
                    "802-1x.private-key", "pkcs11:id=%01", "802-1x.private-key-password-flags", "2"]


def test_nmcli_ethernet_with_ifname():
    argv = n.nmcli_eap_tls("lan", "ethernet", "", "bob", "/ca", "pkcs11:x", "eth0")
    assert "ssid" not in argv and "wifi-sec.key-mgmt" not in argv
    assert argv[argv.index("ifname") + 1] == "eth0"


@pytest.fixture
def ca(tmp_path):
    p = tmp_path / "ca.pem"
    p.write_text("-----BEGIN CERTIFICATE-----\n")
    return str(p)


def test_eap_tls_plan(tmp_path, ca):
    plan = n.EapTlsUsage().plan(ctx(tmp_path), {"ssid": "Corp", "identity": "alice", "ca_cert": ca})
    ch = plan.changes[0]
    assert ch.argv == n.nmcli_eap_tls("corporate-8021x", "wifi", "Corp", "alice", ca, n.DEFAULT_URI)
    assert ch.undo == ["nmcli", "connection", "delete", "corporate-8021x"]
    assert any("--ask" in s for s in plan.manual_steps)


def test_eap_tls_ethernet_needs_no_ssid(tmp_path, ca):
    plan = n.EapTlsUsage().plan(ctx(tmp_path), {"kind": "ethernet", "identity": "a", "ca_cert": ca})
    assert "ssid" not in plan.changes[0].argv


def test_eap_tls_wifi_requires_ssid(tmp_path, ca):
    with pytest.raises(ValidationError, match="ssid"):
        n.EapTlsUsage().plan(ctx(tmp_path), {"identity": "a", "ca_cert": ca})


def test_eap_tls_missing_ca(tmp_path):
    with pytest.raises(ValidationError, match="CA certificate not found"):
        n.EapTlsUsage().plan(ctx(tmp_path), {"ssid": "s", "identity": "a", "ca_cert": str(tmp_path / "none")})


def test_eap_tls_uri_must_be_pkcs11(tmp_path, ca):
    with pytest.raises(ValidationError, match="pkcs11"):
        n.EapTlsUsage().plan(ctx(tmp_path), {"ssid": "s", "identity": "a", "ca_cert": ca, "uri": "/key.pem"})


# ================================================================ OpenVPN
def test_openvpn_block():
    assert n.openvpn_block("/m.so", "Yubico/PIV/123") == \
        "pkcs11-providers /m.so\npkcs11-id 'Yubico/PIV/123'\npkcs11-pin-cache 300"


def test_openvpn_plan_and_apply(tmp_path):
    cfg = tmp_path / "corp.ovpn"
    original = "client\ndev tun\nremote vpn.example.com 1194\n"
    cfg.write_text(original)
    plan = n.OpenVpnUsage().plan(ctx(tmp_path), {"config": str(cfg), "pkcs11_id": "id1"})
    blk = plan.changes[0]
    assert isinstance(blk, ManagedBlockChange) and blk.block_id == "openvpn-pkcs11"
    assert plan.warnings == []
    tx = Transaction(plan, ScriptedRunner())
    tx.execute()
    assert "pkcs11-id 'id1'" in cfg.read_text()
    tx.applied[0].rollback(ScriptedRunner())
    assert cfg.read_text() == original


@pytest.mark.parametrize("content", ["key client.key\n", "cert client.crt\n", "pkcs12 a.p12\n", "<key>\nX\n</key>\n",
                                     "  key  k\n"])
def test_openvpn_warns_about_inline_keys(tmp_path, content):
    cfg = tmp_path / "c.ovpn"
    cfg.write_text("client\n" + content)
    plan = n.OpenVpnUsage().plan(ctx(tmp_path), {"config": str(cfg), "pkcs11_id": "x"})
    assert any("key/cert/pkcs12" in w for w in plan.warnings)


def test_openvpn_no_false_positive(tmp_path):
    cfg = tmp_path / "c.ovpn"
    cfg.write_text("client\nkey-direction 1\ncertificate-check none\n")
    assert n.OpenVpnUsage().plan(ctx(tmp_path), {"config": str(cfg), "pkcs11_id": "x"}).warnings == []


def test_openvpn_validation(tmp_path):
    with pytest.raises(ValidationError, match="file not found"):
        n.OpenVpnUsage().plan(ctx(tmp_path), {"config": str(tmp_path / "x"), "pkcs11_id": "x"})
    cfg = tmp_path / "c.ovpn"
    cfg.write_text("client\n")
    with pytest.raises(ValidationError, match="quotes"):
        n.OpenVpnUsage().plan(ctx(tmp_path), {"config": str(cfg), "pkcs11_id": "a'b"})


# ================================================================ WireGuard config
def test_wg_config_has_no_private_key():
    text = n.wg_config("10.8.0.2/32", "51820", "10.8.0.1", WG_PUB, "vpn:51820", "0.0.0.0/0", 25)
    assert "PrivateKey" not in text
    lines = text.splitlines()
    assert "[Interface]" in lines and "[Peer]" in lines
    assert "Address = 10.8.0.2/32" in lines and "ListenPort = 51820" in lines and "DNS = 10.8.0.1" in lines
    assert f"PublicKey = {WG_PUB}" in lines and "Endpoint = vpn:51820" in lines
    assert "PersistentKeepalive = 25" in lines
    assert lines.index("[Interface]") < lines.index("[Peer]")


def test_wg_config_optional_fields_omitted():
    text = n.wg_config("10.0.0.2/32", "", "", WG_PUB, "h:1", "10.0.0.0/24", 0)
    assert "ListenPort" not in text and "DNS" not in text and "PersistentKeepalive" not in text


def test_wg_up_script():
    s = n.wg_up_script()
    assert s.startswith("#!/bin/sh\n") and "set -eu" in s
    assert "wg set \"$iface\" private-key /dev/stdin" in s
    assert "gpg --quiet --batch --decrypt" in s


@pytest.mark.parametrize("iface,ok", [("wg0", True), ("a" * 15, True), ("a" * 16, False), ("wg 0", False),
                                      ("", False), ("wg/0", False), ("wg-corp.1", True)])
def test_iface_regex(iface, ok):
    assert bool(n._IFACE_RX.match(iface)) is ok


def wg_opts(**kw):
    o = {"recipient": "alice@example.com", "address": "10.8.0.2/32", "peer_public_key": WG_PUB,
         "endpoint": "vpn.example.com:51820"}
    o.update(kw)
    return o


@pytest.mark.parametrize("bad,msg", [
    ({"iface": "this-name-is-too-long"}, "interface"),
    ({"iface": "wg 0"}, "interface"),
    ({"peer_public_key": "short="}, "public key"),
    ({"peer_public_key": WG_PUB[:-2] + "B="}, "public key"),    # invalid last base64 char
    ({"peer_public_key": WG_PUB.rstrip("=")}, "public key"),
    ({"endpoint": "vpn.example.com"}, "endpoint"),
    ({"endpoint": "vpn example:1"}, "endpoint"),
])
def test_wireguard_validation(tmp_path, bad, msg):
    with pytest.raises(ValidationError, match=msg):
        n.WireGuardUsage().plan(ctx(tmp_path), wg_opts(**bad))


@pytest.mark.parametrize("endpoint", ["vpn.example.com:51820", "1.2.3.4:1", "[2001:db8::1]:51820"])
def test_wireguard_endpoints_accepted(tmp_path, endpoint):
    assert n.WireGuardUsage().plan(ctx(tmp_path), wg_opts(endpoint=endpoint))


def test_wireguard_peer_key_whitespace_stripped(tmp_path, monkeypatch):
    monkeypatch.setattr(n, "WG_DIR", str(tmp_path / "wg"))
    plan = n.WireGuardUsage().plan(ctx(tmp_path), wg_opts(peer_public_key=f"  {WG_PUB}  "))
    assert f"PublicKey = {WG_PUB}\n" in plan.changes[1].content


def test_wireguard_plan(tmp_path, monkeypatch):
    monkeypatch.setattr(n, "WG_DIR", str(tmp_path / "wg"))
    c = ctx(tmp_path)
    plan = n.WireGuardUsage().plan(c, wg_opts(iface="corp"))
    key, conf, script = plan.changes
    base = c.user.home / ".config" / "yubikey-linux" / "wireguard"
    assert isinstance(key, n.WireGuardKeyChange)
    assert key.enc.path == str(base / "corp.key.gpg") and key.pub.path == str(base / "corp.pub")
    assert key.recipient == "alice@example.com" and not key.requires_root
    assert conf.path == str(tmp_path / "wg" / "corp.conf") and conf.mode == 0o600 and conf.requires_root
    assert "PrivateKey" not in conf.content
    assert script.path == str(c.user.home / ".local/bin/yubikey-linux-wg") and script.mode == 0o755
    assert plan.requires_root
    assert "PrivateKey" not in plan.render()


# ================================================================ WireGuard key change
def wg_runner(armor=ARMOR):
    return ScriptedRunner().add(["wg", "genkey"], PRIV + "\n").add(["wg", "pubkey"], WG_PUB + "\n") \
        .add(["gpg", "--batch"], armor)


def test_key_change_keeps_private_key_off_argv_and_disk(tmp_path):
    r = wg_runner()
    ch = n.WireGuardKeyChange(str(tmp_path / "k" / "wg0.key.gpg"), str(tmp_path / "k" / "wg0.pub"), "alice")
    ch.apply(r)
    genkey, pubkey, gpg = r.calls
    assert genkey.argv == ["wg", "genkey"] and genkey.input_text is None
    for spec in (pubkey, gpg):
        assert spec.input_text == PRIV + "\n"
        assert PRIV in spec.secrets
        assert PRIV not in " ".join(spec.argv)
    assert gpg.argv == ["gpg", "--batch", "--yes", "--armor", "--trust-model", "always", "--encrypt",
                        "--recipient", "alice"]
    enc, pub = tmp_path / "k" / "wg0.key.gpg", tmp_path / "k" / "wg0.pub"
    assert enc.read_text() == ARMOR and pub.read_text() == WG_PUB + "\n"
    assert stat.S_IMODE(enc.stat().st_mode) == 0o600 and stat.S_IMODE(pub.stat().st_mode) == 0o644
    for f in (tmp_path / "k").iterdir():
        assert PRIV not in f.read_text()
    rec = ch.to_record()
    assert PRIV not in str(rec) and rec["path"] == str(enc)
    assert "alice" in ch.describe()


def test_key_change_rollback(tmp_path):
    ch = n.WireGuardKeyChange(str(tmp_path / "e.gpg"), str(tmp_path / "e.pub"), "alice")
    (tmp_path / "e.pub").write_text("old pub\n")
    ch.apply(wg_runner())
    ch.rollback(ScriptedRunner())
    assert not (tmp_path / "e.gpg").exists()
    assert (tmp_path / "e.pub").read_text() == "old pub\n"


def test_key_change_refuses_unencrypted_output(tmp_path):
    ch = n.WireGuardKeyChange(str(tmp_path / "e.gpg"), str(tmp_path / "e.pub"), "alice")
    with pytest.raises(CommandError, match="encrypted"):
        ch.apply(wg_runner(armor=PRIV + "\n"))
    assert list(tmp_path.iterdir()) == []


def test_key_change_gpg_failure_in_transaction(tmp_path, monkeypatch):
    monkeypatch.setattr(n, "WG_DIR", str(tmp_path / "wg"))
    r = ScriptedRunner().add(["wg", "genkey"], PRIV).add(["wg", "pubkey"], WG_PUB) \
        .add(["gpg"], "", returncode=2, stderr="no public key")
    plan = n.WireGuardUsage().plan(ctx(tmp_path), wg_opts())
    with pytest.raises(TransactionError) as ei:
        Transaction(plan, r).execute()
    assert PRIV not in str(ei.value)
    assert not (tmp_path / "wg").exists()


def test_wireguard_full_transaction(tmp_path, monkeypatch):
    monkeypatch.setattr(n, "WG_DIR", str(tmp_path / "wg"))
    c = ctx(tmp_path)
    Transaction(n.WireGuardUsage().plan(c, wg_opts()), wg_runner()).execute()
    assert n.WireGuardUsage().is_configured(c) == ["wg0.key.gpg"]
    assert "PrivateKey" not in (tmp_path / "wg" / "wg0.conf").read_text()
    for root, _, files in os.walk(tmp_path):
        for f in files:
            with open(os.path.join(root, f), encoding="utf-8", errors="replace") as fh:
                assert PRIV not in fh.read()


def test_wireguard_not_configured(tmp_path):
    assert n.WireGuardUsage().is_configured(ctx(tmp_path)) == []


def test_file_change_class_used():
    assert issubclass(n.WireGuardKeyChange, n.Change) and FileContentChange
