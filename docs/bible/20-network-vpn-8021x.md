# Network Access: VPNs, IPsec and 802.1X with Hardware Keys

Network access is where certificate-based authentication shines: a private
key in a smart card or PIV applet proves the identity of a user or device to a
VPN concentrator or a RADIUS server, and the key cannot be copied to another
laptop. This chapter covers OpenVPN, IPsec/IKEv2 with strongSwan (and
Libreswan), the special case of WireGuard, and port-based network access
control with 802.1X EAP-TLS, ending with the end-to-end reference chain from
a YubiKey to the PKI.

Prerequisites from earlier chapters: the PC/SC stack (chapter 10), PKCS#11
modules and URIs (chapter 11), PIV slots and certificate issuance (chapter 12).

## Common building blocks

All the technologies below rely on **TLS or IKE signatures made with a client
private key**. The token is used only for one operation per handshake: a
signature over the handshake transcript (TLS `CertificateVerify`, IKEv2
`AUTH` payload). The session keys are derived by the host and live in host
memory or the kernel.

| Technology | Protocol | Token operation | Linux component that calls PKCS#11 |
|---|---|---|---|
| OpenVPN | TLS 1.2/1.3 control channel | Sign `CertificateVerify` | pkcs11-helper or OpenSSL 3 provider |
| strongSwan | IKEv2 `AUTH` (RFC 7296, RFC 7427) | Sign `AUTH` octets | charon `pkcs11` plugin |
| Libreswan | IKEv2 | Sign | NSS (PKCS#11 native) |
| wpa_supplicant | EAP-TLS (RFC 5216, RFC 9190) | Sign `CertificateVerify` | OpenSSL engine/provider, or GnuTLS + p11-kit |
| NetworkManager | wraps wpa_supplicant | — | resolves `pkcs11:` URIs through p11-kit |
| WireGuard | Noise IK | None possible | — |

Key choices that prevent most failures:

* Use **EC P-256 (or P-384)** keys in PIV slot **9A** (PIV Authentication).
  ECDSA signatures avoid the RSA-PSS question in TLS 1.3 (TLS 1.3 forbids
  PKCS#1 v1.5 signatures in `CertificateVerify`; RSA-PSS on a PIV RSA key
  needs the PKCS#11 module to emulate PSS on top of raw RSA — supported by
  OpenSC and ykcs11 in recent versions, verify yours).
* The client certificate needs **Extended Key Usage `clientAuth`**
  (1.3.6.1.5.5.7.3.2) and `digitalSignature` key usage; the server
  certificate needs `serverAuth`.
* Keep **PIN policy** in mind: slot 9A on a YubiKey defaults to "PIN once
  per session", which suits a VPN that reconnects; slot 9C (Digital
  Signature) requires the PIN for every signature and breaks automatic
  reconnects.

Find the PKCS#11 identifiers first:

```bash
p11tool --list-token-urls
p11tool --list-all-certs 'pkcs11:token=YubiKey%20PIV%20%2312345678'
pkcs11-tool --module /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so -O
# PIV object IDs used by OpenSC: 9A -> id 01, 9C -> 02, 9D -> 03, 9E -> 04
```

## OpenVPN

OpenVPN authenticates peers with TLS on its control channel. Since 2.x it
supports PKCS#11 through the **pkcs11-helper** library (compile-time option,
visible as `[PKCS11]` in `openvpn --version`). OpenVPN 2.6 with OpenSSL 3 can
also load OpenSSL **providers** (`--providers`) and route the key through its
internal "xkey" provider.

![OpenVPN key access paths](diagrams/20-openvpn-pkcs11.svg)

### Discovering the identifier

```bash
openvpn --version | head -1          # look for [PKCS11]
openvpn --show-pkcs11-ids /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so
# Certificate
#        DN:             CN=alice,O=Corp
#        Serial:         4F2A...
#        Serialized id:  piv_II/PKCS\x2315\x20emulated/1234567890abcdef/alice\x20PIN/01
```

The **serialized id** is the opaque string that `pkcs11-id` expects. It
encodes manufacturer, model, serial and CKA_ID; note the escaped characters
(`\x20` for space).

### Client configuration

```ini
client
dev tun
proto udp
remote vpn.corp.example 1194
nobind
remote-cert-tls server
verify-x509-name vpn.corp.example name
ca /etc/openvpn/client/corp-ca.pem
tls-version-min 1.2

pkcs11-providers /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so
pkcs11-id 'piv_II/PKCS\x2315\x20emulated/1234567890abcdef/alice\x20PIN/01'
pkcs11-pin-cache 3600
# Do not keep the key usable forever after the token is removed:
# pkcs11-protected-authentication 0
auth-nocache
```

| Option | Effect |
|---|---|
| `pkcs11-providers` | One or more PKCS#11 modules to load |
| `pkcs11-id` | Serialized object id from `--show-pkcs11-ids` |
| `pkcs11-id-management` | Let the management interface (GUI) choose the id |
| `pkcs11-pin-cache` | Seconds the PIN stays cached by pkcs11-helper (default: until exit) |
| `pkcs11-protected-authentication` | Use the reader's PIN pad / protected path |
| `pkcs11-private-mode` | Hint how to find private objects (login before enumeration) |
| `pkcs11-cert-private` | Certificate is a private object (needs login to read) |

Running as a systemd service: `openvpn-client@corp.service` has no terminal,
so the PIN prompt fails. Options: start the client from the user session
(NetworkManager or `openvpn3`), use the management interface with a GUI that
asks the PIN, or use a systemd password agent
(`systemd-ask-password` integration via `--askpass` is for private key
passphrases, not PKCS#11 PINs — verify behavior with your version).

### OpenSSL 3 provider path (OpenVPN 2.6+)

With the pkcs11-provider (chapter 11) installed, OpenVPN 2.6 can load
providers and accept provider-handled key names. A typical configuration
(verify against `openvpn(8)` for your build; this path is newer and less
documented than pkcs11-helper):

```ini
providers pkcs11 default
cert /etc/openvpn/client/alice.pem
key 'pkcs11:token=YubiKey%20PIV%20%2312345678;object=Private%20key%20for%20PIV%20Authentication;type=private'
```

The provider reads the module path and PIN source from `openssl.cnf`
(`pkcs11-module-path`, `pkcs11-module-token-pin = file:/run/user/1000/pin`).

### Server side

The OpenVPN server does not need the token; it verifies client certificates
against `ca`, checks CRLs with `crl-verify`, and can map the certificate CN to
a per-client configuration (`client-config-dir`). The server's own key can
live in a network HSM through the same PKCS#11 options.

```ini
# server.conf (excerpt)
ca /etc/openvpn/server/corp-ca-chain.pem
cert /etc/openvpn/server/vpn.pem
key /etc/openvpn/server/vpn.key
crl-verify /etc/openvpn/server/corp.crl
verify-client-cert require
remote-cert-tls client
tls-crypt-v2 /etc/openvpn/server/tls-crypt-v2-server.key
```

> **Security.** `remote-cert-tls client` checks the client certificate EKU.
> Without it, any certificate issued by the CA (including a server
> certificate) is accepted as a client.

### NetworkManager

`NetworkManager-openvpn` imports `.ovpn` files (`nmcli connection import type
openvpn file corp.ovpn`). Its handling of `pkcs11-*` options is limited
compared with the command-line client (verify for your version). When the GUI
path fails, run the client from a user unit:

```bash
systemctl --user start openvpn-corp.service   # unit wrapping: openvpn --config ~/vpn/corp.ovpn
```

## IPsec / IKEv2 with strongSwan

strongSwan's IKE daemon **charon** loads PKCS#11 modules through its
`pkcs11` plugin. With the modern `swanctl` interface (vici), smart-card keys
are referenced by **module name + slot + CKA_ID (`handle`)**.

### Plugin configuration

```text
# /etc/strongswan.d/charon/pkcs11.conf
pkcs11 {
    load = yes
    modules {
        opensc {
            path = /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so
            os_locking = no
            load_certs = yes
        }
    }
}
```

Check that charon sees the token:

```bash
sudo systemctl restart strongswan
sudo swanctl --list-certs          # certificates loaded from the token appear here
sudo journalctl -u strongswan | grep -i pkcs11
```

### Connection definition

```text
# /etc/swanctl/conf.d/corp.conf
connections {
    corp {
        version = 2
        remote_addrs = vpn.corp.example
        vips = 0.0.0.0
        proposals = aes256gcm16-prfsha384-ecp384
        local {
            auth = pubkey
            cert1 {
                handle = 01
                slot = 0
                module = opensc
            }
        }
        remote {
            auth = pubkey
            id = vpn.corp.example
        }
        children {
            corp {
                remote_ts = 10.0.0.0/8
                esp_proposals = aes256gcm16-ecp384
                start_action = trap
            }
        }
    }
}
secrets {
    token-alice {
        handle = 01
        slot = 0
        module = opensc
        # pin = 123456   # omit: swanctl --load-creds prompts interactively
    }
}
authorities {
    corp-ca {
        cacert = corp-root.pem
        crl_uris = http://pki.corp.example/corp.crl
        ocsp_uris = http://ocsp.corp.example
    }
}
```

```bash
sudo swanctl --load-all            # prompts for the PIN if not in the file
sudo swanctl --initiate --child corp
sudo swanctl --list-sas
```

Notes:

* `handle` is the hex CKA_ID; `slot` is the PKCS#11 slot index (use
  `pkcs11-tool -L`). With more than one reader, the slot number may change
  between boots; prefer a single reader or verify each time.
* IKEv2 signature authentication with ECDSA uses RFC 7427 "Digital Signature"
  auth method; strongSwan negotiates it automatically.
* For roaming clients, **NetworkManager-strongswan** (charon-nm) supports
  certificate and smart-card authentication in its GUI (verify the smart-card
  option for your distribution's build).

### Libreswan

Libreswan delegates all key storage to **NSS**, which natively speaks PKCS#11:

```bash
sudo ipsec initnss
sudo modutil -dbdir sql:/var/lib/ipsec/nss -add opensc \
     -libfile /usr/lib64/opensc-pkcs11.so
sudo certutil -d sql:/var/lib/ipsec/nss -L -h all
# /etc/ipsec.d/corp.conf: leftcert="YubiKey PIV #12345678:Certificate for PIV Authentication"
```

The PIN is provided through `/etc/ipsec.secrets` (`: PIN %smartcard "123456"`
style syntax in older releases — verify) or interactively with
`ipsec whack --listen`.

## WireGuard: why tokens do not fit, and what to do

WireGuard uses the **Noise IK** handshake with static **Curve25519** keys.
The private key is configured into the kernel module via netlink
(`wg set wg0 private-key FILE`) and every handshake (at least every two
minutes per peer) needs it. There is **no PKCS#11, no smart-card, no
external-signer hook**: the kernel must hold the key. Moreover, PIV and
OpenPGP cards do not expose raw X25519 operations in a form WireGuard could
use, and the latency of a smart card would not suit the rekey cadence.

Architectural options:

| Option | What the token protects | Residual risk |
|---|---|---|
| Decrypt the key at interface start (GPG card, `age-plugin-yubikey`) | Key at rest | Key in kernel memory while up; root can read it with `wg showconf` |
| Seal the key to the TPM (`systemd-creds encrypt --with-key=tpm2`) | Key at rest, bound to this machine | Same as above |
| Control plane with SSO + WebAuthn (Tailscale/Headscale, NetBird, Firezone) that issues short-lived node keys | Enrollment and re-authentication | Trust in the control plane |
| Use IKEv2 or OpenVPN instead when user-bound hardware auth is mandatory | Full per-handshake proof of possession | Different stack |
| Add a `PresharedKey` per peer | Post-quantum resistance layer only | Not an identity factor |

Decrypt-on-up with an OpenPGP card (wg-quick runs hooks with bash, so process
substitution works):

```ini
# /etc/wireguard/wg0.conf
[Interface]
Address = 10.8.0.2/24
PostUp = wg set %i private-key <(gpg --quiet --decrypt /etc/wireguard/wg0.key.gpg)

[Peer]
PublicKey = Hx3...=
Endpoint = vpn.corp.example:51820
AllowedIPs = 10.0.0.0/8
```

The `[Interface]` section omits `PrivateKey`; the key is injected by `PostUp`.
Root needs access to the user's gpg-agent, so this pattern suits a single-user
laptop more than a server.

TPM-sealed key with systemd-networkd (credential support in `.netdev` files —
verify the exact syntax for your systemd version):

```bash
sudo systemd-creds encrypt --with-key=tpm2 --name=wg0.key \
     /root/wg0.key /etc/credstore.encrypted/wg0.key
sudo shred -u /root/wg0.key
# /etc/systemd/network/wg0.netdev
# [WireGuard]
# PrivateKey=@wg0.key
```

## 802.1X and EAP-TLS

IEEE 802.1X is **port-based network access control**: a switch port or a
Wi-Fi association stays in an unauthorized state (only EAPOL frames pass)
until the client — the **supplicant** — authenticates to an **authentication
server** (RADIUS) through the **authenticator** (switch or access point).
**EAP-TLS** (RFC 5216; TLS 1.3 profile in RFC 9190) is the mutual-certificate
method and the strongest common choice: no password, server and client both
prove possession of a private key.

### Roles and frames

| Role | Device | Protocol on its link |
|---|---|---|
| Supplicant | Linux host (wpa_supplicant) | EAPOL (EtherType 0x888E) |
| Authenticator | Switch port, Wi-Fi AP / controller | EAPOL to client, RADIUS to server |
| Authentication server | FreeRADIUS, Cisco ISE, Aruba ClearPass, Microsoft NPS | RADIUS (UDP 1812/1813) or RadSec (TLS, TCP 2083) |

EAP packet structure (RFC 3748): `Code` (1 = Request, 2 = Response,
3 = Success, 4 = Failure), `Identifier`, `Length`, `Type` (1 = Identity,
13 = EAP-TLS, 25 = PEAP, 21 = TTLS), then type data. EAP-TLS adds a flags
byte (`L` length included, `M` more fragments, `S` start) because TLS records
must be fragmented to fit EAP frames (around 1,000–1,400 bytes per fragment,
so a certificate chain takes several round trips).

![802.1X EAP-TLS exchange with a PIV-held client key](diagrams/20-eap-tls.svg)

Key derivation: both ends derive the **MSK** (Master Session Key, 64 bytes)
from the TLS session (RFC 5216 / RFC 9190 exporter). The RADIUS server sends
it to the authenticator in `MS-MPPE-Recv-Key` / `MS-MPPE-Send-Key`. On Wi-Fi,
the first 256 bits become the **PMK** used in the WPA2/WPA3 4-way handshake.

### Certificate requirements

| Certificate | Key usage | EKU | Subject / SAN |
|---|---|---|---|
| Client (PIV 9A) | digitalSignature | clientAuth | CN = user or host; SAN `otherName` UPN or `rfc822Name`, used for authorization |
| RADIUS server | digitalSignature, keyEncipherment (RSA) | serverAuth | SAN `dNSName` = `radius.corp.example`; clients pin this name |
| CA chain | keyCertSign, cRLSign | — | CRL Distribution Points / AIA OCSP for revocation |

> **Security.** A supplicant that does not validate the RADIUS server
> certificate (`ca_cert` + `domain_match`) can be lured by a rogue AP. With
> EAP-TLS the attacker cannot obtain a reusable credential (the client only
> signs), unlike PEAP-MSCHAPv2, but the client still joins the attacker's
> network.

### wpa_supplicant with a PKCS#11 key

wpa_supplicant built against OpenSSL uses the **libp11 engine**
(`pkcs11.so` from the `libengine-pkcs11-openssl` / `openssl-pkcs11` package)
to reach PKCS#11 keys. OpenSSL 3 still supports engines (deprecated API);
distributions are moving to providers, so check your build.

```ini
# /etc/wpa_supplicant/wired-corp.conf  (wired 802.1X)
ctrl_interface=/run/wpa_supplicant
ap_scan=0
eapol_version=2
pkcs11_engine_path=/usr/lib/x86_64-linux-gnu/engines-3/pkcs11.so
pkcs11_module_path=/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so

network={
    key_mgmt=IEEE8021X
    eap=TLS
    identity="alice@corp.example"
    ca_cert="/etc/pki/corp/root.pem"
    domain_match="radius.corp.example"
    engine=1
    engine_id="pkcs11"
    key_id="pkcs11:token=YubiKey%20PIV%20%2312345678;id=%01;type=private"
    cert_id="pkcs11:token=YubiKey%20PIV%20%2312345678;id=%01;type=cert"
    pin="123456"
}
```

```bash
sudo wpa_supplicant -D wired -i enp3s0 -c /etc/wpa_supplicant/wired-corp.conf -d
# Wi-Fi: key_mgmt=WPA-EAP, ssid="CorpWiFi", and -D nl80211 -i wlp2s0
```

Older wpa_supplicant documentation uses bare CKA_ID values (`key_id="01"`)
or `slot_0-id_01`; both are interpreted by libp11, which also accepts RFC 7512
URIs. Storing the PIN in a root-readable file is acceptable for a device
certificate (machine authentication), not for a user certificate; omit
`pin=` and supply it at runtime through `wpa_cli` (`wpa_cli -i enp3s0
pin 0 123456` answers the `CTRL-REQ-PIN` request — verify the network id).

### NetworkManager

NetworkManager resolves `pkcs11:` URIs through p11-kit and passes them to
wpa_supplicant. Supported since NetworkManager 1.6.

```bash
nmcli connection add type ethernet ifname enp3s0 con-name corp-wired \
  802-1x.eap tls \
  802-1x.identity alice@corp.example \
  802-1x.ca-cert /etc/pki/corp/root.pem \
  802-1x.domain-suffix-match corp.example \
  802-1x.client-cert 'pkcs11:token=YubiKey%20PIV%20%2312345678;id=%01;type=cert' \
  802-1x.private-key 'pkcs11:token=YubiKey%20PIV%20%2312345678;id=%01;type=private' \
  802-1x.private-key-password-flags 2

nmcli connection add type wifi ifname wlp2s0 con-name corp-wifi ssid CorpWiFi \
  wifi-sec.key-mgmt wpa-eap 802-1x.eap tls 802-1x.identity alice@corp.example \
  802-1x.ca-cert /etc/pki/corp/root.pem 802-1x.domain-suffix-match corp.example \
  802-1x.client-cert 'pkcs11:...;type=cert' 802-1x.private-key 'pkcs11:...;type=private' \
  802-1x.private-key-password-flags 2
```

`private-key-password-flags`: `0` = stored by NetworkManager, `1` = stored by
the user's secret agent (GNOME keyring / KWallet), `2` = never stored, ask
every time, `4` = not required. For the PIN, `2` is the sane default on a
user laptop. With `1`, the PIN sits in the keyring — convenient, but it turns
the card into "something you have" only.

Machine vs user authentication: a device certificate (for example in a TPM
via tpm2-pkcs11, chapter 22) can authenticate the host at boot, before any
user logs in; a user certificate on a PIV token authenticates only after the
user has plugged the token and entered the PIN. Many enterprises combine the
two with VLAN changes.

### FreeRADIUS configuration

FreeRADIUS 3.x, module `mods-available/eap` (symlinked in `mods-enabled/`):

```text
eap {
    default_eap_type = tls
    timer_expire = 60
    max_sessions = ${max_requests}

    tls-config tls-common {
        private_key_file = ${certdir}/radius.key
        certificate_file = ${certdir}/radius.pem
        ca_file = ${cadir}/corp-chain.pem
        ca_path = ${cadir}
        check_crl = yes
        check_cert_issuer = "/C=FR/O=Corp/CN=Corp Issuing CA 1"
        check_cert_cn = %{User-Name}
        tls_min_version = "1.2"
        tls_max_version = "1.3"
        ecdh_curve = "prime256v1"
        cache { enable = no }
        verify { }
        ocsp {
            enable = yes
            override_cert_url = no
            use_nonce = yes
            timeout = 2
            softfail = no
        }
    }
    tls { tls = tls-common }
}
```

| Directive | Purpose |
|---|---|
| `ca_file` / `ca_path` | Trust anchors for client certificates; restrict to the issuing CA used for network access |
| `check_crl` | Require a CRL for each CA in `ca_path` (hashed names via `openssl rehash`) |
| `check_cert_issuer` | Pin the issuing CA DN |
| `check_cert_cn` | Require CN to match the EAP identity |
| `ocsp { }` | Live revocation check via the AIA URL or `url =` |
| `verify { tmpdir, client }` | Run an external script on the client certificate |

> **Warning.** If the same CA issues certificates for many purposes (mail,
> web servers, VPN), any of those certificates would pass EAP-TLS. Use a
> dedicated issuing CA, or enforce an EKU / certificate policy OID in a
> `verify` script or in unlang policy using the `TLS-Client-Cert-*`
> attributes.

Authorization in `sites-enabled/default` (`post-auth`), returning a VLAN:

```text
post-auth {
    if (&TLS-Client-Cert-Common-Name =~ /^srv-/) {
        update reply {
            &Tunnel-Type := VLAN
            &Tunnel-Medium-Type := IEEE-802
            &Tunnel-Private-Group-Id := "20"
        }
    }
}
```

The authenticator is declared in `clients.conf` with a shared secret (and,
preferably, `require_message_authenticator = yes`, which mitigates the
2024 **Blast-RADIUS** MD5 collision attack, CVE-2024-3596; prefer RadSec
between sites).

Testing without a switch, using `eapol_test` (built from hostap sources,
`CONFIG_EAPOL_TEST=y`):

```bash
eapol_test -c wired-corp.conf -a 10.0.0.5 -p 1812 -s 'sharedsecret' -r 0
# ... SUCCESS
radiusd -X            # FreeRADIUS foreground debug on the server
```

### Authenticator configuration (outline)

Vendor syntax differs; a typical wired switch configuration has:

* global AAA enable and a RADIUS server group with shared secret;
* per-port 802.1X authenticator mode ("port-control auto");
* re-authentication timer (e.g. 3600 s);
* a fallback for devices without supplicants (MAC Authentication Bypass,
  ideally in a restricted VLAN);
* "multi-domain" or "multi-auth" mode when an IP phone sits in front of a PC.

Wi-Fi: SSID in WPA2-Enterprise or WPA3-Enterprise (192-bit mode requires
EAP-TLS with P-384 / RSA ≥ 3072 suites).

## The reference chain: YubiKey to PKI

![Reference chain: token, Linux, supplicant, switch/AP, RADIUS, PKI](diagrams/20-reference-chain.svg)

Walking the chain end to end:

1. **Token**: PIV slot 9A holds an EC P-256 key generated on-card
   (`ykman piv keys generate --algorithm ECCP256 9a pub.pem`), with PIN policy
   `once` and touch policy `never` or `cached` (touch every reconnect is
   painful on Wi-Fi roaming).
2. **Certificate**: a CSR is created with the on-card key
   (`ykman piv certificates request 9a pub.pem csr.pem -s 'CN=alice'`) and
   signed by the network-access issuing CA, with EKU clientAuth and a SAN
   carrying the identity the RADIUS policy uses. Optional: attach the PIV
   **attestation** certificate (slot F9 chain) to prove the key was generated
   on a YubiKey; step-ca and some RADIUS policies can check it.
3. **Linux host**: `pcscd` + `libccid` give APDU access; OpenSC or ykcs11
   expose the key over PKCS#11; p11-kit makes the URI resolvable.
4. **Supplicant**: NetworkManager passes the URIs to wpa_supplicant, which
   signs the TLS handshake on the card.
5. **Authenticator**: relays EAP between EAPOL and RADIUS; it never sees
   the TLS contents.
6. **RADIUS**: validates the chain to the trust anchor, checks revocation
   (CRL refreshed by cron, or OCSP), applies authorization policy (VLAN,
   downloadable ACL), and returns MSK + attributes.
7. **PKI**: root CA offline (ideally in an HSM), issuing CA online in a
   network HSM or protected service, CRL and OCSP published with high
   availability — if the CRL expires, every client is refused.

Operational checklist:

| Item | Check |
|---|---|
| CRL validity | `nextUpdate` well beyond the refresh interval; monitor expiry |
| OCSP availability | `softfail` policy decided explicitly |
| Clock | RADIUS and clients NTP-synchronized (certificate validity, OCSP) |
| Server certificate rollover | Clients pin CA + name, not the leaf; announce new leaf ahead |
| Token loss | Revoke the certificate; user re-enrolls a new token |
| Debug | `radiusd -X`, `wpa_supplicant -dd`, `journalctl -u NetworkManager`, `pcsc_scan` |

### Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `TLS: Failed to load private key` (wpa_supplicant) | Engine not installed or wrong path | Install libp11 engine; check `pkcs11_engine_path` |
| No PIN prompt in NetworkManager | Flags 0 with empty secret | Set `private-key-password-flags 2` |
| RADIUS: `unknown CA` | Issuing CA missing in `ca_file` | Add intermediate to chain file |
| RADIUS: `certificate revoked` / `unable to get certificate CRL` | `check_crl = yes` without CRL for each CA | Install CRLs, `openssl rehash` |
| Handshake fails only with TLS 1.3 | RSA key without PSS support in the PKCS#11 path | Use EC key, update OpenSC, or cap at TLS 1.2 |
| Works at desk, fails on roaming | PIN policy "always" (slot 9C) or touch policy "always" | Use slot 9A with PIN once |
| OpenVPN: `PKCS#11: Cannot get certificate object` | Card was removed / pcscd restarted | Re-plug; `pkcs11-pin-cache`; check `pcscd` logs |
| strongSwan: no certificates listed | `pkcs11` plugin not loaded | `swanctl --stats` / `charon` plugins list; check `load = yes` |

## Sources

1. OpenVPN 2.6 reference manual, OpenVPN Inc., https://openvpn.net/community-resources/reference-manual-for-openvpn-2-6/ — consulted 2026-12-21.
2. pkcs11-helper, https://github.com/OpenSC/pkcs11-helper — consulted 2026-12-21.
3. strongSwan documentation, "swanctl.conf" and "pkcs11 plugin", https://docs.strongswan.org/docs/latest/swanctl/swanctlConf.html — consulted 2026-12-21.
4. Libreswan wiki, NSS and smart cards, https://libreswan.org/wiki/ — consulted 2026-12-21.
5. J. A. Donenfeld, "WireGuard: Next Generation Kernel Network Tunnel", NDSS 2017, https://www.wireguard.com/papers/wireguard.pdf — consulted 2026-12-21.
6. wpa_supplicant example configuration (wpa_supplicant.conf), hostap project, https://w1.fi/cgit/hostap/plain/wpa_supplicant/wpa_supplicant.conf — consulted 2026-12-21.
7. NetworkManager settings reference, nm-settings-nmcli(5), "802-1x" setting, https://networkmanager.dev/docs/api/latest/nm-settings-nmcli.html — consulted 2026-12-21.
8. RFC 3748, Extensible Authentication Protocol (EAP), IETF, https://www.rfc-editor.org/rfc/rfc3748 — consulted 2026-12-21.
9. RFC 5216, The EAP-TLS Authentication Protocol, IETF, https://www.rfc-editor.org/rfc/rfc5216 — consulted 2026-12-21.
10. RFC 9190, EAP-TLS 1.3, IETF, https://www.rfc-editor.org/rfc/rfc9190 — consulted 2026-12-21.
11. IEEE 802.1X-2020, Port-Based Network Access Control, IEEE, https://standards.ieee.org/ieee/802.1X/7345/ — consulted 2026-12-21.
12. FreeRADIUS 3.x documentation, "EAP module", https://www.freeradius.org/documentation/freeradius-server/3.2.6/raddb/mods-available/eap.html — consulted 2026-12-21.
13. Blast-RADIUS (CVE-2024-3596), https://www.blastradius.fail/ — consulted 2026-12-21.
14. RFC 7296 (IKEv2) and RFC 7427 (Signature Authentication in IKEv2), IETF, https://www.rfc-editor.org/rfc/rfc7427 — consulted 2026-12-21.
