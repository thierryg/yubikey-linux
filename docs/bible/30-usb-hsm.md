# USB Hardware Security Modules

A USB HSM is a hardware security module packaged as a peripheral: it plugs into
a single host, draws its power from the bus, and exposes a cryptographic API
(almost always PKCS#11, sometimes a native protocol as well) to processes on that
host. It sits between the smart card or security key, which protects one user's
credentials, and the network or PCIe HSM, which serves a whole data center.

This chapter studies the USB HSMs that a Linux engineer can realistically buy and
operate: Yubico YubiHSM 2, Nitrokey HSM 2, CardContact SmartCard-HSM, Thales Luna
USB HSM 7 and Entrust nShield Edge. It explains their internal architecture, their
access model, their Linux software stacks, how keys are backed up, and where each
one fits. It closes with a comparison and the author's ranking for a lab.

> **Note.** Prices, firmware versions and certificate numbers in this chapter
> were consulted on 2026-12-21. They drift quickly: always verify against the
> vendor's current data sheet and the NIST CMVP or Common Criteria portals.

## What makes a USB device an HSM

Many USB devices store keys. Few of them deserve the name HSM. The distinction is
functional, not marketing:

| Property | Security key (YubiKey, Nitrokey 3) | USB HSM (YubiHSM 2, Nitrokey HSM 2) |
|---|---|---|
| Primary user | One person | A service, an application, a CA |
| Typical keys | A handful per applet (PIV slots, OpenPGP slots, FIDO credentials) | Tens to hundreds of objects of many types |
| Access control model | PIN + touch per applet | Per-object capabilities, roles, domains, sessions |
| Key backup | Usually impossible by design (FIDO) or import-only | Designed in: wrapped export under a backup key |
| Audit | None or minimal | Audit log (YubiHSM 2) or vendor logging |
| Unattended operation | Discouraged (touch policy) | Expected (service account authenticates once) |
| API | CTAP2, PIV, OpenPGP card, OATH | PKCS#11, native SDK, sometimes JCE/CNG/KSP |
| Multiple administrators / M-of-N | No | Yes (key split ceremonies, multiple auth keys) |

A USB HSM is therefore a small key server: it accepts several authenticated
principals, enforces a policy per key, and lets the operator move keys between
devices in a controlled, wrapped form.

## Common architecture

All the devices in this chapter follow the same broad pattern, shown in the
figure below: a secure microcontroller or smart card chip holds the keys, a USB
transport carries commands (CCID APDUs or a vendor bulk/HID protocol), and a host
library translates PKCS#11 calls into those commands.

![Generic USB HSM software stack on Linux](diagrams/30-usb-hsm-stack.svg)

| Layer | YubiHSM 2 | Nitrokey HSM 2 / SmartCard-HSM | Luna USB HSM 7 | nShield Edge |
|---|---|---|---|---|
| Application API | PKCS#11, libyubihsm, python-yubihsm, KSP (Windows) | PKCS#11 (OpenSC or sc-hsm-embedded), Smart Card Shell, CSP/minidriver | PKCS#11 (Cryptoki), JCA/JCE, CNG/KSP, OpenSSL via Luna provider | PKCS#11, JCE, CNG/CAPI, nCore API |
| Host middleware | `yubihsm-connector` (HTTP) or direct USB backend | pcscd + CCID driver | Luna Client + kernel driver | nShield Security World software (hardserver) |
| Transport | Vendor USB bulk protocol | ISO/IEC 7816 APDUs over CCID | Proprietary USB | Proprietary USB |
| Secure processor | Secure microcontroller (vendor does not publish part number; verify) | Smart card chip running the SmartCard-HSM applet on JCOP | Thales Luna crypto module | Entrust nShield module |
| Key protection | Keys stored encrypted inside the device, never exported in clear | Keys stored in chip EEPROM, exportable only wrapped under the DKEK | Keys in the Luna partition, Luna cloning protocol for backup | Keys stored outside the module as Security World blobs encrypted under the module key |

The last row hides an important architectural split:

* **Keys-inside devices** (YubiHSM 2, SmartCard-HSM, Luna) keep every key in the
  device's own non-volatile memory. Capacity is bounded by on-chip storage, and
  backup requires an explicit wrapped export or cloning protocol.
* **Keys-outside devices** (nShield, a Security World design) keep only a
  module key and world keys inside. Application keys are stored on the host disk
  as blobs encrypted under the Security World key. Capacity is practically
  unlimited and backup is "back up the kmdata directory plus the administrator
  card set", but the trust model depends on the card sets.

## Yubico YubiHSM 2

### Overview

The YubiHSM 2 is a USB-A "nano" form factor HSM made by Yubico (Sweden / USA). It
sits flush in a USB port, which suits a server that lives in a rack. Three
variants exist (consulted 2026-12-21):

| Variant | Certification | Remarks |
|---|---|---|
| YubiHSM 2 | None (commercial) | Current product page lists firmware v2.4 |
| YubiHSM 2 FIPS (140-2) | FIPS 140-2 Level 3, NIST CMVP certificate 3916 (firmware 2.2.0) | Earlier FIPS model; check CMVP status, FIPS 140-2 certificates move to the historical list |
| YubiHSM 2 FIPS (140-3) | FIPS 140-3 Overall Level 3, NIST CMVP certificate 5302, validated 2026-06-03, sunset 2031-06-02 | Approved mode only when configured per section 11.1 of the Security Policy |

The author's draft gives an indicative price of about 650 EUR excluding VAT for
the standard YubiHSM 2; verify against the Yubico store, the FIPS models cost
more.

### Object model

Everything in a YubiHSM 2 is an **object** identified by a 16-bit ID and a type.
Each object carries a label, a set of **domains** (1 to 16), a **capabilities**
bitmask (what the object may do) and, for authentication keys, a set of
**delegated capabilities** (what objects created through this key may do).

| Object type | Purpose | Typical capabilities |
|---|---|---|
| Authentication key | Opens a session (symmetric, password-derived; or asymmetric on recent firmware) | `generate-asymmetric-key`, `sign-pkcs`, `export-wrapped`, `get-log-entries`... |
| Asymmetric key | RSA 2048/3072/4096, ECC (NIST P-224/256/384/521, secp256k1, Brainpool), Ed25519 | `sign-pkcs`, `sign-pss`, `sign-ecdsa`, `sign-eddsa`, `decrypt-oaep`, `derive-ecdh` |
| Wrap key | AES-CCM key used to export and import other objects wrapped | `export-wrapped`, `import-wrapped`, `wrap-data` |
| HMAC key | HMAC-SHA-1/256/384/512 | `sign-hmac`, `verify-hmac` |
| Symmetric key | AES-128/192/256 for ECB/CBC on firmware 2.3 and later (verify per firmware) | `encrypt-ecb`, `decrypt-cbc`... |
| OTP AEAD key | Yubico OTP validation (decrypt AEADs that hold OTP secrets) | `decrypt-otp`, `create-otp-aead` |
| Opaque object | Arbitrary data, commonly an X.509 certificate | `get-opaque` |
| Template | SSH certificate template | `sign-ssh-certificate` |

The capability model is the heart of the device. A signing key can be created
with `sign-pkcs` only, which means no authenticated principal, however
privileged, can ever ask the device to decrypt with it or export it, unless
`exportable-under-wrap` is also set.

> **Security.** Capabilities are fixed at object creation. Plan them in a
> written key ceremony: a key generated with `exportable-under-wrap` can leave
> the device (wrapped), one generated without it can never be backed up.

### Sessions and authentication

A client opens an authenticated, encrypted session with an authentication key.
The protocol is derived from GlobalPlatform SCP03: host and device exchange
challenges, derive session encryption and MAC keys from the long-term
authentication key, and every subsequent command is encrypted and MACed. The
device supports a fixed number of concurrent sessions (16 according to the
Yubico documentation; verify for your firmware).

![YubiHSM 2 session establishment](diagrams/30-yubihsm-session.svg)

The factory-default authentication key has ID 1 and the password `password`. The
first operation on a new device is to create real authentication keys and delete
key 1.

### Linux software stack

| Component | Package / project | Role |
|---|---|---|
| `yubihsm-connector` | yubihsm2-sdk (Yubico), Go program | Exposes the USB device as an HTTP service, default `127.0.0.1:12345`; needs udev rights to the USB device |
| `libyubihsm` | yubihsm-shell repository | C library; backends: HTTP (to connector) or direct USB (`yhusb://`) |
| `yubihsm-shell` | yubihsm-shell | Interactive and scriptable CLI |
| `yubihsm_pkcs11.so` | yubihsm-shell | PKCS#11 module; configured by `yubihsm_pkcs11.conf` (connector URL) and the PIN `KEYID_PASSWORD`, for example `0001password` |
| `yubihsm-setup` | yubihsm-setup (Rust) | Guided setup, M-of-N wrap key split, KSP and EJBCA presets |
| `python-yubihsm` | PyPI `yubihsm` | Python SDK, convenient for automation and tests |
| `yubihsm-auth` | yubihsm-shell + YubiKey | Stores the authentication key credential on a YubiKey (YubiHSM Auth applet) instead of on disk |

A minimal session with the shell:

```bash
# start the connector (systemd unit in the SDK, or by hand)
yubihsm-connector -d &
# open a session with the default auth key, create a real one, delete the default
yubihsm-shell -a put-authentication-key -p password \
  --authkey 1 -i 0x0002 -l admin --domains 1 \
  --capabilities all --delegated all --new-password 'S3cret-admin'
yubihsm-shell --authkey 2 -p 'S3cret-admin' -a delete-object -i 1 -t authentication-key
# generate an exportable-under-wrap EC signing key in domain 1
yubihsm-shell --authkey 2 -p 'S3cret-admin' -a generate-asymmetric-key \
  -i 0x0100 -l ca-signing -d 1 -c sign-ecdsa,exportable-under-wrap -A ecp384
```

PKCS#11 usage with OpenSC's `pkcs11-tool`:

```bash
cat > /etc/yubihsm_pkcs11.conf <<'EOF'
connector = http://127.0.0.1:12345
EOF
pkcs11-tool --module /usr/lib/x86_64-linux-gnu/pkcs11/yubihsm_pkcs11.so \
  --login --pin 0002S3cret-admin --list-objects
```

Python SDK:

```python
from yubihsm import YubiHsm
from yubihsm.objects import AsymmetricKey
from yubihsm.defs import CAPABILITY, ALGORITHM
from cryptography.hazmat.primitives import hashes

hsm = YubiHsm.connect("http://127.0.0.1:12345")
session = hsm.create_session_derived(2, "S3cret-admin")
key = AsymmetricKey.generate(session, 0x0200, "tls", 1,
                             CAPABILITY.SIGN_ECDSA, ALGORITHM.EC_P256)
signature = key.sign_ecdsa(b"hello", hash=hashes.SHA256())
session.close(); hsm.close()
```

### Backup, M-of-N and audit

* **Wrapped backup.** An AES wrap key is imported (with the same ID and
  value) into two or more YubiHSM 2 devices. Objects marked
  `exportable-under-wrap` are exported as AES-CCM blobs and imported into the
  peer. The wrap key itself can be split M-of-N with Shamir's secret sharing by
  `yubihsm-setup` (`ksp` or `ejbca` presets), so that no single custodian can
  reconstruct it.
* **Audit log.** The device keeps a circular log of operations with a hash
  chain. With "forced audit" enabled, the device refuses new operations when the
  log is full until a principal with `get-log-entries` drains it, which turns
  the device into a non-repudiable record.
* **Attestation.** The device can produce an X.509 attestation certificate for
  an asymmetric key it generated, signed by a device attestation key chained to
  a Yubico CA. This proves the key was generated inside a genuine YubiHSM 2.

### Typical uses

* Offline or semi-online root and intermediate CA keys (EJBCA, Smallstep
  step-ca, OpenSSL CA with the PKCS#11 provider, Microsoft AD CS through KSP).
* Code signing and package signing services (one key per product, a signing
  daemon authenticated by its own auth key with only `sign-*` capabilities).
* DNSSEC signing (OpenDNSSEC, Knot DNS, BIND with PKCS#11).
* SSH certificate authority (`sign-ssh-certificate` with a template object).
* Secrets bootstrap for HashiCorp Vault (seal wrap / auto-unseal through
  PKCS#11, an enterprise feature of Vault; verify for your edition).

### Limits

* Throughput is that of a small secure microcontroller: RSA-2048 signatures are
  counted in units to tens per second, not thousands (verify figures in the
  current data sheet before sizing).
* Limited storage (the data sheet states a fixed number of object slots and a
  total storage size; verify for the firmware generation).
* No tamper-responsive enclosure: the physical security derives from the secure
  microcontroller, which is why the FIPS validation is overall Level 3 only for
  the FIPS model and specific configuration.
* No high availability by itself: HA means several devices and wrapped
  replication, orchestrated by the application.

## Nitrokey HSM 2

### Overview

Nitrokey HSM 2 is made by Nitrokey GmbH (Berlin, Germany). It is a USB-A stick
containing a smart card chip that runs the **SmartCard-HSM** applet developed by
CardContact. Functionally it *is* a SmartCard-HSM in a Nitrokey enclosure, which
is why OpenSC drives both with the same `sc-hsm` driver.

| Item | Value (consulted 2026-12-21) |
|---|---|
| Form factor | USB-A stick, CCID class (driverless on Linux with pcsc-lite + libccid) |
| Algorithms | RSA up to 4096 bits (older chip generations: 2048; verify per batch), ECC (NIST and Brainpool curves up to 521/512 bits), AES 128/192/256, ECDH, CMAC |
| PKCS#11 | OpenSC `opensc-pkcs11.so`, or CardContact `sc-hsm-embedded` (`libsc-hsm-pkcs11.so`) |
| Other APIs | Smart Card Shell (Java scripting), Microsoft minidriver, CSP |
| Platforms | Linux, Windows, macOS, BSD |
| Backup | Device Key Encryption Key (DKEK), optionally split into n shares with m-of-n threshold |
| Access control | SO-PIN (16 hex digits) and user PIN; optional public-key authentication (n-of-m) ; key domains |
| Chip certification | The underlying secure chip carries a Common Criteria certificate (chip level, EAL5+ per vendor); the complete product is not FIPS or CC certified as an HSM (verify) |
| Price | 99 EUR on the official pricelist, 109 EUR on some Nitrokey pages; resellers around 105 EUR; VAT status not stated |

### DKEK and key domains

The DKEK is a 256-bit AES key that wraps every key exported from the device.
During initialization the operator sets the number of DKEK shares. Each share is
generated on a workstation, stored in a password-encrypted file, and imported
into every device that must share keys. Once all shares are imported, the device
computes the DKEK as the XOR of the shares and its key check value (KCV) can be
compared between devices.

Key domains (introduced in later SmartCard-HSM firmware) extend the concept: a
device can hold several independent DKEKs, so keys belonging to different
domains can be backed up to different custodians.

```bash
# initialize with 2 DKEK shares; default SO-PIN in Nitrokey documentation
sc-hsm-tool --initialize --so-pin 3537363231383830 --pin 648219 --dkek-shares 2
sc-hsm-tool --create-dkek-share dkek-share-1.pbe
sc-hsm-tool --create-dkek-share dkek-share-2.pbe
sc-hsm-tool --import-dkek-share dkek-share-1.pbe
sc-hsm-tool --import-dkek-share dkek-share-2.pbe
# generate an EC key and wrap it out for backup
pkcs11-tool --module opensc-pkcs11.so -l --keypairgen --key-type EC:secp384r1 \
  --id 10 --label root-ca
sc-hsm-tool --wrap-key root-ca.bin --key-reference 1 --pin 648219
```

> **Warning.** `3537363231383830` and `648219` are the documented defaults.
> Change them immediately after initialization (`sc-hsm-tool --change-pin`,
> `pkcs11-tool --change-pin` and `--so-pin`). The SO-PIN unblocks the user PIN;
> losing it leaves only a full re-initialization, which erases all keys.

### Device authentication and attestation

Each SmartCard-HSM carries a **device certificate** (a card verifiable
certificate chained to CardContact's device issuer CA). When the device
generates a key, it can emit a certificate signing request signed with the
device key, which proves to a CA that the key was generated inside a genuine
SmartCard-HSM. This mechanism is used by CardContact's remote key management
(PKI-as-a-Service) and by the Smart Card Shell scripts.

### Where it fits

Nitrokey HSM 2 is the cheapest real HSM-class device on the market and has
excellent open-source support (OpenSC, sc-hsm-embedded). It is ideal for an
offline root CA in a lab or small organization, for DNSSEC, and for learning
PKCS#11. Its limits are performance (a few RSA-2048 signatures per second, verify
in the data sheet), small storage (the chip EEPROM holds tens of RSA keys or a few
hundred EC keys depending on sizes; verify) and the absence of an HSM-level
certification.

## CardContact SmartCard-HSM

CardContact Systems GmbH (Minden, Germany) designs the SmartCard-HSM applet and
sells it in several form factors (consulted 2026-12-21; verify current catalog):

| Form factor | Description | Typical use |
|---|---|---|
| ID-1 smart card (contact, some versions dual interface) | Classic card for any CCID reader | Employee cards, CA operator cards |
| USB token | Card chip in a USB stick (the Nitrokey HSM 2 is an OEM variant) | Offline CA, code signing |
| MicroSD | Secure element in a MicroSD card, exposed to the host as a card | Mobile and embedded devices |
| Embedded module / chip | For integration on a board | Appliances, IoT gateways |

Key features beyond the Nitrokey description:

* **Public key authentication (n-of-m).** Instead of a PIN, the device can be
  configured so that a quorum of registered public keys (held on other smart
  cards) must authenticate before use: a hardware-enforced multi-person rule.
* **Remote key management.** Through the PKI-as-a-Service portal and Smart
  Card Shell, a central administrator can initialize devices, generate keys and
  issue certificates over a secure channel to a remote device.
* **Secure messaging** (ISO/IEC 7816-4 SM) between host and device to protect
  the PIN and data against a sniffing reader.
* **Open-source middleware.** `sc-hsm-embedded` is a lightweight PKCS#11 and
  CT-API library maintained by CardContact for embedded Linux.

## Thales Luna USB HSM 7

### Overview

The Luna USB HSM 7 is the portable member of the Thales Luna 7 family (Thales,
France; the Luna line comes from SafeNet, acquired by Gemalto and then Thales).
It shares the Luna 7 cryptographic module, firmware and client software with the
Luna Network HSM 7 and the Luna PCIe HSM 7, and is designed for offline root of
trust: offline root CA keys, key ceremonies and transport of key material
between sites.

| Item | Value (consulted 2026-12-21) |
|---|---|
| FIPS validation | FIPS 140-3 Level 3, NIST CMVP certificate 4962 ("Thales Luna G7 Cryptographic Module", sunset 2027-02-06), recommended validated USB firmware 7.7.3 |
| Latest firmware | 7.9.2 (February 2026); its validation status is not stated in the release notes: verify |
| Authentication | Password authentication or multi-factor "trusted path" authentication with the Luna PED and PED keys (iKeys), quorum M-of-N |
| APIs | PKCS#11 (`libCryptoki2_64.so`), Java (JCA/JCE), Microsoft CNG/KSP, OpenSSL integration, Luna REST for network models only |
| Backup | Luna Backup HSM 7 or cloning to another Luna partition (cloning protocol between Luna modules only) |
| Display | The author's draft mentions an integrated display; the Thales data sheet should be checked (multi-factor authentication is normally carried by the external Luna PED, which has the keypad and display) |

### Luna concepts that carry over

* **Partitions.** The HSM is divided into an administrative (SO) partition and
  application partitions, each with its own crypto officer and crypto user
  roles.
* **PED authentication.** In "multi-factor quorum" mode, the PIN entry
  device holds the authentication secrets on physical PED keys and can require
  M-of-N keys, so no administrator types a password on the host.
* **Cloning.** Keys move only between Luna devices that share a cloning
  domain, never in a format another vendor can read. This is a strong control
  and a strong lock-in.

### Where it fits

The Luna USB HSM 7 is the right choice when the online infrastructure already
uses Luna Network HSMs: the offline root CA lives on the USB HSM and the issuing
CAs on network HSMs, with one client, one set of procedures and one
certification lineage. Price is on quotation (several thousand euros; verify) and
the software is proprietary.

## Entrust nShield Edge

The nShield Edge is Entrust's USB HSM (heritage: nCipher, owned by Thales from 2008
and sold to Entrust in 2019 as a condition of the Thales-Gemalto merger). It is a desktop USB unit with
an **integrated smart card reader** used for the Security World card sets.
Entrust's product page states FIPS 140-2 Level 2 and Level 3 variants (consulted
2026-12-21); no end-of-sale notice for the Edge was found, unlike the Solo XC and
Connect XC (end of sale 2025-10-31, end of maintenance 2027-12-31). Check the
Entrust lifecycle page before buying.

| Item | Value |
|---|---|
| Architecture | Security World: keys stored on host as encrypted blobs under the world key |
| Authentication | Administrator Card Set (ACS) and Operator Card Set (OCS), K-of-N, on smart cards read by the integrated reader |
| APIs | PKCS#11, JCE (nCipherKM), CNG/CAPI, nCore |
| Software | nShield Security World software (hardserver daemon), Linux and Windows |
| Performance | Low (entry-level; the data sheet gives a few transactions per second for RSA-2048; verify) |
| Use | Offline root CA, low-volume signing, development environment for nShield Connect and Solo deployments |

The Edge uses the same Security World as the network (Connect, 5c) and PCIe (Solo,
5s) models, so keys can be shared between them: the Edge can be the offline root
of an nShield estate.

## Operations on Linux

### udev and permissions

| Device | USB ID | Access path | Rule needed |
|---|---|---|---|
| YubiHSM 2 | `1050:0030` | libusb (connector or `yhusb://`) | Yes: grant the connector user access, for example `SUBSYSTEM=="usb", ATTRS{idVendor}=="1050", ATTRS{idProduct}=="0030", OWNER="yubihsm-connector"` |
| Nitrokey HSM 2 | `20a0:4230` | pcscd via CCID | No: pcscd runs with access; polkit rules of pcsc-lite control which users may talk to pcscd |
| SmartCard-HSM card/token | CCID reader IDs | pcscd | No |
| Luna USB HSM 7 | Thales IDs (see Luna Client documentation) | Luna kernel driver / client | Installed by the Luna Client |
| nShield Edge | Entrust IDs | hardserver | Installed by Security World software |

### Monitoring checklist

* Device presence (`lsusb`, `pcsc_scan`, `yubihsm-shell -a get-device-info`).
* Remaining storage and object count.
* Audit log level (YubiHSM 2 `get-log-entries`), and alert if forced audit is
  close to blocking.
* PIN retry counters (`pkcs11-tool --list-slots` shows the token flags
  `CKF_USER_PIN_COUNT_LOW` and `CKF_USER_PIN_LOCKED`).
* Firmware version against the version on the certificate.

## Comparison

### Functional comparison

| Criterion | YubiHSM 2 | Nitrokey HSM 2 | SmartCard-HSM | Luna USB HSM 7 | nShield Edge |
|---|---|---|---|---|---|
| Vendor (country) | Yubico (Sweden/USA) | Nitrokey (Germany) | CardContact (Germany) | Thales (France) | Entrust (USA/UK) |
| Form factor | USB-A nano | USB-A stick | Card, USB, MicroSD, module | USB desktop unit | USB desktop unit with card reader |
| RSA | 2048-4096 | up to 4096 (verify) | up to 4096 (verify) | up to 8192 (verify) | up to 8192 (verify) |
| ECC | NIST, secp256k1, Brainpool | NIST, Brainpool | NIST, Brainpool | NIST, Brainpool, others | NIST, Brainpool, others |
| EdDSA | Ed25519 | No (verify for latest firmware) | No (verify) | Yes (Luna 7.x) | Yes (recent firmware; verify) |
| AES | Yes (wrap, ECB/CBC on 2.3+) | Yes | Yes | Yes | Yes |
| HMAC | Yes | CMAC (verify HMAC) | CMAC | Yes | Yes |
| PQC | No (verify roadmap) | No | No | Firmware 7.9 announces PQC (verify) | nShield 5 has ML-KEM/ML-DSA/SLH-DSA from firmware 13.8; Edge: verify |
| PKCS#11 | Yubico module | OpenSC / sc-hsm-embedded | OpenSC / sc-hsm-embedded | Luna Cryptoki | nShield Cryptoki |
| Open-source host stack | Yes | Yes | Yes | No | No |
| Backup | Wrap keys, M-of-N wrap split | DKEK shares, key domains | DKEK shares, key domains | Backup HSM / cloning | Security World blobs + ACS |
| Audit log | Yes, forced audit | No | No | Yes | Yes |
| Attestation | Yes (Yubico CA) | Device CVC | Device CVC | Yes | Yes (KCV / warrants) |
| Certification | FIPS 140-3 L3 (FIPS model, cert 5302) | Chip CC only | Chip CC only | FIPS 140-3 L3 (cert 4962) | FIPS 140-2 L2/L3 per vendor |
| Indicative price | ~650 EUR excl. VAT (author; verify) | 99-109 EUR | On request (verify) | On quotation | On quotation |

### Lab ranking

The author's ranking for a GNU/Linux engineering lab, with the reasoning:

| Rank | Device | Why |
|---|---|---|
| 1 | Nitrokey HSM 2 | Cheapest real HSM-class device, fully open-source stack (OpenSC), teaches PKCS#11, DKEK backup and n-of-m, enough for an offline lab CA |
| 2 | YubiHSM 2 | Richest object and capability model, audit log, attestation, Python SDK; FIPS 140-3 variant available for production |
| 3 | SmartCard-HSM | Same applet as rank 1 in many form factors; remote key management and public-key authentication for advanced scenarios |
| 4 | Luna USB HSM 7 | Professional, certified, but proprietary, expensive and meaningful mostly inside a Luna estate |

The nShield Edge is in the same position as the Luna USB HSM 7: buy it to
complement an nShield estate, not as a standalone lab device.

## Sources

1. Yubico, "YubiHSM 2 Series" product pages and store, https://www.yubico.com/products/hardware-security-module/ , consulted 2026-12-21.
2. Yubico, "YubiHSM 2 user guide and command reference", https://docs.yubico.com/hardware/yubihsm-2/hsm-2-user-guide/ , consulted 2026-12-21.
3. Yubico, "Yubico achieves FIPS 140-3 validation for YubiHSM 2 FIPS" (press release, 2026-06-04), https://www.yubico.com/press-releases/yubico-achieves-fips-140-3-validation-for-yubihsm-2-fips-strengthening-hardware-root-of-trust-for-critical-infrastructure/ , consulted 2026-12-21.
4. NIST CMVP, Certificate 5302 (YubiHSM 2 Cryptographic Module), https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5302 , consulted 2026-12-21.
5. NIST CMVP, Certificate 3916 (YubiHSM 2, firmware 2.2.0), https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/3916 , consulted 2026-12-21.
6. Yubico, yubihsm-shell and yubihsm-connector repositories, https://github.com/Yubico/yubihsm-shell , consulted 2026-12-21.
7. Nitrokey, "Nitrokey HSM 2" shop and documentation, https://shop.nitrokey.com/shop/nkhs2-nitrokey-hsm-2-7 and https://docs.nitrokey.com/hsm/ , consulted 2026-12-21.
8. OpenSC project, "SmartCardHSM" wiki and `sc-hsm-tool` manual, https://github.com/OpenSC/OpenSC/wiki/SmartCardHSM , consulted 2026-12-21.
9. CardContact Systems, "SmartCard-HSM", https://www.smartcard-hsm.com/ , consulted 2026-12-21.
10. CardContact, sc-hsm-embedded, https://github.com/CardContact/sc-hsm-embedded , consulted 2026-12-21.
11. Thales, "Luna USB HSM 7 Customer Release Notes", https://www.thalesdocs.com/gphsm/luna/7/docs/usb/Content/CRN/Luna/CRN.htm , consulted 2026-12-21.
12. NIST CMVP, Certificate 4962 (Thales Luna G7 Cryptographic Module), https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/4962 , consulted 2026-12-21.
13. Entrust, "nShield Edge" product page and data sheet, https://www.entrust.com/products/hsm/nshield-edge , consulted 2026-12-21.
14. Entrust, "nShield XC migration" (end-of-sale notice), https://www.entrust.com/products/hsm/nshield-xc-migration , consulted 2026-12-21.
15. Entrust, "nShield 5 HSMs post-quantum algorithm support now CAVP certified" (blog, 2025-09), https://www.entrust.com/blog/2025/09/entrust-nshield-5-hsms-post-quantum-algorithm-support-now-cavp-certified , consulted 2026-12-21.
