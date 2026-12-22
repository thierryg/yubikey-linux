# Terminology and Classification

The vocabulary of hardware cryptography is used loosely by vendors and the
press. A "hardware security key" is sometimes called a "personal HSM", a TPM
is called a "secure element", and a cloud key-management service is called an
"HSM" although customers never see any hardware. Loose terms lead to wrong
security decisions: an architect who believes a FIDO key is an HSM may try to
store a CA root key on it; one who believes a TPM is a smart card may expect
to move it between machines. This chapter fixes the vocabulary used in the
rest of the book and defines the reference taxonomy **Hardware Security
Modules & Devices (HSM/D)**.

## Core definitions

### Cryptographic module and cryptographic boundary

The most precise definition comes from FIPS 140-3 / ISO/IEC 19790:2012:

> A **cryptographic module** is "the set of hardware, software, and/or
> firmware that implements approved security functions and is contained
> within the cryptographic boundary." The **cryptographic boundary** is "an
> explicitly defined perimeter that establishes the boundary of all
> components of the cryptographic module."

Every device in this book is a cryptographic module in that sense. The
categories differ by *where* the boundary is drawn, *who* controls what
crosses it, and *what assurance* backs the claim that nothing secret crosses
it unintentionally.

### Hardware Security Module (HSM)

An **HSM** is a dedicated, physically protected cryptographic module whose
primary purpose is to generate, store and use cryptographic keys on behalf of
*other systems* (applications, servers, CAs, payment hosts), under an explicit
key-management policy enforced by the module itself. The strict sense used in
this book requires all of the following:

1. **Dedicated computing device** with its own processor(s), memory and
   firmware, not shared with general-purpose workloads.
2. **Physical protection** at least tamper-evident, and normally
   tamper-resistant or tamper-responsive (active zeroization of keys).
3. **Key management functions**: generation, import/export under wrapping
   keys, backup/restore, key usage attributes, destruction.
4. **Multiple roles** with separated duties (security officer, crypto user,
   auditor), often with **M-of-N quorum** authentication.
5. **General programmable API** for many keys and many clients (PKCS#11, JCE,
   CNG/KSP, OpenSSL provider, REST, vendor host commands).
6. **Audit logging** of security-relevant events.
7. **Assurance** by independent certification (FIPS 140-2/140-3 Level 2–4,
   Common Criteria EN 419 221-5, PCI PTS HSM, ANSSI qualification).

Throughput ranges from tens of signatures per second (USB HSM) to tens of
thousands of RSA-2048 signatures per second (enterprise network HSM).

### Secure Element (SE)

A **Secure Element** is a tamper-resistant single-chip microcontroller
(secure MCU), evaluated typically under Common Criteria with the Security IC
Platform Protection Profile (PP-0084) at EAL5+ or EAL6+ with AVA_VAN.5,
designed to host secrets and run small security applications (applets). Forms:

* **UICC / SIM / eSIM** (telecom);
* **embedded SE (eSE)** soldered in phones, wearables, cars;
* **smart card chip** in a plastic card body (ISO/IEC 7816 / 14443);
* **SE in a USB token** (YubiKey 5 uses an Infineon SLE 78 class secure MCU;
  Nitrokey 3 pairs an NXP LPC55 MCU with an NXP SE050 SE, verify per model);
* **I2C secure elements** for IoT (Microchip ATECC608, NXP SE050, Infineon
  OPTIGA Trust M, ST STSAFE-A).

An SE is a *component*. A product built around an SE (a smart card, a
security key) inherits the chip's physical resistance but adds its own
firmware, interfaces and attack surface.

### Trusted Platform Module (TPM)

A **TPM** is a security chip (or firmware) defined by the Trusted Computing
Group TPM 2.0 Library Specification (ISO/IEC 11889) that is **bound to one
platform**. Its purposes are *platform* integrity (measured boot via PCRs),
platform identity (Endorsement Key, Attestation Keys) and sealing data to a
platform state. A TPM is typically implemented on a secure element-class chip
(discrete TPM) but may be firmware in a CPU security processor (fTPM) or
pure software (swtpm). Key properties: not removable, slow (tens of
milliseconds per RSA operation), limited internal storage (keys are mostly
stored *outside* as wrapped blobs under the Storage Root Key), standardized
command set, no user-presence button.

### Smart card

A **smart card** is a credit-card-sized (ID-1, ISO/IEC 7810) or SIM-sized
(ID-000) plastic body embedding a secure element, accessed through contacts
(ISO/IEC 7816-3) or contactlessly (ISO/IEC 14443), speaking APDUs
(ISO/IEC 7816-4). Examples: PIV cards (NIST FIPS 201), the French CPS health
professional card, the German eID, national eID cards, the OpenPGP card.
Functionally, "smart card" names a form factor + protocol; the cryptographic
capability depends on the applets.

### Cryptographic token

A **cryptographic token** is the generic PKCS#11 term: any portable device
that appears as a *token* in a *slot* and holds keys/certificates, usually a
smart card chip behind a USB CCID interface (for example SafeNet eToken,
Nitrokey HSM 2, SmartCard-HSM USB). PKCS#11 also calls HSM partitions
"tokens", which is a source of confusion: in this book, "cryptographic token"
means the portable device class.

### Security key (hardware authenticator)

A **security key** is a portable *authenticator* whose primary purpose is
authenticating its holder to relying parties: FIDO U2F / FIDO2 credentials,
OTP, and, on multi-application keys, PIV and OpenPGP. The user is present (a
button or biometric sensor tests presence), the device serves one human, and
key management is minimal: credentials are created and deleted, rarely
exported, never backed up. YubiKey, Google Titan Security Key, Feitian
ePass/BioPass, SoloKeys, Nitrokey 3, Token2, Thetis, and others belong here.

### Secure enclave / Trusted Execution Environment (TEE)

A **TEE** is an isolated execution environment on a general-purpose processor
(ARM TrustZone, Intel SGX/TDX, AMD SEV-SNP, ARM CCA, RISC-V Keystone) that
protects code and data from the rich OS by hardware isolation and memory
encryption, but **shares** the die, the power supply, caches and often
micro-architectural state with untrusted software. A **secure enclave** in
Apple's sense is a dedicated security coprocessor on the SoC (Secure Enclave
Processor), closer to an integrated SE. GlobalPlatform defines the TEE
security level as protection against software attacks and *basic* hardware
attacks, explicitly below an SE (TEE Protection Profile GPD_SPE_021, verify
revision).

### Hardware password manager

A **hardware password manager** stores passwords or arbitrary secrets in a
dedicated device and *releases* them (typing them via HID keyboard or
displaying them) after user authentication: Mooltipass, OnlyKey, Nitrokey
Storage/Pro password safe, Ledger-like devices used as password vaults. The
defining difference from a security key is that the secret **leaves the
device** in clear at use time. These devices protect secrets *at rest* and
against remote theft of a database, not against a compromised host.

### Hardware secret managers

Generalizing the previous item, a **hardware secret manager** stores secrets
whose value must eventually be released (passwords, API tokens, disk
passphrases, seed phrases) and controls *when* and *to whom* they are released.
Hardware cryptocurrency wallets (which, unlike password managers, sign
transactions internally and are closer to security keys), YubiKey
static-password slots, and TPM-sealed secrets used by `systemd-cryptenroll`
belong to this family.

## Boundary semantics: "use" versus "release"

The single most useful question to classify a device is: **does the secret
ever leave the boundary in plaintext during normal operation?**

| Semantics | Meaning | Examples |
|---|---|---|
| Non-extractable use | Key used inside; only results (signature, decrypted session key, MAC) leave | HSM, FIDO credential, PIV key, OpenPGP card key, TPM key with `fixedTPM` |
| Wrapped export | Key may leave only encrypted under another key that also stays inside a module | HSM backup, YubiHSM 2 wrap export, SmartCard-HSM DKEK, TPM duplication |
| Sealed release | Secret released in plaintext to the host when a condition holds (PCR state, PIN, touch) | TPM `unseal` for LUKS, FIDO `hmac-secret` output, YubiKey challenge-response output |
| Plain release | Secret typed or displayed | Static password slot, hardware password manager |

The further down the table, the more the security depends on the host after
release.

## Reference taxonomy: Hardware Security Modules & Devices (HSM/D)

This book uses five families. A product can belong to several (a YubiKey 5 is
in families 1 and 2; a smart card holding a CA key may be used as a family 2
or a small family 3 device), but each *function* belongs to exactly one.

![HSM/D reference taxonomy (class view)](diagrams/02-taxonomy.svg)

### Family 1 — Authentication Devices

Purpose: prove the presence and identity of a human to a relying party.

| Sub-class | Protocols | Examples | Linux stack |
|---|---|---|---|
| 1.1 FIDO2 / WebAuthn authenticators | CTAP2.x over USB HID, NFC, BLE | YubiKey 5, Security Key NFC, Titan, Feitian, Nitrokey 3, SoloKeys, Token2 | libfido2, browsers, `pam_u2f`, OpenSSH `sk-*` keys, `systemd-cryptenroll --fido2-device` |
| 1.2 U2F-only authenticators | CTAP1/U2F | Older Security Key, early Titan, cheap U2F keys | libfido2 (CTAP1 fallback) |
| 1.3 OTP tokens | HOTP, TOTP (OATH), Yubico OTP, SecurID | YubiKey OTP slots, YubiKey OATH applet, Token2 TOTP cards, RSA SecurID | `ykman`, `yubikey-manager`, `pam_yubico`, `oathtool`, `pam_oath` |
| 1.4 Platform authenticators | Same protocols, built into a device | Windows Hello, Touch ID, Android, TPM-backed passkeys | Browser/OS only |

Assurance anchors: FIDO Authenticator Certification levels L1–L3+ (chapter 8).

### Family 2 — Cryptographic Devices

Purpose: hold *personal* private keys for signing, decryption and
authentication via a general cryptographic interface.

| Sub-class | Protocols / APIs | Examples |
|---|---|---|
| 2.1 OpenPGP tokens | OpenPGP card spec 3.4 over CCID | YubiKey (OpenPGP applet), Nitrokey Pro 2 / Start / 3, Gnuk, OpenPGP card v3 |
| 2.2 PIV smart cards | NIST SP 800-73-4/-5, FIPS 201-3 over CCID | YubiKey PIV, US government PIV/CAC cards, Thales IDPrime PIV |
| 2.3 Cryptographic tokens (PKCS#11 / PKCS#15) | ISO 7816-15 / PKCS#15, vendor PKCS#11 | SafeNet eToken 5110, Thales IDPrime, SmartCard-HSM, CPS card, national eID / qualified signature cards (QSCD) |

Linux stack: pcsc-lite + CCID driver, OpenSC (`opensc-pkcs11.so`), `ykcs11`,
GnuPG `scdaemon`, p11-kit, OpenSSL `pkcs11-provider`.

### Family 3 — Hardware Security Modules

Purpose: key management and cryptographic service for *systems*.

| Sub-class | Form factor | Examples (verify current models) |
|---|---|---|
| 3.1 USB HSM | USB device, PoE-less, single host | YubiHSM 2 / 2 FIPS, Nitrokey HSM 2 (smart-card class), Nitrokey NetHSM (network, open source) |
| 3.2 Network HSM (appliance) | 1U/2U appliance, Ethernet, TLS client protocol | Thales Luna Network HSM 7, Entrust nShield Connect XC / 5c, Utimaco u.trust Se-Series, Eviden Proteccio, Securosys Primus X, Futurex Vectera |
| 3.3 PCIe HSM | Plug-in card | Thales Luna PCIe HSM 7, Entrust nShield Solo XC / 5s, Utimaco CryptoServer Se PCIe, Marvell LiquidSecurity, IBM 4769 |
| 3.4 Payment HSM | Appliance with payment host command set | Thales payShield 10K, Utimaco Atalla AT1000, Futurex Excrypt |
| 3.5 Cloud HSM / HSM-as-a-service | Dedicated or pooled HSMs exposed by API | AWS CloudHSM, Azure Managed HSM / Cloud HSM, Google Cloud HSM, Thales Data Protection on Demand, Securosys CloudHSM |
| 3.6 Software HSM (test only) | Library | SoftHSM2, openCryptoki soft token, Kryoptic (not hardware; no physical boundary) |

### Family 4 — Trusted Platform Hardware

Purpose: root of trust *for a platform* (measurement, identity, sealing,
secure boot).

| Sub-class | Examples |
|---|---|
| 4.1 TPM 2.0 (discrete, firmware, virtual) | Infineon OPTIGA TPM SLB 9672, ST ST33TPHF, Nuvoton NPCT7xx, Intel PTT, AMD fTPM, swtpm |
| 4.2 Embedded / IoT Secure Elements | Microchip ATECC608B / TA100, NXP SE050 / EdgeLock, Infineon OPTIGA Trust M, ST STSAFE-A110 |
| 4.3 Hardware roots of trust / security processors | Google Titan M2 / OpenTitan, Microsoft Pluton, Apple Secure Enclave, Caliptra, AMD PSP, Intel CSME, ARM TrustZone-based TEEs |

### Family 5 — Hardware Secret Managers

Purpose: protect secrets that must ultimately be released.

| Sub-class | Examples |
|---|---|
| 5.1 Hardware password managers | Mooltipass, OnlyKey, Nitrokey password safe |
| 5.2 Static-secret slots | YubiKey static password, HMAC-SHA1 challenge-response (KeePassXC) |
| 5.3 Hardware wallets (seed vaults) | Ledger, Trezor, Coldcard (sign internally but are classified here for seed custody) |
| 5.4 Sealed-secret stores | TPM `seal`/`unseal`, FIDO2 `hmac-secret` / PRF for disk unlock |

## Why a YubiKey is not an HSM, and a YubiHSM 2 is

Both are small USB devices from the same vendor, both run firmware on a
secure microcontroller, and both can hold an ECC private key. The difference
is in purpose, interface and key management.

| Criterion (strict HSM definition) | YubiKey 5 | YubiHSM 2 |
|---|---|---|
| Serves | One human (holder) | Systems/applications (CA, signing server, KMS) |
| Interface | Fixed applets: FIDO, PIV, OpenPGP, OATH, OTP | Generic command set over USB (via `yubihsm-connector`), PKCS#11, KSP, OpenSSL engine/provider, `yubihsm-shell` |
| Key capacity | PIV: 24 slots; OpenPGP: 3 keys (+ attestation); FIDO: 25 or 100 discoverable credentials, unlimited non-discoverable | 256 objects of any type (asymmetric, wrap, HMAC, authentication keys, opaque objects) — 128 KB storage (verify) |
| Key backup | None by design (generate-on-card cannot be backed up; imported keys exist outside before import) | **Export under wrap key** (AES-CCM), M-of-N wrap key splitting at setup (`yubihsm-setup`) |
| Roles and policy | PIN, PUK, management key; touch policy | Up to 256 authentication keys with per-key *capabilities* and *delegated capabilities*, *domains* (16) |
| Audit | None | Tamper-evident audit log with forced-audit option |
| Session security | APDUs in clear on USB (SCP11 optional on 5.7, verify per applet) | Authenticated encrypted sessions (SCP03-derived) from the host application to the device |
| Throughput | Human-scale (one signature per touch) | Tens of operations per second (for example ECDSA P-256 in about 70–80 ms, RSA-2048 sign in about 140–170 ms; verify against the vendor's performance table) |
| Certification | FIPS 140-2 for 5 FIPS (5.4) / 140-3 target for 5.7 FIPS (verify) | YubiHSM 2 FIPS: FIPS 140-2 Level 3 (verify certificate number on CMVP) |
| Physical security | SE-grade tamper resistance | SE-grade tamper resistance (not tamper-responsive like an appliance) |

A YubiKey therefore satisfies criteria 1, 2 and partly 7 of the strict
definition but fails criteria 3 (key management), 4 (roles), 5 (general API)
and 6 (audit). It is an **authentication device and personal cryptographic
device** (families 1 and 2). The YubiHSM 2 satisfies criteria 1–6 and, in its
FIPS variant, 7. It is a **USB HSM** (family 3.1), albeit at the low end:
limited throughput, no tamper-responsive enclosure, no HA clustering in
hardware.

> **Note.** PIV's "management key" is sometimes cited as proof that a YubiKey
> has HSM-like roles. It is only an authentication key for card
> administration (3DES or AES-192 by default on firmware 5.7), not a policy
> engine; there is no per-key capability model.

## Distinguishing similar categories

### HSM vs Secure Element

* An SE is a **chip**; an HSM is a **system** (one or several processors,
  enclosure, sensors, firmware, network stack, management).
* SEs excel at physical attack resistance (EAL6+ chips resist laser fault
  injection and DPA with high attack potential) but are slow and small.
  Many HSMs *contain* SEs or smart cards for their administrator tokens.
* HSMs excel at throughput and key management, and their tamper-responsive
  envelope erases keys actively, which a passive SE cannot do without power.

### HSM vs TPM

* A TPM is **bound to a platform** and serves *that* platform's OS; an HSM
  serves many clients.
* TPM key hierarchies are fixed by the standard; HSM key hierarchies are
  policy-defined.
* A TPM is cheap (a few US dollars) and slow; TPM key storage is mostly
  *external* (wrapped blobs). A TPM can emulate a small HSM via
  `tpm2-pkcs11`, but without throughput, backup ceremonies or quorum.

### Smart card vs security key vs cryptographic token

These three are often the same silicon in a different body and protocol mix:

| | Smart card | Cryptographic token | Security key |
|---|---|---|---|
| Body | ID-1 card | USB stick | USB/NFC key fob |
| Reader | External CCID reader | Integrated CCID | Integrated (HID + optional CCID) |
| Primary protocol | APDU (7816-4) | APDU via CCID | CTAP over HID / NFC |
| Primary API | PKCS#11 / PC/SC | PKCS#11 | WebAuthn / libfido2 |
| User presence | No (PIN only) | No (PIN only) | Yes (button/biometric) |
| Typical use | ID, signature, logon | Signature, VPN, logon | Web/SSH authentication |

### TEE vs Secure Element vs HSM: assurance ladder

| Level | Device class | Typical attacker resisted |
|---|---|---|
| 0 | Software keystore (file, OS keyring) | None beyond OS access control |
| 1 | TEE (TrustZone, SGX, SEV-SNP) | Compromised OS; not physical attackers; vulnerable to micro-architectural side channels |
| 2 | Firmware TPM | Compromised OS; shares CPU die |
| 3 | Discrete TPM / embedded SE (EAL4+–EAL5+) | Compromised OS; moderate physical attacks; bus sniffing on dTPM is a known weakness |
| 4 | Smart card / security key SE (EAL5+–EAL6+, AVA_VAN.5) | High-potential physical attacks (laser, DPA), within a limited time and budget |
| 5 | HSM, FIPS 140-3 Level 3 | Physical tampering detected/responded; identity-based authentication |
| 6 | HSM, FIPS 140-3 Level 4 | Complete envelope protection, environmental failure protection, multi-factor authentication |

The ladder is about *physical and platform* attacks; it says nothing about API
misuse, which can defeat any level.

## Comparison tables

### Form factors and interfaces

| Class | Form factor | Host interfaces | Host-side protocol |
|---|---|---|---|
| FIDO security key | USB-A/C fob, nano, NFC, BLE | USB HID (usage page 0xF1D0), NFC ISO 14443-4, BLE GATT | CTAP1/CTAP2 |
| Multi-application key (YubiKey 5) | USB fob + NFC | HID FIDO, HID keyboard, CCID | CTAP2, APDU (PIV, OpenPGP, OATH), OTP typing |
| Smart card | ID-1 / ID-000 | ISO 7816-3 contacts, ISO 14443 | APDU over PC/SC |
| USB cryptographic token | USB stick | CCID (class 0x0B) | APDU over PC/SC |
| USB HSM | USB nano | USB vendor class (YubiHSM 2), CCID (Nitrokey HSM 2) | Vendor command set / APDU |
| PCIe HSM | PCIe card | PCIe | Vendor driver + client library |
| Network HSM | 1U/2U appliance | Ethernet (often 2–4 ports, some 10 GbE) | Vendor TLS/NTLS protocol, REST, KMIP |
| Cloud HSM | Service | HTTPS / vendor client | PKCS#11, JCE, KSP, REST |
| TPM 2.0 | LPC/SPI/I2C chip, firmware | TIS / CRB interfaces | TPM 2.0 command set via `/dev/tpmrm0` |
| Embedded SE | I2C/SPI chip | I2C, SPI, ISO 7816 | Vendor command set or APDU |

### Capacity, performance, certification and price class

Indicative values; verify against current data sheets (consulted
2026-12-21). Price classes avoid exact amounts: **A** below 100 EUR, **B**
100–1,000 EUR, **C** 1,000–10,000 EUR, **D** 10,000–50,000 EUR, **E** above
50,000 EUR or subscription.

| Class | Key capacity | RSA-2048 signatures/s | Typical certification | Price class | Typical use cases |
|---|---|---|---|---|---|
| FIDO security key | 25–100 discoverable credentials; unlimited non-resident | Not applicable (one per touch) | FIDO L1/L2; some FIPS 140-2/140-3 | A | Web SSO, SSH, phishing-resistant MFA |
| YubiKey 5 (PIV/OpenPGP) | 24 PIV slots, 3 OpenPGP keys | Around 1 (RSA-2048 sign in hundreds of ms, verify) | FIPS 140-2/140-3 (FIPS edition), CC on chip | A | Smart card logon, GPG, code signing for individuals |
| Smart card / USB token | Tens of keys (EEPROM 80–200 KB) | 1–5 | CC EAL4+/EAL5+, QSCD | A | eID, qualified signature, VPN |
| USB HSM (YubiHSM 2) | 256 objects | Around 5–10 (verify) | FIPS 140-2 L3 (FIPS model) | B | Small CA, code signing server, DNSSEC |
| Nitrokey NetHSM | Thousands (verify) | Tens to hundreds (verify) | None / in progress (verify) | B–C | Open-source network HSM |
| PCIe HSM | Thousands to unlimited (wrapped) | 1,000–20,000+ | FIPS 140-2/140-3 L3, some L4 | C–D | TLS offload, database TDE, high-volume signing |
| Network HSM | Thousands to unlimited (wrapped) | 1,000–20,000+ | FIPS 140-3 L3, CC EN 419 221-5, ANSSI QR (some) | D | PKI, eIDAS QTSP, DNSSEC, code signing, KMS |
| Payment HSM | Key blocks stored on host | Thousands of PIN translations/s | PCI PTS HSM, FIPS 140-2/140-3 L3 | D | PIN, EMV, card issuance |
| Cloud HSM | Thousands per cluster | Per-HSM figures similar to PCIe | FIPS 140-2/140-3 L3 (provider) | E (hourly) | Cloud-native PKI, KMS root |
| TPM 2.0 | 3–7 loaded objects, unlimited wrapped; NV a few KB | Around 1–10 | TCG certified, CC EAL4+, FIPS 140-2 L1/L2 (some) | A (on board) | Measured boot, disk sealing, device identity |
| Embedded SE | 10–16 key slots (ATECC608) to tens | ECC only on many parts | CC EAL6+ (SE050) | A | IoT identity, TLS client auth |

### Algorithm and API support by family

| Family | RSA | ECC (NIST) | Ed25519/X25519 | AES | PQC (as of 2026-12, verify) | Main APIs |
|---|---|---|---|---|---|---|
| FIDO keys | Rare (RS256 in some) | P-256 (ES256) | Ed25519 on many (YubiKey ≥5.2) | Internal only | Not in production keys | CTAP2/WebAuthn |
| OpenPGP tokens | Up to 4096 | P-256/384/521, Brainpool | Ed25519/X25519 (YubiKey ≥5.2.3) | Internal | No | OpenPGP card, `scdaemon` |
| PIV | 1024/2048 (3072/4096 on YubiKey ≥5.7) | P-256/P-384 | Ed25519/X25519 (YubiKey ≥5.7, vendor extension) | Management key | No | PIV, PKCS#11 |
| USB HSM (YubiHSM 2) | 2048/3072/4096 | P-224…P-521, K-256, Brainpool | Ed25519 | AES-CCM wrap, AES-ECB/CBC (≥2.3, verify) | No | PKCS#11, native |
| Network/PCIe HSM | Up to 8192/16384 | All common | Usually | Full | ML-KEM / ML-DSA / LMS on several (verify) | PKCS#11, JCE, CNG, REST, KMIP |
| TPM 2.0 | 2048 (3072 on newer) | P-256, P-384 (some BN-256) | No (spec defines EdDSA in newer revisions; little hardware support, verify) | AES-128/256 (CFB) | No | TPM2 TSS, `tpm2-pkcs11`, `tpm2-openssl` |

## Naming pitfalls

| Phrase you will meet | What it usually means | Correct term in this book |
|---|---|---|
| "Personal HSM" | Security key or smart card | Family 1/2 device |
| "Cloud HSM" for a KMS | Multi-tenant key service backed by HSMs | Cloud KMS (HSM-backed) |
| "Hardware wallet is an HSM" | Seed vault signing internally | Family 5.3 |
| "TPM is a secure element" | TPM chips are built on SE-class silicon | Family 4.1 (platform-bound) |
| "Secure enclave" (generic) | Any TEE | TEE unless Apple SEP-like dedicated core |
| "FIPS-certified YubiKey" | Only the FIPS Series, in FIPS-approved mode, firmware X | Validated module: model + firmware + configuration |
| "Software HSM" | SoftHSM2, KMS software | Not an HSM; test double |

## Choosing a class: decision flow

```text
Who uses the key?
├── A human, to log in            → Family 1 (FIDO2 key; OTP if legacy)
├── A human, to sign/decrypt      → Family 2 (OpenPGP / PIV token)
├── A server/application          → Family 3
│     ├── < 10 ops/s, one host    → USB HSM (YubiHSM 2, Nitrokey HSM 2)
│     ├── many hosts, HA          → Network HSM (cluster of 2+)
│     ├── payment/PIN             → Payment HSM (PCI PTS HSM)
│     └── cloud workloads         → Cloud HSM / HSM-backed KMS
├── The platform itself (boot, disk, device identity) → Family 4 (TPM, SE)
└── A secret that must be released (password, passphrase) → Family 5
```

## Sources

1. NIST, FIPS 140-3 "Security Requirements for Cryptographic Modules", 2019, <https://csrc.nist.gov/pubs/fips/140-3/final>, consulted 2026-12-21.
2. ISO/IEC 19790:2012, "Security requirements for cryptographic modules", <https://www.iso.org/standard/52906.html>, consulted 2026-12-21.
3. Trusted Computing Group, "TPM 2.0 Library Specification", <https://trustedcomputinggroup.org/resource/tpm-library-specification/>, consulted 2026-12-21.
4. GlobalPlatform, "TEE System Architecture" and "TEE Protection Profile", <https://globalplatform.org/specs-library/>, consulted 2026-12-21.
5. Eurosmart, "Security IC Platform Protection Profile with Augmentation Packages" (BSI-CC-PP-0084-2014), <https://www.commoncriteriaportal.org/pps/>, consulted 2026-12-21.
6. Yubico, "YubiKey 5 Series Technical Manual", <https://docs.yubico.com/hardware/yubikey/yk-tech-manual/>, consulted 2026-12-21.
7. Yubico, "YubiHSM 2 User Guide" and "Product Specifications", <https://docs.yubico.com/hardware/yubihsm-2/hsm-2-user-guide/>, consulted 2026-12-21.
8. NIST SP 800-73-4 / FIPS 201-3, Personal Identity Verification, <https://csrc.nist.gov/pubs/fips/201-3/final>, consulted 2026-12-21.
9. FIDO Alliance, "Client to Authenticator Protocol (CTAP) 2.1", <https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html>, consulted 2026-12-21.
10. g10 Code, OpenPGP Smart Card Application 3.4 specification, <https://gnupg.org/ftp/specs/OpenPGP-smart-card-application-3.4.1.pdf>, consulted 2026-12-21.
11. OASIS, "PKCS #11 Specification Version 3.1", <https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/pkcs11-spec-v3.1.html>, consulted 2026-12-21.
12. Nitrokey, NetHSM and Nitrokey 3 documentation, <https://docs.nitrokey.com/>, consulted 2026-12-21.
