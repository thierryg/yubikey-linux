# History of Hardware Cryptography

Hardware cryptography is the practice of confining keys and cryptographic
operations inside a physical boundary that the surrounding computer cannot
read. Every device discussed in this book, from a 20-gram USB security key
to a rack-mounted payment HSM, descends from a handful of ideas that appeared
between 1970 and 1990: keep the key in a box, make the box hard to open, and
let the outside world ask the box to *use* the key without ever *seeing* it.
This chapter traces those ideas through five threads that eventually merge:

1. banking and mainframe HSMs (Atalla, IBM, then the network HSM vendors);
2. smart cards and their mobile offspring (Moreno, Bull CP8, ISO/IEC 7816,
   SIM, EMV, JavaCard);
3. platform security chips (TCPA/TCG, TPM 1.1 to 2.0, firmware TPMs);
4. consumer authentication hardware (OTP tokens, YubiKey, U2F, FIDO2,
   passkeys, OpenPGP cards, Nitrokey);
5. on-die isolation (ARM TrustZone, Apple Secure Enclave, Intel SGX, AMD SEV)
   and finally cloud HSMs and the post-quantum transition.

Dates that the author could not confirm against a primary source are marked
"verify". Product generations and firmware versions are given as consulted on
2026-12-21.

## Before the microprocessor: cipher machines and key loaders

Military cryptography had been "hardware cryptography" for decades before the
term existed: rotor machines (Enigma, SIGABA, Hagelin) and later electronic
cipher equipment such as the NSA KW-26 (1950s) all embedded the algorithm in
hardware and treated the *key list* as the secret material distributed on
punched cards or paper. Two concepts from this era survive unchanged in modern
HSMs:

* **Key separation by physical medium.** Keys were carried separately from the
  equipment, by couriers, under two-person integrity rules. The modern key
  ceremony with split knowledge and dual control (chapter 7) is the direct
  descendant.
* **Fill devices.** Electronic key loaders (for example the KYK-13 and later the
  AN/CYZ-10 "Data Transfer Device") injected keys into cipher equipment
  through a dedicated connector. Payment "key loading devices" and the smart
  card holding an HSM's administrator key share play the same role today.

The civilian story starts when data communication meets money.

## Banking HSMs: Atalla and the PIN problem

In the early 1970s banks began to deploy automated teller machines (ATMs). A
customer's Personal Identification Number had to be verified somewhere, and
sending PINs in clear over leased lines or storing them in a mainframe
database was obviously unacceptable.

Mohamed M. Atalla, a former Bell Labs engineer known for his work on
silicon surface passivation and the MOSFET, founded **Atalla Corporation** in
1972 and introduced in 1973 a PIN security system commonly called the
**Atalla Box** (marketed as *Identikey*). The box encrypted PINs at the point
of entry and verified them inside a tamper-resistant enclosure, so that
neither the network nor the host computer ever saw a clear PIN. It is widely
considered the first commercial hardware security module. Atalla was
acquired by Tandem Computers in 1987, then passed to Compaq, HP and finally
Utimaco (2023, verify the exact closing date), which still sells the
"AT1000" family descended from it.

The Atalla design fixed several properties every payment HSM still has:

| Property | Atalla Box (1970s) | Modern payment HSM (for example Thales payShield, Utimaco Atalla AT1000) |
|---|---|---|
| Key that never leaves the device | Master key in battery-backed memory | Local Master Key (LMK) in tamper-responsive memory |
| Working keys outside the box | Encrypted under the master key | "Key blocks" (ANSI X9.143 / TR-31) wrapped under the LMK |
| Host interface | Command/response over a serial line | Command/response over TCP (host command set) |
| Tamper reaction | Erase the master key | Zeroize LMK, log, alarm |
| Algorithm | Proprietary, then DES (1977) | 3DES, AES, RSA, ECC |

The publication of the **Data Encryption Standard** (FIPS PUB 46, January
1977) gave the industry a common algorithm. Banking standards followed:
ANSI X9.8 for PIN management, ANSI X9.17 (1985) for wholesale key management
(and its famous X9.17 pseudo-random generator), and ANSI X9.24 for retail key
management including DUKPT (Derived Unique Key Per Transaction), invented in
the 1980s and still used in point-of-sale terminals.

## IBM and the mainframe cryptographic facility

IBM introduced cryptographic hardware for its mainframes in the late 1970s.
The **IBM 3845** and **IBM 3848** cryptographic units (circa 1977–1979,
verify the exact announcement dates) provided DES encryption as a channel-
attached peripheral controlled by the Programmed Cryptographic Facility and
later the Cryptographic Unit Support program. The important conceptual
contribution of IBM's work, published by Ehrsam, Matyas, Meyer and Tuchman in
the *IBM Systems Journal* (1978), is the **key hierarchy**:

* a **host master key** stored only inside the cryptographic facility;
* **key-encrypting keys** (KEKs) stored outside, enciphered under variants of
  the master key;
* **data keys** stored outside, enciphered under a KEK;
* **control vectors** (later, IBM CCA) binding a key's permitted usage to its
  encrypted form, so that a PIN key cannot be misused as a data key.

This is exactly the architecture of every modern HSM: one key stays inside,
everything else is wrapped. IBM's line continued with the Integrated
Cryptographic Feature (ICRF), the PCI Cryptographic Coprocessor, the
**IBM 4758** (1997, the first device validated at FIPS 140-1 Level 4, in
1998), the 4764, 4765, 4767, 4768 and 4769, sold on IBM Z as *Crypto Express*
adapters (CEX5S … CEX8S, verify the current generation). The IBM 4758 also
became the target of a famous academic result: Mike Bond and Ross Anderson
showed in 2001 that the **API** of the CCA firmware allowed key extraction
without touching the hardware ("API attacks"), a lesson that still drives the
design of PKCS#11 attribute policies (chapter 7).

## The smart card: Moreno, Bull CP8 and ISO/IEC 7816

### Invention

French inventor **Roland Moreno** filed in 1974 a patent for a portable
object containing memory with "inhibition means" protecting its contents; his
company Innovatron licensed it widely. In parallel, Helmut Gröttrup and
Jürgen Dethloff had filed related patents in Germany (1968–1970), and Kunitaka
Arimura in Japan (1970). Moreno's early devices were memory chips, not
processors.

The decisive step was taken at **CII-Honeywell-Bull** (later Bull) by
**Michel Ugon**, who in 1977 designed the **CP8** (*Circuit Portatif 8*) and
in 1979 the first microprocessor card combining a Motorola microcontroller
and EPROM, initially as a two-chip design, then integrated as a single chip
(the SPOM, *Self Programmable One-chip Microcomputer*, 1981). Bull's spin-off
Bull CP8 was later sold to Schlumberger (2001), whose card business became
Axalto, merged with Gemplus in 2006 to form **Gemalto**, acquired by
**Thales** in 2019.

France deployed microprocessor cards for its banking system (the *Carte
Bleue / CB* "puce" from 1984–1992, verify the exact rollout years) and the
*Télécarte* memory card for public phones (1983). These deployments made
France the first mass market for chip cards.

### Standardization

The ISO/IEC 7816 series turned a French invention into a global platform:

| Part | Subject | First edition |
|---|---|---|
| 7816-1 | Physical characteristics | 1987 |
| 7816-2 | Dimensions and location of contacts (C1–C8) | 1988 |
| 7816-3 | Electrical interface, ATR, T=0 / T=1 protocols | 1989 |
| 7816-4 | Organization, security and commands for interchange (APDUs, files) | 1995 |
| 7816-8 | Commands for security operations (PSO, signature) | 1998 |
| 7816-9 | Commands for card management | 2000 |
| 7816-15 | Cryptographic information application (PKCS#15 equivalent) | 2004 |

ISO/IEC 14443 (contactless proximity cards, 2001 onward) added the radio
interface later used by NFC security keys.

The **APDU** (Application Protocol Data Unit) defined in 7816-4 is the
command format still spoken today by PIV, OpenPGP card, FIDO over NFC and
every JavaCard applet:

```text
Command APDU:  CLA | INS | P1 | P2 | [Lc | data] | [Le]
Response APDU: [data] | SW1 | SW2        (9000 = success)
```

### EMV, SIM and JavaCard

* **SIM** — GSM (first networks 1991) put the subscriber's secret Ki into a
  removable smart card. Giesecke+Devrient delivered the first SIM cards to the
  Finnish operator Radiolinja in 1991. The SIM made the smart card the most
  widely deployed secure element on Earth (billions per year), and later
  evolved into the UICC (3G USIM), the embedded eUICC (eSIM, GSMA SGP.22) and
  the integrated iUICC.
* **EMV** — Europay, Mastercard and Visa published the EMV specification in
  1994–1996; it standardized chip payment cards and their offline
  authentication methods (SDA, DDA, CDA) based on RSA.
* **JavaCard** — Schlumberger demonstrated a Java-programmable card in 1996;
  Sun published Java Card 2.0 in 1997 and the platform became the standard
  way to run multiple *applets* on a secure element. **GlobalPlatform**
  (originating in Visa's Open Platform, 1999) standardized card content
  management: Issuer Security Domains, secure channel protocols (SCP01, SCP02,
  SCP03, later SCP11), loading and deleting applets. The YubiKey NEO, Nitrokey
  Pro's predecessors, most PIV cards and SmartCard-HSM all run on JavaCard or
  JavaCard-like platforms (chapter 3).

## Standard APIs: PKCS#11 and its peers

RSA Laboratories published the *Public-Key Cryptography Standards* from 1991.
**PKCS#11 v1.0 "Cryptoki"** appeared in April 1995 (verify the month) as a
vendor-neutral C API to "cryptographic tokens": smart cards, PCMCIA cards and
HSMs. Its object model (slots, tokens, sessions, objects with attributes such
as `CKA_SENSITIVE` and `CKA_EXTRACTABLE`) is used unchanged by every HSM and
security key on Linux today. Milestones:

| Version | Year | Notable additions |
|---|---|---|
| 1.0 | 1995 | Slots, tokens, sessions, RSA/DES mechanisms |
| 2.01 | 1997 | Extended object model |
| 2.10 | 1999 | Many new mechanisms |
| 2.20 | 2004 | ECC, AES, OTP extensions (later) |
| 2.30 | 2009 (draft) | Last RSA Labs version |
| 2.40 | 2015 | First OASIS standard (PKCS#11 TC formed 2012–2013) |
| 3.0 | 2020 | Profiles, `C_LoginUser`, EdDSA, ChaCha20, SHA-3, interfaces |
| 3.1 | 2023 | Clarifications, new mechanisms (verify) |
| 3.2 | 2025 (verify) | ML-KEM / ML-DSA / SLH-DSA mechanisms, `C_EncapsulateKey` (verify) |

Other APIs of the same generation: Microsoft **CryptoAPI** (1996) with
Cryptographic Service Providers, later **CNG** (Windows Vista, 2007) with Key
Storage Providers; Java **JCA/JCE** (1997–1999); PKCS#15 (1999) for the on-card
file structure; and the **PC/SC** specification (1996–1997), whose Linux
implementation *pcsc-lite* by David Corcoran (1998 onward) is still the
transport for every CCID device.

## FIPS 140 and the birth of certified modules

The U.S. government formalized requirements for cryptographic modules in
**FIPS 140-1** (January 1994) and created the **Cryptographic Module
Validation Program** (CMVP, run jointly by NIST and the Canadian CSE). FIPS
140-2 followed in May 2001 and FIPS 140-3 (based on ISO/IEC 19790) in 2019.
The four security levels, from "production-grade software" to
"tamper-responsive envelope with environmental failure protection", shaped
product lines (chapter 8). Europe developed ITSEC (1991) and, together with
North America, the **Common Criteria** (CC v2.0 1998, ISO/IEC 15408 1999),
which became the evaluation scheme for smart card chips.

## Network and PCI HSM vendors

From the 1990s onward general-purpose HSMs appeared, aimed at PKI and SSL
offload rather than PINs:

| Lineage | Key milestones |
|---|---|
| nCipher | Founded 1996 in Cambridge (UK); nShield line; acquired by Thales 2008; divested to Entrust in 2019 as a condition of the Thales–Gemalto merger ("Entrust nShield") |
| Chrysalis-ITS → SafeNet → Gemalto → Thales | Luna CA / Luna SA / Luna Network HSM; SafeNet acquired by Gemalto 2015; Gemalto by Thales 2019 ("Thales Luna") |
| Zaxus / Racal → Thales | RG7000, HSM 8000, then **payShield** payment HSMs |
| Utimaco | Founded 1983 in Germany; CryptoServer / SecurityServer, now **u.trust General Purpose HSM Se-Series**; acquired Atalla (2023, verify) |
| Bull / Atos → Eviden | **Proteccio** netHSM, French sovereign HSM with ANSSI qualification (chapter 8) |
| Futurex | Founded 1981 (USA); Excrypt and Vectera lines |
| Marvell (Cavium) | LiquidSecurity PCIe/network HSM adapters; basis of several cloud HSMs |
| Securosys | Swiss, founded 2014; Primus HSMs |
| IBM | 4758 → 4769 PCIe coprocessors, Crypto Express |

The 2000s also saw the first software emulators: **openCryptoki** (IBM, 2001)
and later **SoftHSM** (OpenDNSSEC project, 2008–2010), which let developers
test PKCS#11 applications without hardware.

## Trusted computing: TCPA, TCG and the TPM

In 1999 Compaq, HP, IBM, Intel and Microsoft founded the **Trusted Computing
Platform Alliance** (TCPA) to define a hardware root of trust soldered to PC
motherboards. TCPA published the TPM 1.1 specification (2001; revision 1.1b
in 2002–2003) and was succeeded in 2003 by the **Trusted Computing Group**
(TCG).

| Generation | Year | Characteristics |
|---|---|---|
| TPM 1.1b | 2002–2003 | RSA-2048, SHA-1, 16 PCRs, Endorsement Key, Storage Root Key |
| TPM 1.2 | 2003 (rev. 103 in 2011) | 24 PCRs, locality, monotonic counters, NV storage, DAA; ISO/IEC 11889:2009 |
| TPM 2.0 | Library spec 2014 (ISO/IEC 11889:2015) | Algorithm agility (SHA-256, ECC P-256, AES), hierarchies (platform, storage, endorsement), enhanced authorization policies, PCR banks |
| TPM 2.0 (later revisions) | 1.59 (2019), 1.83 (2024, verify) | Attached components, new commands, firmware update hardening |

The early TPM was politically controversial ("Palladium", Digital Rights
Management fears, 2002–2003). It became uncontroversial infrastructure once
it was used for BitLocker (Windows Vista, 2007), measured boot, and remote
attestation. **Microsoft's Windows 11 requirement for TPM 2.0 (2021)** made
the TPM ubiquitous on new PCs. TPMs exist in four implementations: discrete
(dTPM: Infineon SLB 9670, STMicro ST33, Nuvoton NPCT), integrated, firmware
(fTPM: Intel PTT in the CSME, AMD fTPM in the Platform Security Processor),
and software/virtual (swtpm for virtual machines). Microsoft **Pluton**
(announced 2020) integrates a security processor in the SoC die.

On Linux, TrouSerS implemented the TSS for TPM 1.2; the **tpm2-software**
project (tpm2-tss, tpm2-tools, tpm2-pkcs11, tpm2-openssl) became the
reference for TPM 2.0 from 2015–2017 onward, and the kernel resource manager
`/dev/tpmrm0` appeared in Linux 4.12 (2017).

## One-time-password tokens

Before public-key security keys, strong authentication meant **one-time
passwords**. Security Dynamics (later RSA Security) shipped the **SecurID**
time-synchronous token in the late 1980s (1986–1987, verify). Its algorithm
was proprietary, and in 2011 attackers breached RSA and stole seed-related
data, forcing the replacement of millions of tokens — a reminder that a
hardware token is only as safe as the vendor's seed database.

Open standards followed from the **Initiative for Open Authentication
(OATH)**: HOTP (RFC 4226, 2005), TOTP (RFC 6238, 2011) and OCRA (RFC 6287,
2011). The YubiKey's "OATH" applet and nearly all authenticator apps
implement these RFCs.

## Yubico and the YubiKey

### Origins (2007–2012)

**Yubico** was founded in 2007 in Stockholm by Stina Ehrensvärd and Jakob
Ehrensvärd, later headquartered in Palo Alto and Stockholm. The first
**YubiKey** (2008) was a deliberately minimal device: a USB HID *keyboard*
that, when its capacitive button was touched, typed a 44-character
**Yubico OTP** string (modhex-encoded, AES-128-encrypted counter data). It
needed no driver on any operating system because every OS supports USB
keyboards. This design decision explains why YubiKeys still present a
keyboard interface (chapter 3).

### Generations

| Generation | Year | Main new capabilities |
|---|---|---|
| YubiKey 1.x | 2008 | Yubico OTP via HID keyboard, one slot |
| YubiKey 2.x | 2009–2010 | Two configuration slots, HOTP, static password, challenge-response (HMAC-SHA1) |
| YubiKey NEO | 2012 | NXP SmartMX secure element with JavaCard, NFC, CCID: OpenPGP and PIV applets, OATH; U2F added 2014 |
| YubiKey NEO-n / Edge | 2013–2014 | Nano form factor, OTP-only Edge |
| Security Key (blue, FIDO U2F) | 2014 | U2F-only, launched with Google's U2F support |
| YubiKey 4 / 4 Nano / 4C | 2015–2016 | Infineon SLE 78-based design, RSA 4096 OpenPGP, PIV, ECC P-256/P-384, USB-C variant (4C) |
| YubiKey 4 FIPS (YubiKey FIPS Series) | 2018–2019 | FIPS 140-2 validated (overall Level 2, physical Level 3, verify); firmware 4.4.x |
| YubiKey 5 Series (5 NFC, 5 Nano, 5C, 5C Nano) | Sept 2018 | **FIDO2/CTAP2** with resident credentials, NFC on the 5 NFC, firmware 5.1 / 5.2 |
| YubiKey 5Ci | 2019 | USB-C plus Lightning connector |
| YubiKey 5C NFC | 2020 | USB-C with NFC |
| YubiKey Bio Series | Oct 2021 (verify) | Fingerprint sensor, FIDO2/U2F only (no OpenPGP / PIV / OTP in the FIDO edition) |
| YubiKey 5 FIPS Series | 2021–2022 (verify) | FIPS 140-2 validated firmware 5.4.x |
| YubiKey 5 Series firmware 5.7 | May 2024 | Yubico's own cryptographic library replaces Infineon's (which mitigates EUCLEAK), Ed25519/X25519 and RSA-3072/4096 in PIV, up to 100 discoverable credentials, CTAP 2.1 features, enterprise attestation, secure channel SCP11 |
| YubiKey 5 FIPS Series with firmware 5.7 | 2025 (verify) | Targeted at FIPS 140-3 (verify certificate status on the CMVP site) |
| Security Key Series (NFC, C NFC) | 2019 onward | FIDO2/U2F only, cheaper |

> **Note.** YubiKey firmware **cannot be updated** in the field; a security
> fix requires a new physical key. This is a deliberate design choice (no
> firmware update path means no firmware update attack surface), and it is
> why the firmware version printed by `ykman info` matters so much in later
> chapters.

YubiKey history includes two incidents covered in detail in chapter 4: the
**ROCA** vulnerability (2017) in Infineon's RSA key generation affecting
YubiKey 4 firmware 4.2.6–4.3.4 (Yubico advisory YSA-2017-01), and the
**reduced-randomness issue** of YubiKey FIPS Series firmware 4.4.2/4.4.4
(YSA-2019-02). In September 2024 NinjaLab published **EUCLEAK**, a
side-channel attack on the ECDSA implementation of Infineon's library,
affecting YubiKey 5 series before firmware 5.7 (YSA-2024-03).

## From U2F to FIDO2 and passkeys

### U2F (2014)

Google engineers working on phishing-resistant second factors partnered with
Yubico and NXP around 2011–2012. The **FIDO Alliance** was founded in 2012
(publicly launched in February 2013) by PayPal, Lenovo, Nok Nok Labs, Validity,
Infineon and Agnitio; Google, Yubico and NXP contributed the **Universal 2nd
Factor (U2F)** protocol, published as FIDO U2F 1.0 in December 2014. Chrome
supported U2F the same year; Google later reported that deploying security
keys to its 85,000+ employees eliminated successful phishing account takeovers
(Krebs on Security, 2018).

U2F introduced the core ideas reused by everything after it:

* a **per-origin key pair** generated on registration, so credentials cannot
  be correlated across sites;
* the **origin (AppID) bound into the signed data**, which defeats real-time
  phishing proxies;
* a **user-presence** test (touch);
* a **signature counter** to detect cloned authenticators;
* **attestation certificates** shared by batches of at least 100,000 devices
  to preserve privacy.

### FIDO2 and WebAuthn (2018–2019)

FIDO2 split the protocol into a browser API, **Web Authentication (WebAuthn)**
— a W3C Recommendation on 4 March 2019 (Level 2 in 2021, Level 3 in
progress) — and an authenticator protocol, **CTAP2** (Client To Authenticator
Protocol, 2018; CTAP 2.1 in 2021; CTAP 2.2 in 2023–2025, verify). CTAP2 added
CBOR encoding, **resident / discoverable credentials** (usernameless login),
**user verification** with a PIN or biometric, and extensions such as
`hmac-secret` (used by LUKS and `age` plugins on Linux). OpenSSH 8.2 (February
2020) added the `sk-ecdsa-sha2-nistp256@openssh.com` and
`sk-ssh-ed25519@openssh.com` key types backed by FIDO authenticators.

### Passkeys (2022 onward)

On 5 May 2022 Apple, Google and Microsoft jointly committed to supporting
"passkeys": discoverable FIDO credentials that may be **synchronized** across
a user's devices by a platform credential manager (iCloud Keychain, Google
Password Manager, Windows Hello, then third-party managers). Synced passkeys
trade the strict hardware binding of a security key for recoverability. The
distinction between **device-bound** passkeys (on a YubiKey) and **synced**
passkeys is central to the taxonomy of chapter 2. The FIDO Alliance
published the Credential Exchange Protocol/Format drafts in 2024–2025 to move
passkeys between managers (verify current status).

## OpenPGP cards, Gnuk and Nitrokey

The **OpenPGP Card** specification was written by Achim Pietig with g10 Code
(GnuPG's company). Version 1.0 appeared around 2003–2004, 2.0 in 2009, 3.0 in
2015 (ECC support) and 3.4 in 2019–2020 (verify exact years). The Free
Software Foundation Europe's Fellowship card (2005) popularized it. GnuPG's
`scdaemon` speaks the protocol to any compliant device.

Open-source implementations followed:

* **Gnuk** (2010 onward) by NIIBE Yutaka, an OpenPGP card implementation for
  STM32 microcontrollers, used in the FST-01 and early Nitrokey Start.
* **Crypto Stick** (2008), a German open-hardware USB OpenPGP token that was
  renamed **Nitrokey** around 2014–2015 (verify), with the Nitrokey Pro
  (OpenPGP card chip), Nitrokey Storage (encrypted storage), Nitrokey HSM
  (based on CardContact SmartCard-HSM), Nitrokey FIDO2 (based on SoloKeys
  firmware) and **Nitrokey 3** (2021–2022), whose firmware is written in Rust
  on the **Trussed** framework shared with SoloKeys Solo 2.
* **SoloKeys** (Solo 1, 2018 Kickstarter; Solo 2, 2021) — open-source FIDO2
  keys on NXP LPC55S69.
* **OpenSK** (Google, 2020) — Rust FIDO2 firmware for Nordic nRF52840.
* **CardContact SmartCard-HSM** (around 2012–2013) — a JavaCard-based "HSM in a
  card" with a PKCS#11 module in OpenSC and Device Key Encryption Key (DKEK)
  backup (chapter 7).

## On-die isolation: TrustZone, Secure Enclave, SGX and successors

| Technology | Introduced | Model |
|---|---|---|
| ARM TrustZone (Cortex-A) | 2004 (ARMv6 "Z" extensions, ARM1176JZ-S) | Two worlds (Secure / Normal) on the same cores; trusted OS (OP-TEE, Trusty, QSEE, Kinibi) |
| GlobalPlatform TEE specs | 2010 onward | TEE Client API, Internal Core API, Trusted Application model |
| Apple Secure Enclave | 2013 (A7, iPhone 5s) | Separate core with its own boot ROM, memory encryption engine and TRNG; stores Touch ID / Face ID templates and keys; later added as a T1/T2 chip in Macs (2016–2018) and integrated in Apple silicon |
| Intel SGX | 2015 (Skylake) | User-mode enclaves with encrypted memory (EPC); remote attestation; deprecated on client CPUs from 11th/12th generation (2021) and kept on Xeon |
| AMD SEV / SEV-ES / SEV-SNP | 2016 / 2017 / 2020 | Encrypted virtual machines (confidential VMs) |
| ARM TrustZone-M | 2016 (ARMv8-M) | TrustZone for microcontrollers (Cortex-M23/M33), used by Solo 2 / Nitrokey 3 class devices |
| Intel TDX | 2021–2023 | Trust Domains (confidential VMs) |
| ARM CCA (Realms) | 2021 (ARMv9) | Realm Management Extension |
| Google Titan M / M2 | 2018 / 2021 | Discrete security chip in Pixel phones; Titan C on Chromebooks |
| Android StrongBox | 2018 (Android 9) | Keystore backed by a discrete secure element |

On-die enclaves are *not* HSMs: they share power, clocks and micro-
architectural state with untrusted code, which is why a long series of
attacks (Foreshadow, Plundervolt, SGAxe, ÆPIC Leak, and the TEE.fail /
WireTap style memory-bus attacks of 2025, verify) affected them (chapter 4).

## Cloud HSMs

Cloud providers wrapped HSMs in APIs:

| Service | Launch | Notes |
|---|---|---|
| AWS CloudHSM (Classic) | 2013 | Dedicated SafeNet Luna SA appliances |
| AWS CloudHSM (current) | 2017 | Cluster of single-tenant HSMs based on Marvell LiquidSecurity, FIPS 140-2 Level 3, later FIPS 140-3 (verify), PKCS#11 / JCE / OpenSSL / KSP clients |
| AWS KMS | 2014 | Multi-tenant key management service backed by HSMs |
| Azure Key Vault | 2015 | Software and HSM-backed (Premium) keys |
| Azure Dedicated HSM | 2018 | Dedicated Thales Luna 7; announced retirement in favor of Azure Cloud HSM (verify the retirement date) |
| Azure Managed HSM | 2020–2021 | Single-tenant pools of Marvell HSMs |
| Azure Cloud HSM | 2024–2025 (verify) | Successor of Dedicated HSM |
| Google Cloud HSM (Cloud KMS) | 2018 | HSM protection level in Cloud KMS; Cloud External Key Manager (EKM) 2019–2020 |
| IBM Cloud Hyper Protect Crypto Services | 2019 (verify) | Based on IBM Crypto Express, FIPS 140-2 Level 4 |
| OVHcloud, Scaleway, Outscale | 2020s | European offerings, some based on Thales Luna or Eviden Proteccio (verify per provider) |

The cloud HSM shifted attention from physical attacks toward **tenancy,
custody and jurisdiction**: who controls the administrator credentials, the
backup keys and the firmware, and under which law. "Hold Your Own Key" (HYOK)
and "Bring Your Own Key" (BYOK) patterns, and the European sovereign cloud
debates (SecNumCloud in France, EUCS at the EU level), are direct
consequences.

## The post-quantum transition

Peter Shor's 1994 algorithm showed that a large quantum computer would break
RSA, finite-field Diffie–Hellman and elliptic-curve cryptography. For two
decades this was academic; then:

* 2016 — NIST launches the Post-Quantum Cryptography standardization process.
* 2019 — Google claims "quantum supremacy" on a 53-qubit Sycamore processor
  (a sampling task, not cryptanalysis).
* 2020 — NIST SP 800-208 standardizes stateful hash-based signatures (LMS,
  XMSS) and restricts them to hardware-protected implementations, an explicit
  role for HSMs.
* July 2022 — NIST selects CRYSTALS-Kyber, CRYSTALS-Dilithium, Falcon and
  SPHINCS+; the same summer SIKE, a round-4 candidate, is broken classically
  in about an hour.
* September 2022 — NSA publishes **CNSA 2.0** with a migration timeline
  ending around 2033–2035.
* 13 August 2024 — NIST publishes **FIPS 203 (ML-KEM)**, **FIPS 204 (ML-DSA)**
  and **FIPS 205 (SLH-DSA)**.
* November 2024 — NIST IR 8547 (initial public draft) proposes deprecating
  quantum-vulnerable algorithms by 2030 and disallowing them by 2035.
* March 2025 — NIST selects **HQC** as a backup KEM.
* April 2025 — **OpenSSL 3.5** (LTS) ships ML-KEM, ML-DSA and SLH-DSA, and
  makes the hybrid group X25519MLKEM768 a TLS default.
* 2025–2026 — HSM vendors ship PQC firmware (Thales Luna, Entrust nShield,
  Utimaco, Securosys and others announce ML-KEM / ML-DSA support; verify
  each vendor's current validated firmware), FN-DSA (FIPS 206) remains in
  draft (verify), and security-key vendors have not yet shipped PQC FIDO
  credentials in production as of the consultation date (verify).

Chapter 6 treats this transition in depth.

## Consolidated timeline

| Year | Event | Thread |
|---|---|---|
| 1972–1973 | Atalla Corporation founded; Atalla Box (Identikey) PIN security module | Banking HSM |
| 1974 | Roland Moreno's smart card patent | Smart card |
| 1977 | DES published (FIPS 46) | Algorithms |
| 1977–1979 | Michel Ugon / Bull CP8 microprocessor card | Smart card |
| c. 1977–1979 | IBM 3845 / 3848 cryptographic units (verify) | Mainframe HSM |
| 1978 | Ehrsam et al., IBM key management hierarchy | Key management |
| 1978 | RSA published (Rivest, Shamir, Adleman) | Algorithms |
| 1983–1984 | French Télécarte and banking chip cards | Smart card |
| 1985 | ANSI X9.17 wholesale key management | Banking |
| 1987 | ISO/IEC 7816-1; Tandem acquires Atalla | Smart card / HSM |
| 1991 | First GSM SIM (G+D for Radiolinja) | Smart card |
| 1994 | FIPS 140-1; Shor's algorithm; EMV draft | Certification / PQC |
| 1995 | PKCS#11 v1.0 | API |
| 1996 | nCipher founded; PC/SC; JavaCard demonstration | HSM / API |
| 1997–1998 | IBM 4758; first FIPS 140-1 Level 4 validation | HSM |
| 1999 | TCPA founded; Common Criteria becomes ISO/IEC 15408 | TPM / certification |
| 2001 | FIPS 140-2; AES (FIPS 197); Bond–Anderson API attacks | Certification / algorithms |
| 2003 | TCG founded; TPM 1.2 | TPM |
| 2004 | ARM TrustZone | TEE |
| 2005–2011 | HOTP (RFC 4226), TOTP (RFC 6238) | OTP |
| 2007–2008 | Yubico founded; first YubiKey | Security key |
| 2009 | OpenPGP card 2.0 (verify year) | OpenPGP |
| 2011 | RSA SecurID seed breach | OTP |
| 2012 | YubiKey NEO; FIDO Alliance founded | Security key |
| 2013 | Apple Secure Enclave (A7); AWS CloudHSM | TEE / cloud |
| 2014 | FIDO U2F 1.0; TPM 2.0 library specification | FIDO / TPM |
| 2015 | YubiKey 4; Intel SGX; PKCS#11 2.40 under OASIS | Security key / TEE / API |
| 2016 | NIST PQC process starts | PQC |
| 2017 | ROCA (CVE-2017-15361); new AWS CloudHSM | Attacks / cloud |
| 2018 | YubiKey 5 with FIDO2; Foreshadow; Azure Dedicated HSM; Google Cloud HSM | Security key / attacks / cloud |
| 2019 | WebAuthn W3C Recommendation; FIPS 140-3 approved; TPM-Fail; Minerva; YSA-2019-02 | FIDO / certification / attacks |
| 2020 | PKCS#11 3.0; OpenSSH 8.2 FIDO keys; SP 800-208 | API / FIDO / PQC |
| 2021 | Titan / NXP A700X side channel (NinjaLab); YubiKey Bio; Windows 11 requires TPM 2.0 | Attacks / security key |
| 2022 | Passkeys announcement; CNSA 2.0; NIST PQC selections | FIDO / PQC |
| 2023 | faulTPM | Attacks |
| 2024 | FIPS 203/204/205; YubiKey firmware 5.7; EUCLEAK; EUCC regulation; CRA adopted | PQC / security key / attacks / regulation |
| 2025 | HQC selected; OpenSSL 3.5 with PQC; EUCC applicable (27 February) | PQC / regulation |
| 2026 | FIPS 140-2 certificates move to the historical list (21 September 2026); CRA reporting obligations (11 September 2026) | Certification / regulation |

![Converging threads of hardware cryptography](diagrams/01-history-threads.svg)

## Lessons from fifty years

1. **The API is part of the boundary.** From the Bond–Anderson attacks on the
   IBM 4758 to PKCS#11 wrap/unwrap attacks, the most practical key extractions
   go through legitimate commands, not through the silicon.
2. **Shared silicon, shared fate.** A bug in one vendor library (Infineon
   RSALib for ROCA, Infineon ECDSA for EUCLEAK) propagates to every product
   built on it: national ID cards, TPMs, YubiKeys, HSM smart card readers.
3. **Non-updatable firmware is a trade-off,** not a flaw: it removes an attack
   path but turns every vulnerability into a hardware recall.
4. **Certification lags reality.** Products affected by ROCA and EUCLEAK held
   Common Criteria certificates; certification attests to a methodology at a
   point in time (chapter 8).
5. **Usability wins deployment.** The YubiKey succeeded because it pretended
   to be a keyboard; passkeys succeed because they synchronize. Each
   usability gain moves the security boundary, and engineers must know where
   it moved.

## Sources

1. "Mohamed M. Atalla", Computer History Museum and National Inventors Hall of Fame biography, <https://www.invent.org/inductees/mohamed-m-atalla>, consulted 2026-12-21.
2. Ehrsam, Matyas, Meyer, Tuchman, "A cryptographic key management scheme for implementing the Data Encryption Standard", IBM Systems Journal 17(2), 1978, <https://doi.org/10.1147/sj.172.0106>, consulted 2026-12-21.
3. Bond, Anderson, "API-Level Attacks on Embedded Systems", IEEE Computer, 2001, <https://www.cl.cam.ac.uk/~mkb23/research/API-Attacks.pdf>, consulted 2026-12-21.
4. ISO/IEC 7816 series, ISO, <https://www.iso.org/standard/77180.html> (7816-4:2020), consulted 2026-12-21.
5. OASIS PKCS#11 Technical Committee, <https://www.oasis-open.org/committees/pkcs11/>, consulted 2026-12-21.
6. NIST FIPS 140-1, 140-2, 140-3, Computer Security Resource Center, <https://csrc.nist.gov/publications/fips>, consulted 2026-12-21.
7. Trusted Computing Group, "TPM 2.0 Library", <https://trustedcomputinggroup.org/resource/tpm-library-specification/>, consulted 2026-12-21.
8. Yubico, "Our story" and product history, <https://www.yubico.com/about/>, consulted 2026-12-21.
9. Yubico Security Advisories YSA-2017-01, YSA-2019-02, YSA-2024-03, <https://www.yubico.com/support/security-advisories/>, consulted 2026-12-21.
10. Yubico, "YubiKey 5.7 Firmware Specifics", <https://docs.yubico.com/hardware/yubikey/yk-tech-manual/5.7-firmware-specifics.html>, consulted 2026-12-21.
11. FIDO Alliance, "FIDO U2F" and "FIDO2" specifications, <https://fidoalliance.org/specifications/>, consulted 2026-12-21.
12. W3C, "Web Authentication: An API for accessing Public Key Credentials Level 1", Recommendation, 4 March 2019, <https://www.w3.org/TR/2019/REC-webauthn-1-20190304/>, consulted 2026-12-21.
13. FIDO Alliance, "Apple, Google and Microsoft commit to expanded support for FIDO standard", 5 May 2022, <https://fidoalliance.org/apple-google-and-microsoft-commit-to-expanded-support-for-fido-standard-to-accelerate-availability-of-passwordless-sign-ins/>, consulted 2026-12-21.
14. g10 Code, "Functional Specification of the OpenPGP application on ISO Smart Card Operating Systems", <https://gnupg.org/ftp/specs/>, consulted 2026-12-21.
15. Gnuk project, <https://salsa.debian.org/gnuk-team/gnuk/gnuk>, consulted 2026-12-21.
16. Nitrokey, company history, <https://www.nitrokey.com/about>, consulted 2026-12-21.
17. Apple Platform Security Guide, "Secure Enclave", <https://support.apple.com/guide/security/secure-enclave-sec59b0b31ff/web>, consulted 2026-12-21.
18. AWS CloudHSM documentation, <https://docs.aws.amazon.com/cloudhsm/>, consulted 2026-12-21.
19. NIST, "Post-Quantum Cryptography: FIPS Approved", August 2024, <https://csrc.nist.gov/news/2024/postquantum-cryptography-fips-approved>, consulted 2026-12-21.
20. OpenSSL 3.5 release notes, <https://openssl-library.org/news/openssl-3.5-notes/>, consulted 2026-12-21.
21. Krebs on Security, "Google: Security Keys Neutralized Employee Phishing", July 2018, <https://krebsonsecurity.com/2018/07/google-security-keys-neutralized-employee-phishing/>, consulted 2026-12-21.
