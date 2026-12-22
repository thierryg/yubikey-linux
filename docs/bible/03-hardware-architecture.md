# Hardware and Software Architecture

This chapter opens the boxes classified in chapter 2. It goes from the silicon
of a secure microcontroller up to the firmware of a network HSM cluster, and
from the USB descriptors of a security key to the trust boundaries used to
model threats. The same architectural vocabulary is used later for attacks
(chapter 4) and for key management (chapter 7).

## The secure microcontroller

Almost every device of families 1, 2 and 4 (and the administrator smart cards
of family 3) is built on a **secure microcontroller** (secure MCU), also
called a security IC or secure element chip. Major suppliers are Infineon
(SLE 78, SLC 37/38 "Integrity Guard"), NXP (SmartMX2/SmartMX3, P71, SE050),
STMicroelectronics (ST31, ST33), Samsung (S3FV/S3K series) and Microchip (for
lower-assurance CryptoAuthentication parts).

![Secure microcontroller block diagram](diagrams/03-secure-mcu.svg)

### Building blocks

| Block | Typical implementation | Security role |
|---|---|---|
| CPU | 16-bit legacy (80251, SC300) or 32-bit ARM SecurCore SC000/SC300, Cortex-M33/M35P with TrustZone-M | Dual-CPU lockstep on Infineon Integrity Guard (both cores compute, results compared) to detect faults; encrypted internal data paths |
| Symmetric coprocessor | AES-128/256, 3DES engines | Constant-time, masked, often with random dummy rounds |
| Public-key coprocessor | Modular arithmetic accelerator (for example Infineon "Crypto@2304T", NXP "FAME") for RSA up to 4096 bits and ECC up to 521 bits | Large-integer multiply-accumulate with blinding support |
| Hash accelerator | SHA-1/SHA-2, sometimes SHA-3 | Integrity, HMAC |
| TRNG | Physical noise source (ring oscillator jitter, metastability) + online health tests + DRBG | Key generation, nonces, masking randomness |
| ROM | Mask ROM with boot loader and sometimes the OS | Immutable root of trust |
| NVM | EEPROM (legacy, 100–500 k write cycles), Flash, or SOLID FLASH (Infineon) / RRAM in newer nodes | Keys, applets, counters; usually encrypted and integrity-protected |
| RAM | 4–32 KB (smart cards) to hundreds of KB | Scrambled/encrypted, cleared on reset |
| MPU / MMU | Memory protection unit, firewall between OS and applets | Applet isolation, prevents rogue code from reading keys |
| Memory encryption | Address and data scrambling with per-chip/per-boot keys | Defeats probing of buses and memory cells |
| Sensors | Voltage, frequency, temperature, light, glitch detectors | Trigger reset or "security alarm" on out-of-spec conditions |
| Active shield | Meshed top metal layers with signals checked at runtime | Detect FIB edits and microprobing |
| Interfaces | ISO 7816 UART, ISO 14443 RF front end, SPI, I2C, USB full-speed (on some newer parts) | External communication; USB tokens often use a second, non-secure MCU as USB bridge |

### Security mechanisms at chip level

1. **Encrypted buses and memories.** Data is never present in clear on long
   wires; each memory uses its own key, sometimes rotated per session.
2. **Glue logic and design obfuscation.** Synthesized "sea of gates" layouts
   without recognizable blocks hinder reverse engineering.
3. **Dual-rail / redundant computation** for fault detection (chapter 4).
4. **Error detection codes** on registers and memories.
5. **Clock jitter and random wait states** to desynchronize side-channel
   traces.
6. **Life-cycle fuses**: test mode irreversibly disabled after wafer test; the
   chip moves from *manufacturing* to *personalization* to *user* states.

Certification: the chip ("Security IC Platform") is evaluated against
PP-0084 at EAL5+/EAL6+ with AVA_VAN.5. The crypto library (RSA, ECC) is often
evaluated together with the chip; this is exactly where ROCA and EUCLEAK lived
(chapter 4).

### Two-chip vs single-chip tokens

Many USB tokens combine a **general-purpose MCU** (USB stack, button, LED,
sometimes FIDO logic) with an **SE** that holds keys:

| Design | Examples | Trade-offs |
|---|---|---|
| Single secure MCU with native USB | YubiKey 5 (Infineon secure MCU with USB), Feitian ePass FIDO (verify) | Smallest attack surface; firmware often non-updatable |
| General MCU + SE over I2C/ISO 7816 | Nitrokey 3 (NXP LPC55S69 + SE050, verify), SoloKeys Solo 2 (LPC55 only) | Updatable open-source firmware on MCU; the MCU-SE link must be protected (SCP03 to the SE050) |
| General MCU only | Gnuk on STM32, Nitrokey Start, early SoloKeys Solo 1 (STM32L432) | Cheap and open, but flash readout protection of general MCUs has been broken repeatedly; not resistant to physical attackers |

## Secure Element software: JavaCard and GlobalPlatform

### The JavaCard stack

```text
+----------------------------------------------------------+
|  Applets:  PIV | OpenPGP | FIDO | OATH | vendor applets  |
+----------------------------------------------------------+
|  JavaCard API (javacard.framework, javacard.security,    |
|  javacardx.crypto) + GlobalPlatform API                  |
+----------------------------------------------------------+
|  JavaCard Runtime Environment (JCRE): applet firewall,   |
|  transactions (atomicity), APDU dispatch, persistent heap|
+----------------------------------------------------------+
|  JavaCard Virtual Machine (bytecode subset, CAP files)   |
+----------------------------------------------------------+
|  Native OS: memory manager, crypto drivers, I/O          |
+----------------------------------------------------------+
|  Secure MCU hardware                                     |
+----------------------------------------------------------+
```

Key concepts:

* **Applet firewall.** Each applet lives in a *context*; objects of one
  context are inaccessible from another unless explicitly shared through a
  *Shareable Interface Object*.
* **Persistent vs transient objects.** `new byte[]` allocates in EEPROM/flash;
  `JCSystem.makeTransientByteArray(n, CLEAR_ON_DESELECT)` allocates in RAM.
  Keys are persistent objects of class `javacard.security.Key`.
* **Atomic transactions.** `JCSystem.beginTransaction()` /
  `commitTransaction()` protect against tearing (card removed mid-write).
* **Bytecode verification** is done *off-card* before loading (CAP file
  verifier); a card that accepts unverified bytecode is vulnerable to type
  confusion attacks, which is why loading is restricted to authenticated
  security domains.

Versions: Java Card 2.2.2 (2006), 3.0.4 (2011), 3.0.5 (2015), 3.1 (2019),
3.2 (2023, verify). Not all security keys run JavaCard: the YubiKey 4/5
firmware is a native implementation (Yubico does not allow applet loading),
whereas the YubiKey NEO ran JavaCard applets.

### GlobalPlatform card content management

GlobalPlatform Card Specification (v2.3.1, 2018; later amendments) defines:

| Element | Description |
|---|---|
| AID | Application Identifier, 5–16 bytes: RID (5 bytes, registered provider) + PIX. Examples: PIV `A0 00 00 03 08 00 00 10 00 01 00`, OpenPGP `D2 76 00 01 24 01`, FIDO `A0 00 00 06 47 2F 00 01`, Yubico OTP `A0 00 00 05 27 20 01 01` |
| ISD | Issuer Security Domain: the card administrator's applet, holds the issuer keys, installs/deletes applets |
| SSD | Supplementary Security Domains: delegated management for third parties (for example a bank on a SIM) |
| Card life cycle | `OP_READY` → `INITIALIZED` → `SECURED` → `CARD_LOCKED` → `TERMINATED` |
| Secure channel protocols | SCP02 (3DES, legacy, deprecated), SCP03 (AES, Amendment D), SCP11a/b/c (ECC-based, Amendment F) |
| Commands | `INSTALL [for load / install / make selectable]`, `LOAD`, `DELETE`, `GET STATUS`, `PUT KEY`, `SET STATUS` |

### Secure channel protocols in detail

**SCP03** (GP Amendment D) establishes an authenticated, optionally encrypted
channel based on static AES keys (`K-ENC`, `K-MAC`, `K-DEK`):

1. Host sends `INITIALIZE UPDATE` with an 8-byte host challenge.
2. Card answers with key diversification data, key information, card
   challenge and **card cryptogram**.
3. Both derive session keys `S-ENC`, `S-MAC`, `S-RMAC` with the NIST SP
   800-108 KDF in counter mode using AES-CMAC as PRF, with a derivation
   constant (0x04 for S-ENC, 0x06 for S-MAC, 0x07 for S-RMAC) and the
   concatenated challenges as context.
4. Host verifies the card cryptogram and sends `EXTERNAL AUTHENTICATE` with
   the **host cryptogram**, MAC'ed with S-MAC, and the requested security level
   (C-MAC, C-DECRYPTION, R-MAC, R-ENCRYPTION).
5. Subsequent APDUs carry an 8-byte C-MAC computed with AES-CMAC over a MAC
   chaining value; data is AES-CBC encrypted with an IV derived from a counter.

The YubiHSM 2 uses an SCP03-derived session protocol between the host
application and the device; NXP SE050 uses SCP03 between MCU and SE.

**SCP11** (GP Amendment F) replaces static symmetric keys by ECC key agreement
(ECKA, typically P-256) with certificates, giving three variants: SCP11a
(mutual authentication with certificates), SCP11b (card authentication only),
SCP11c (mutual, with pre-computed scripts for offline personalization).
YubiKey firmware 5.7.2+ supports SCP03 and SCP11 for its applets (verify
exact firmware); `ykman --scp` exposes it.

## TPM 2.0 architecture

![TPM 2.0 internal architecture](diagrams/03-tpm2-architecture.svg)

### Components

| Component | Function |
|---|---|
| I/O buffer | Commands arrive through TIS (FIFO, over LPC/SPI/I2C) or CRB (Command Response Buffer, used by fTPMs) |
| Execution engine | Parses commands, checks authorization, dispatches |
| Cryptographic subsystem | RSA, ECC (P-256, P-384, BN-256), AES-CFB, SHA-1/SHA-256/SHA-384, HMAC, KDFa/KDFe (SP 800-108 / SP 800-56A) |
| RNG | TRNG + DRBG (`TPM2_GetRandom`) |
| Key generation | Primary keys derived deterministically from hierarchy *seeds*; ordinary keys generated randomly |
| Power detection | Startup (Clear/State) and shutdown semantics |
| NV memory | Seeds, persistent handles (0x81xxxxxx), NV indices (0x01xxxxxx), counters, PCR-policy-protected data |
| Volatile memory | PCR banks, loaded objects (transient handles 0x80xxxxxx), sessions (0x02/0x03xxxxxx) |
| Management | Dictionary attack (DA) lockout counter, clock, audit |

### Hierarchies

| Hierarchy | Handle | Seed | Controlled by | Use |
|---|---|---|---|---|
| Platform | `TPM_RH_PLATFORM` 0x4000000C | Platform Primary Seed | Firmware (UEFI) | Platform firmware objects |
| Storage (owner) | `TPM_RH_OWNER` 0x40000001 | Storage Primary Seed (changed by `TPM2_Clear`) | OS / owner | SRK, application keys |
| Endorsement | `TPM_RH_ENDORSEMENT` 0x4000000B | Endorsement Primary Seed (never changes) | Privacy administrator | EK, attestation, identity |
| Null | `TPM_RH_NULL` 0x40000007 | Random each reset | Anyone | Ephemeral keys |

Primary keys are recreated identically from the seed and a *template*
(`TPM2_CreatePrimary`), which is why the Storage Root Key (SRK) template is
standardized by TCG ("TCG EK Credential Profile", "TCG TPM v2.0 Provisioning
Guidance"): conventionally persisted at 0x81000001 (SRK) and 0x81010001 (EK).

Child keys are created under a parent (`TPM2_Create`), returned as a
**private blob** encrypted with a symmetric key derived from the parent's seed
and an **integrity HMAC**, and reloaded with `TPM2_Load`. This is a key
encryption hierarchy exactly like an HSM's, with the TPM holding only the root.

### PCRs and measured boot

Each PCR bank (SHA-1, SHA-256, …) holds 24 registers. The only write operation
is **extend**:

```text
PCR[i]_new = H( PCR[i]_old || H(measured_data) )
```

| PCR | Conventional content (TCG PC Client Platform Firmware Profile) |
|---|---|
| 0 | Core firmware (UEFI) code |
| 1 | Firmware configuration |
| 2 | Option ROM code |
| 3 | Option ROM configuration |
| 4 | Boot manager / boot loader code (shim, GRUB, systemd-boot) |
| 5 | GPT / boot configuration |
| 7 | Secure Boot policy (db, dbx, PK, KEK state) |
| 8–9 | GRUB commands and loaded files (Linux convention) |
| 11 | systemd-stub: Unified Kernel Image sections (`systemd-pcrphase`) |
| 12–13 | systemd-stub: kernel command line, system extensions |
| 14 | shim MOK state |
| 15 | systemd: machine-id, root file system (`systemd-pcrfs`) |
| 16 | Debug |
| 23 | Application support |

### Authorization and sessions

* **Password** authorization (plain, legacy).
* **HMAC sessions**: proof of knowledge of the `authValue` without sending it;
  rolling nonces prevent replay. Sessions can be **salted** (seeded by a value
  encrypted to a TPM key) and **bound** (to an entity's authValue), and can
  provide **parameter encryption** (AES-CFB or XOR) of the first command and
  response parameter — essential against bus sniffing on discrete TPMs.
* **Policy sessions** (Enhanced Authorization): an object's `authPolicy` is a
  hash chain of policy commands (`PolicyPCR`, `PolicySigned`, `PolicySecret`,
  `PolicyAuthValue`, `PolicyCommandCode`, `PolicyNV`, `PolicyOR`,
  `PolicyAuthorize`). `PolicyAuthorize` allows *signed* PCR policies that
  survive firmware updates, used by `systemd-cryptenroll --tpm2-public-key`.
* **Dictionary-attack protection**: failed authorizations increment a counter;
  above `maxTries` the TPM locks out for `recoveryTime` seconds.

### Attacks specific to discrete TPMs

The LPC/SPI bus between CPU and dTPM is not encrypted by default. Sniffing
attacks (Denis Andzakovic 2019; Pulse Security; "TPM sniffing" on BitLocker
in 2021–2024 with cheap logic analyzers) extract the volume master key when
BitLocker or LUKS uses TPM-only unsealing **without** parameter encryption.
Mitigations: PIN + TPM, encrypted sessions (systemd ≥ 252 uses salted sessions
for unsealing, verify), or fTPM.

## HSM architecture

![Network HSM architecture](diagrams/03-hsm-architecture.svg)

### Physical structure of a network HSM

A typical 1U/2U network HSM contains:

1. A **host-side system** (outside the crypto boundary): a hardened Linux
   appliance OS, network stack, client protocol termination (NTLS for Luna,
   "hardserver" for nShield, TLS/REST), monitoring (SNMP, syslog), and the
   management CLI.
2. The **cryptographic module** proper: often a PCIe card (the same card sold
   as the PCIe HSM) inside the appliance. It contains its own processors
   (PowerPC, ARM or x86), crypto accelerators (RSA/ECC ASICs or FPGAs, AES
   engines), TRNG, battery-backed **tamper-responsive SRAM** for the master
   key, flash for encrypted key storage, and a **tamper envelope** (potting
   with embedded conductive mesh, light, temperature and voltage sensors,
   lid switches).
3. **Trusted path devices**: PIN entry devices (Luna PED), smart card readers
   (nShield Administrator / Operator Card Sets), front-panel keypad and
   display.
4. Redundant power supplies, fans, and in some models a battery to keep
   tamper sensors active when unplugged.

### Key encryption hierarchy

```text
Hardware master key (in tamper-responsive SRAM, erased on tamper)
 └── Storage / domain key (encrypts the key database, may be backed up
      under a backup key split across smart cards)
      └── Partition / Security World / domain keys
           └── Application keys (stored encrypted in flash, on the host,
                or in a database as "key blobs")
                └── Session keys (ephemeral)
```

Vendor names for the same idea:

| Vendor | Root / backup concept | Key storage |
|---|---|---|
| Entrust nShield | **Security World**: module key KM, world key; Administrator Card Set (ACS, K-of-N), Operator Card Set (OCS) or softcards protect application keys | Key blobs in `/opt/nfast/kmdata` on the host, encrypted; any module enrolled in the same Security World can load them |
| Thales Luna | Partitions with **cloning domain**; backup to Luna Backup HSM; PED keys (blue SO, black partition, red domain, orange RPV) with M-of-N | Keys inside the HSM partition |
| Utimaco u.trust | **Master Backup Key (MBK)** split on smart cards; external key storage database | Keys in HSM or encrypted in an external database |
| YubiHSM 2 | **Wrap keys** (AES-CCM), optional M-of-N split of the wrap key at setup | Objects inside the device (256) |
| SmartCard-HSM / Nitrokey HSM 2 | **DKEK** (Device Key Encryption Key) assembled from n shares, optional threshold scheme | Keys inside the card, exportable wrapped under DKEK |
| AWS CloudHSM | Cluster-wide keys synchronized via encrypted backups | Inside HSMs of the cluster |

### Partitions and multi-tenancy

HSMs serve several applications or tenants by **partitions** (Luna),
**domains** (YubiHSM 2: 16 domains as a bitmask on each object and session),
**Security Worlds** and **key protection** (nShield) or **virtual HSMs**
(Securosys, Utimaco). The partition gives each tenant separate credentials,
keys and policies; cryptographic separation is enforced by firmware.

### Roles, authentication and quorum

| Role (FIPS 140-3 terms) | Typical vendor names | Permissions |
|---|---|---|
| Crypto Officer (CO) | Security Officer (SO), Administrator | Initialize, create partitions/users, set policies, firmware update |
| User | Crypto User, Partition Owner, Operator | Use keys, generate keys within policy |
| Auditor | Audit role | Read/verify audit logs |
| Maintenance | Service | Zeroize, diagnostics |

FIPS 140-3 Level 3 requires **identity-based authentication**; Level 4
requires **multi-factor identity-based authentication**. HSMs implement
**M-of-N quorum** (also K-of-N): an operation requires M distinct holders out
of N cards/tokens, implemented by Shamir secret sharing of an unlock key or
by independent authentications counted by firmware.

### High availability and clustering

* **Active/active HA groups**: client library load-balances across HSMs that
  hold the same keys (Luna HA group, nShield module failover, AWS CloudHSM
  cluster).
* **Key synchronization**: by cloning under a shared domain key (Luna), by a
  shared Security World plus shared key blobs (nShield), by encrypted
  replication protocols (Utimaco, Securosys).
* **Disaster recovery**: offline backup HSMs or backup tokens in a separate
  site, restored under quorum.

### Firmware and code execution

Most HSMs allow custom code inside the boundary (nShield **CodeSafe**,
Utimaco **CryptoServer SDK** firmware modules, Luna **Functionality
Modules**, Securosys **Smart Key Attributes**). This makes them
programmable trust anchors (for example running a blockchain signing policy
inside), but every custom module expands the trusted computing base and may
change the certification status.

## USB architecture of a security key

A YubiKey 5 enumerates as a **composite USB device** with up to three
interfaces. The vendor ID is 0x1050 (Yubico); the product ID encodes the
enabled interfaces (for example 0x0407 = OTP + FIDO + CCID; verify the full
PID table in the YubiKey technical manual).

| Interface | USB class | Linux driver | Used by |
|---|---|---|---|
| Keyboard (OTP) | HID (0x03), boot keyboard, usage page 0x01 / usage 0x06 | `usbhid` → `/dev/input/eventN`, `/dev/hidrawN` | OTP typing; configuration via HID feature reports (`ykman otp`) |
| FIDO | HID (0x03), usage page **0xF1D0**, usage 0x01 (CTAPHID) | `usbhid` → `/dev/hidrawN` | libfido2, browsers |
| CCID | Smart card (**0x0B**) | userspace: pcsc-lite + `libccid` (via libusb) | PIV, OpenPGP, OATH, FIDO over CCID, management |

### CTAPHID framing

The FIDO HID interface uses 64-byte reports (full-speed interrupt endpoints).
A message is split into an *initialization packet* and *continuation
packets*:

| Packet | Offset | Length | Field |
|---|---|---|---|
| Init | 0 | 4 | CID (channel identifier) |
| Init | 4 | 1 | CMD (bit 7 set) |
| Init | 5 | 2 | BCNT (payload length, big-endian) |
| Init | 7 | 57 | Data |
| Cont | 0 | 4 | CID |
| Cont | 4 | 1 | SEQ (0x00–0x7F) |
| Cont | 5 | 59 | Data |

Maximum message size: 57 + 128 × 59 = 7609 bytes. Commands:

| Command | Code | Purpose |
|---|---|---|
| CTAPHID_PING | 0x81 | Echo |
| CTAPHID_MSG | 0x83 | CTAP1/U2F APDU |
| CTAPHID_LOCK | 0x84 | Exclusive channel lock |
| CTAPHID_INIT | 0x86 | Allocate a CID (sent on broadcast CID 0xFFFFFFFF with an 8-byte nonce) |
| CTAPHID_WINK | 0x88 | Blink LED |
| CTAPHID_CBOR | 0x90 | CTAP2 command (first byte = authenticator command, for example 0x01 makeCredential) |
| CTAPHID_CANCEL | 0x91 | Cancel pending request |
| CTAPHID_KEEPALIVE | 0xBB | Status while waiting for user presence |
| CTAPHID_ERROR | 0xBF | Error |

The HID report descriptor fragment that identifies a FIDO interface:

```text
06 D0 F1   Usage Page (FIDO Alliance, 0xF1D0)
09 01      Usage (CTAPHID, 0x01)
A1 01      Collection (Application)
09 20        Usage (Input Report Data)
15 00 26 FF 00 75 08 95 40 81 02   Input (64 bytes)
09 21        Usage (Output Report Data)
15 00 26 FF 00 75 08 95 40 91 02   Output (64 bytes)
C0         End Collection
```

On Linux, udev identifies FIDO devices from this descriptor
(`ID_FIDO_TOKEN=1`, set by systemd's `fido_id` helper since systemd 244), and
the `uaccess` tag grants the logged-in user access to `/dev/hidrawN`.

### CCID framing

CCID (USB Device Class Specification for Integrated Circuit(s) Cards
Interface Devices, rev. 1.1, 2005) carries APDUs on bulk endpoints in
10-byte-header messages:

| Message | Type byte | Direction |
|---|---|---|
| PC_to_RDR_IccPowerOn | 0x62 | Host → device |
| PC_to_RDR_IccPowerOff | 0x63 | Host → device |
| PC_to_RDR_GetSlotStatus | 0x65 | Host → device |
| PC_to_RDR_XfrBlock | 0x6F | Host → device (carries the APDU) |
| RDR_to_PC_DataBlock | 0x80 | Device → host (ATR or response APDU) |
| RDR_to_PC_SlotStatus | 0x81 | Device → host |

`pcscd` opens the device through libusb, so only `pcscd` (running as its own
user, with polkit authorization in recent pcsc-lite) needs USB access; client
applications talk to `pcscd` over a UNIX socket.

### OTP keyboard path

The OTP interface is a boot-protocol keyboard. When the button is touched, the
firmware emits **scan codes**, not characters; the host keyboard layout maps
them. Yubico's *modhex* alphabet (`cbdefghijklnrtuv`) was chosen because these
keys sit at the same positions on most Latin layouts. Configuration uses HID
feature reports on the same interface.

### NFC path

Over NFC (ISO/IEC 14443-4, Type A), the same applets are reached by APDUs
through a PC/SC contactless reader; FIDO over NFC uses the FIDO AID and
`NFCCTAP_MSG` (INS 0x10) to carry CTAP2 CBOR. The NFC field powers the chip,
so tear-off resilience (transactions) matters.

![USB composite device of a security key](diagrams/03-security-key-usb.svg)

## Trust boundaries

A **trust boundary** separates components that do not share the same level of
trust. In a deployment with a security key:

1. **User ↔ device**: physical presence (touch) and knowledge (PIN) cross here.
2. **Device ↔ host**: USB/NFC; the host is untrusted for key confidentiality
   but must be trusted for *what is being signed*, unless the device has a
   display (hardware wallets) — the "What You See Is What You Sign" problem.
3. **Host ↔ relying party**: network; TLS and origin binding (FIDO) protect it.
4. **Device ↔ manufacturer**: firmware, attestation keys, supply chain.

For a network HSM:

1. **Client application ↔ client library** (same process, trusted by the
   application).
2. **Client host ↔ HSM appliance**: mutually authenticated TLS (NTLS,
   hardserver protocol), client certificates registered on the HSM.
3. **Appliance OS ↔ cryptographic module**: the module trusts nothing outside
   its boundary; the appliance OS is outside.
4. **Administrators ↔ module**: trusted path (PED, smart cards), quorum.
5. **Module ↔ backup media / other modules**: wrapped keys, cloning domains.

## Threat modeling with STRIDE

STRIDE (Microsoft, Kohnfelder and Garg, 1999) enumerates threats per element:
**S**poofing, **T**ampering, **R**epudiation, **I**nformation disclosure,
**D**enial of service, **E**levation of privilege.

### STRIDE applied to a USB security key

| Threat | Example against a security key | Mitigations |
|---|---|---|
| Spoofing | Malicious site impersonates a bank (phishing); fake authenticator clones a credential | Origin binding in clientDataJSON / rpIdHash; attestation; signature counter |
| Spoofing | Malware on host requests a signature silently | User presence (touch), user verification (PIN/biometric), touch policy "always" on PIV/OpenPGP |
| Tampering | Supply chain: implanted or counterfeit key | Attestation certificate chain to the vendor root; buy from vendor; FIDO MDS |
| Tampering | Modified host software alters the data to be signed | Out of scope for keys without display; mitigated by RP-side transaction confirmation |
| Repudiation | User denies having authenticated | Touch requirement and counters give weak evidence; for non-repudiation use QSCD signatures |
| Information disclosure | Side-channel extraction (EUCLEAK, Titan A700X) | Chip countermeasures, firmware update or replacement, PIN to limit oracle use |
| Information disclosure | Credential enumeration / tracking | Non-discoverable credentials, PIN-protected `credMgmt`, batch attestation |
| Denial of service | PIN retry exhaustion; FIDO reset by anyone with physical access | PUK, backup keys, enrollment of at least two keys per account |
| Elevation of privilege | Exploit in applet parser (APDU / CBOR) to dump keys | Memory-safe firmware, fuzzing, no applet loading, SE isolation |

### STRIDE applied to a network HSM

| Threat | Example | Mitigations |
|---|---|---|
| Spoofing | Stolen client certificate used to call the HSM | Certificate + partition credential, IP restrictions, short-lived client creds, M-of-N activation |
| Spoofing | Rogue administrator | Quorum (M-of-N) on sensitive operations, separation of SO/User/Auditor |
| Tampering | Firmware replaced by malicious image | Vendor-signed firmware, secure boot chain inside module, validated firmware list |
| Tampering | Modification of key attributes (make a key extractable) | PKCS#11 attribute rules (`CKA_EXTRACTABLE` cannot become true; `CKA_SENSITIVE` cannot become false), policy templates |
| Repudiation | Admin denies a key export | Signed, chained audit log exported to SIEM, auditor role |
| Information disclosure | Key extraction by API misuse (wrap with weak key, wrap-and-decrypt) | `CKA_WRAP_WITH_TRUSTED`, `CKA_TRUSTED` wrapping keys, disabling legacy mechanisms (PKCS#1 v1.5 unwrap, CBC-PAD unwrap oracles) |
| Information disclosure | Physical attack on the appliance | Tamper-responsive envelope, zeroization, FIPS 140-3 Level 3/4 |
| Denial of service | Flooding, partition lockout, tamper triggered by shock or temperature | HA cluster, rate limiting, environmental monitoring, spare HSMs, backups |
| Elevation of privilege | Bug in appliance OS → access to module | Module trusts nothing outside its boundary; patching; network segmentation |
| Elevation of privilege | Custom firmware module (CodeSafe) abused | Code signing, review, restricted deployment |

### Attacker models

| Attacker | Capability | Relevant to |
|---|---|---|
| Remote network attacker | Phishing, malware delivery | FIDO origin binding defeats phishing |
| Local malware (user level) | Sends commands to devices while user is logged in | Touch policy, PIN caching policy |
| Local root | Full host control, can sniff USB, patch libraries | Device protects key confidentiality, not usage |
| Evil maid | Brief physical access to device or machine | Tamper evidence, PIN, TPM + PIN |
| Thief with lab | Weeks of physical access, side-channel lab (tens of kEUR) | SE certification level, PIN retry counters (EUCLEAK needs PIN-less operations or knowledge of PIN, verify) |
| Insider administrator | Legitimate credentials | Quorum, audit, separation of duties |
| Nation-state / supply chain | Chip-level implants, vendor coercion | Diverse suppliers, open designs, transparency, certification |

## Sources

1. Infineon, "Integrity Guard" technology brief, <https://www.infineon.com/cms/en/product/security-smart-card-solutions/>, consulted 2026-12-21.
2. Oracle, "Java Card Platform Specification 3.1/3.2", <https://docs.oracle.com/en/java/javacard/>, consulted 2026-12-21.
3. GlobalPlatform, "Card Specification v2.3.1", Amendment D (SCP03) and Amendment F (SCP11), <https://globalplatform.org/specs-library/>, consulted 2026-12-21.
4. Trusted Computing Group, "TPM 2.0 Library Specification Part 1: Architecture", <https://trustedcomputinggroup.org/resource/tpm-library-specification/>, consulted 2026-12-21.
5. Trusted Computing Group, "PC Client Platform Firmware Profile Specification", <https://trustedcomputinggroup.org/resource/pc-client-specific-platform-firmware-profile-specification/>, consulted 2026-12-21.
6. systemd, "Linux TPM PCR Registry", UAPI Group, <https://uapi-group.org/specifications/specs/linux_tpm_pcr_registry/>, consulted 2026-12-21.
7. FIDO Alliance, CTAP 2.1, section 11.2 "USB HID", <https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html>, consulted 2026-12-21.
8. USB Implementers Forum, "Device Class Specification for USB Chip/Smart Card Interface Devices (CCID) Rev. 1.1", <https://www.usb.org/document-library/smart-card-ccid-version-11>, consulted 2026-12-21.
9. Yubico, "YubiKey 5 technical manual — USB interfaces and PIDs", <https://docs.yubico.com/hardware/yubikey/yk-tech-manual/>, consulted 2026-12-21.
10. Entrust, "nShield Security World" documentation, <https://nshielddocs.entrust.com/>, consulted 2026-12-21.
11. Thales, "Luna HSM documentation — Partitions, Cloning, PED", <https://thalesdocs.com/gphsm/luna/>, consulted 2026-12-21.
12. CardContact, "SmartCard-HSM user manual — DKEK", <https://www.smartcard-hsm.com/docs/>, consulted 2026-12-21.
13. Shostack, "Threat Modeling: Designing for Security", Wiley, 2014.
14. Andzakovic, "Extracting BitLocker keys from a TPM", Pulse Security, 2019, <https://pulsesecurity.co.nz/articles/TPM-sniffing>, consulted 2026-12-21.
