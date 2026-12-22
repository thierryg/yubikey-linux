# How the firmware works

This chapter explains the source code: how it is organized, how a request
travels from the USB cable to the secure element and back, where keys and
secrets live, and how everything is tested without the board. It is written
for an engineer who will read, audit or extend the code.

## Overview in numbers

| Area | Path | Lines (approx.) | Unit tests |
|---|---|---:|---:|
| Common (bytes, TLV, status, secure helpers) | `src/ahsm/common` | 640 | in foundation suite |
| Crypto (SHA-1/2, HMAC, HKDF, AES, 3DES, DER, PKCS#1) | `src/ahsm/crypto` | 1 300 | 151 (foundation) |
| Secure element interface, storage, PIN slots | `src/ahsm/se`, `src/ahsm/storage` | 1 050 | (foundation) |
| APDU parsing and dispatcher | `src/ahsm/apdu` | 480 | (foundation) |
| FIDO2 / U2F / CTAPHID | `src/ahsm/fido` | 4 580 | 162 |
| CCID reader | `src/ahsm/ccid` | 660 | 24 |
| OATH (YKOATH) | `src/ahsm/oath` | 790 | 21 |
| OTP slots (Yubico OTP, challenge-response, HOTP, static) | `src/ahsm/otp` | 1 640 | 41 |
| Management | `src/ahsm/mgmt` | 470 | 8 |
| OpenPGP card 3.4.1 | `src/ahsm/openpgp` | 1 700 | 85 |
| PIV + Yubico extensions | `src/ahsm/piv` | 2 110 | 98 |
| Composition root | `src/ahsm/device` | 350 | 12 |
| Portenta H7 board layer | `src/portenta` | 3 090 | stub syntax check + real arduino-cli build |
| Host services and simulator | `host/` | 1 690 | 4 + 4 end-to-end |

The portable core is about 18 000 lines of C++14; the tests are about
12 700 lines. Every core source file is compiled twice: by arduino-cli for
the STM32H747 and by CMake for the host, where GoogleTest runs it.

## Design principles

1. **One portable core, thin board layer.** Everything that implements a
   protocol is plain C++14 with no Arduino or mbed dependency. Board
   specifics (SE050 driver, USB descriptors, flash, button, LED) sit behind
   five small interfaces: `ISecureElement`, `IStorage`, `IClock`,
   `IUserPresence`, `IIndicator`, plus the USB endpoint interfaces
   `IHidOut`, `IBulkOut`, `IKeyboardOut`.
2. **No exceptions, no RTTI, no heap.** All buffers are fixed-size members.
   Every fallible call returns `ahsm::Status` (or a protocol status word at
   the protocol boundary). This keeps memory use static and predictable:
   `sizeof(ahsm::Device)` is about 53 KB on a 64-bit host, a fraction of
   the STM32H747's 1 MB of RAM.
3. **Untrusted input is parsed only through bounds-checked readers.**
   `ByteReader`, `TlvReader` and the CBOR decoder never read past the end of
   their input; errors are sticky so a parser checks once at the end.
4. **Keys stay in the secure element.** Applets refer to keys by
   `ObjectId`; the SE050 generates, stores and uses them. Where a protocol
   forces the MCU to hold a secret (OATH seeds, OTP AES keys, PIN
   verifiers), the record is encrypted and authenticated with keys derived
   inside the SE050 before it reaches flash.
5. **Compatibility at the protocol level, not the brand.** The device
   speaks CTAP, U2F, YKOATH, OpenPGP card, PIV, Yubico OTP and the
   management protocol so that existing tools work, but it uses its own USB
   identity, name and ATR.

## Layers

```dot
digraph layers {
  rankdir=TB; nodesep=0.3; ranksep=0.35;
  node [shape=box, style="rounded,filled", fontname="DejaVu Sans", fontsize=10, fillcolor="#eef4fb", color="#1f4e79"];
  edge [color="#555555", arrowsize=0.7];
  host [label="Host PC\nbrowser, libfido2, OpenSSH, pam_u2f, gpg, ykman, OpenSC", fillcolor="#fff7e6", color="#b36b00"];
  usb [label="portenta::UsbDevice\ncomposite USB: FIDO HID, keyboard HID, CCID (+ CDC debug)", fillcolor="#e8f5e9", color="#2e7d32"];
  subgraph cluster_core { label="Portable core (src/ahsm) - compiled for the board and for the host"; fontname="DejaVu Sans"; fontsize=10; color="#1f4e79"; style=dashed;
    device [label="ahsm::Device\ncomposition root"];
    ctaphid [label="fido::CtapHid\nframing, channels, keep-alive"];
    ccid [label="ccid::CcidSlot\nCCID messages, ATR, time extension"];
    otphid [label="otp::OtpHidTransport\nfeature-report frames"];
    fido [label="fido::FidoAuthenticator\nCTAP2.1 + U2F"];
    disp [label="ApduDispatcher\nSELECT, chaining, GET RESPONSE"];
    applets [label="Applets\nManagement | OATH | OpenPGP | PIV | OTP"];
    services [label="Services\nSealedStorage, PinSlot, TouchGate, crypto"];
  }
  se [label="ISecureElement\nportenta::Se05xSecureElement (NXP SE050C2)\nhost::SoftSecureElement (OpenSSL, tests)", fillcolor="#fde8e8", color="#a61b1b"];
  st [label="IStorage\nportenta::KvStoreStorage (TDBStore, internal flash)\nRamStorage / host::FileStorage", fillcolor="#fde8e8", color="#a61b1b"];
  host -> usb; usb -> device;
  device -> ctaphid; device -> ccid; device -> otphid;
  ctaphid -> fido; ccid -> disp; disp -> applets; otphid -> applets;
  fido -> services; applets -> services;
  services -> se; services -> st;
}
```

## The composition root: `ahsm::Device`

`src/ahsm/device/device.h` builds every protocol object from the services
it receives by reference. The firmware (`arduino-hsm.ino`), the simulator
(`host/sim/main.cpp`) and the integration tests
(`tests/unit/test_device_integration.cpp`) all create the same `Device`.

```dot
digraph device {
  rankdir=LR; nodesep=0.25; ranksep=0.5;
  node [shape=record, fontname="DejaVu Sans", fontsize=9, style=filled, fillcolor="#f6f8fa", color="#1f4e79"];
  edge [fontname="DejaVu Sans", fontsize=8, color="#555555", arrowsize=0.7];
  Device [label="{Device|- sealed_: SealedStorage\l- touch_: TouchGate\l- identity_: DeviceIdentity\l- config_: DeviceConfig\l|+ begin(): Status\l+ onFidoReport(report)\l+ onCcidPacket(data, len)\l+ onButton(PressKind): bool\l+ poll()\l+ onUsbReset()\l}"];
  Fido [label="{fido::FidoAuthenticator|ctap2_, u2f_, attestation_|+ begin()\l+ handleCbor() / handleMsg()\l}"];
  Hid [label="{fido::CtapHid|channels, reassembly|+ onReport()\l+ poll()\l}"];
  Disp [label="{ApduDispatcher|applets_[8]|+ add()\l+ transmit()\l}"];
  Ccid [label="{ccid::CcidSlot|message buffer|+ onBulkOut()\l+ cancel() / reset()\l}"];
  Mgmt [label="{ManagementApplet}"]; Oath [label="{OathApplet}"]; Pgp [label="{openpgp::OpenPgpApplet}"]; Piv [label="{PivApplet}"];
  OtpApp [label="{otp::OtpApplication|slot 1, slot 2|+ onButton()\l}"]; OtpCard [label="{otp::OtpApplet}"]; OtpHid [label="{otp::OtpHidTransport}"];
  Device -> Hid [label="owns"]; Device -> Fido [label="owns"]; Device -> Disp [label="owns"]; Device -> Ccid [label="owns"];
  Hid -> Fido [label="ICtapHidHandler"]; Ccid -> Disp [label="APDU"];
  Disp -> Mgmt; Disp -> Oath; Disp -> Pgp; Disp -> Piv; Disp -> OtpCard;
  OtpCard -> OtpApp; OtpHid -> OtpApp; Device -> OtpHid [label="owns"];
}
```

### Boot sequence

`Device::begin()` runs once from `setup()`:

1. `ISecureElement::begin()`: open the SE050 session (on the board: drive
   PI12 high, I2C on `Wire1`). Failure is **fatal**: the firmware shows the
   red error pattern and never falls back to software keys. This is also
   what happens on a Portenta H7 Lite, which has no SE050.
2. `SealedStorage::begin()`: create the device master HMAC key inside the
   SE050 on first boot (`oid::kDeviceMaster`). Failure is fatal.
3. `DeviceIdentity::fromSecureElement()`: the serial number is the first
   31 bits of SHA-256("ahsm/serial" || SE050 unique id), so it is stable
   across firmware updates and unique per board.
4. `DeviceConfig::load()`: which applications are enabled (management
   protocol); defaults to all of them.
5. `begin()` of FIDO, OpenPGP, PIV and OTP. A failure disables only that
   application (`BootReport`), the rest of the device keeps working.
6. Register the enabled smart-card applets in the dispatcher. Management is
   always registered, so a host can re-enable an application.

## Request paths

### FIDO2: makeCredential with a touch

```dot
digraph seq_fido {
  rankdir=LR; splines=ortho; nodesep=0.35;
  node [shape=box, style="rounded,filled", fontname="DejaVu Sans", fontsize=9, fillcolor="#eef4fb", color="#1f4e79"];
  edge [fontname="DejaVu Sans", fontsize=8, color="#333333", arrowsize=0.6];
  a [label="1. Browser / libfido2\nsends CTAPHID_CBOR\n(64-byte reports)"];
  b [label="2. USB ISR queues\nOUT reports\n(ring buffer)"];
  c [label="3. loop(): CtapHid\nreassembles the\nmessage (cid, seq)"];
  d [label="4. Ctap2::makeCredential\nparses CBOR, checks\nPIN token, excludeList"];
  e [label="5. TouchGate::require()\nLED blinks; every 100 ms\nKEEPALIVE(UPNEEDED);\nCANCEL drained from queue"];
  f [label="6. SE050: generate key\n(resident) or import\nderived key (transient)"];
  g [label="7. SE050 signs\nauthData || clientDataHash\n(packed self-attestation)"];
  h [label="8. CBOR response split\ninto 64-byte reports"];
  a -> b -> c -> d -> e -> f -> g -> h;
}
```

The device is single-threaded. While it waits for the button,
`ButtonPresence::waitForTouch()` calls the observer installed by
`CtapHid` about every 100 ms; the observer sends a keep-alive and drains
the OUT-report queue so that a `CTAPHID_CANCEL` from the host stops the
wait (`CTAP2_ERR_KEEPALIVE_CANCEL`). A request on another channel gets
`CHANNEL_BUSY`.

### Smart card: an APDU through CCID

```dot
digraph seq_ccid {
  rankdir=LR; nodesep=0.35;
  node [shape=box, style="rounded,filled", fontname="DejaVu Sans", fontsize=9, fillcolor="#eef4fb", color="#1f4e79"];
  edge [color="#333333", arrowsize=0.6];
  a [label="pcscd (CCID driver)\nPC_to_RDR_XfrBlock"];
  b [label="CcidSlot::onBulkOut\nreassembles by dwLength\n(512-byte packets at HS)"];
  c [label="ApduDispatcher::transmit\nparse (short/extended),\nSELECT by AID,\ncommand chaining"];
  d [label="Applet::process\n(OATH, OpenPGP, PIV,\nOTP, Management)"];
  e [label="response chaining\n61xx + GET RESPONSE\n(or YKOATH SEND REMAINING)"];
  f [label="RDR_to_PC_DataBlock\n(time extension while\nwaiting for a touch)"];
  a -> b -> c -> d -> e -> f;
}
```

### OTP: button press

When no command is waiting, the main loop classifies button gestures: a
short press types slot 1, a long press (2.5 s and more) types slot 2, as on
a YubiKey. `OtpApplication` generates a Yubico OTP (AES-128 over the
counters, modhex), an HOTP code or a static password and sends HID usage
codes through the keyboard interface. Challenge-response (HMAC-SHA1) is
answered on request through HID feature reports or CCID, optionally after a
touch.

## Modules

### `common/` and `crypto/`

* `bytes.h`: `ByteView`, `ByteReader`, `ByteWriter`, `FixedBuffer`. All
  parsing and serialization go through them.
* `tlv.h`: BER-TLV reader/writer used by OpenPGP, PIV, OATH, Management.
* `secure.h`: `secureZero`, `ctEqual`, `Wipe`, `SecretBuffer`.
* `crypto/`: portable SHA-1, SHA-256, SHA-384/512, HMAC, HKDF, AES-128/192/256
  and triple DES (ECB/CBC), DER/raw ECDSA conversion, PKCS#1 v1.5 padding.
  Asymmetric cryptography is never done in software: it goes to the SE.
  Known limit: AES and DES use S-box lookups indexed by secret bytes (not
  hardened against cache-timing attacks; the Cortex-M7 cache makes this
  relevant only to an attacker running code on the MCU).

### `se/`: the secure element contract

`ISecureElement` exposes random numbers, key generation and import,
ECDSA, Ed25519, raw RSA, ECDH (including X25519), HMAC-SHA256 with a secret
held in the SE, monotonic counters and wipe. Object identifiers live in the
range `0x41480000-0x4148FFFF` (`oid::` namespace), away from NXP's reserved
objects; `wipeAll()` deletes only that range.

| Implementation | Where | Notes |
|---|---|---|
| `portenta::Se05xSecureElement` | `src/portenta/` | Arduino_SE05X library plus APDU encodings ported from NXP Plug & Trust for EdDSA, X25519, RSA, counters, curve creation. RSA-4096 needs a larger APDU buffer at build time. |
| `host::SoftSecureElement` | `host/lib/` | OpenSSL 3; deterministic seed for tests; fault injection (`failNext`). No protection: tests and simulator only. |

### `storage/`: sealed records and PINs

* `SealedStorage` encrypts each record with AES-256-CBC and authenticates
  it with HMAC-SHA256 (encrypt-then-MAC, 16-byte tag), binding the record
  name into the MAC so a record cannot be moved to another name. The keys
  are derived by HMAC inside the SE050 from its master key.
* `PinSlot` stores a salted HMAC of the PIN and a retry counter. The
  counter is decremented and **persisted before** the comparison, so
  cutting the power during a verification cannot buy extra attempts.
* On the board, `KvStoreStorage` uses mbed `TDBStore` on the last 256 KiB of
  the internal flash (0x081C0000-0x081FFFFF), which is power-fail safe.

### `fido/`

* `CtapHid`: CTAPHID framing (INIT, PING, MSG, CBOR, CANCEL, KEEPALIVE,
  WINK, LOCK, ERROR), channel allocation, 3 s inter-packet timeout, messages
  up to 7609 bytes.
* `Ctap2`: makeCredential, getAssertion, getNextAssertion, getInfo,
  clientPin (PIN/UV auth protocols 1 and 2, permissions, 8 retries),
  reset (10 s after power-up + touch), credential management, selection,
  large blobs (1 KiB), config (alwaysUv, setMinPINLength). Extensions:
  credProtect, hmac-secret, credBlob, largeBlobKey, minPinLength.
* `U2f`: register (self-signed P-256 attestation certificate created at
  first boot), authenticate (check-only, enforce, don't-enforce).
* **Credential IDs.** A non-discoverable credential ID is
  `01 || nonce || AES-256-CBC(seed, alg, flags...) || tag`, with the MAC
  bound to the relying party id hash. On use, the private key is
  re-derived from the seed, imported into the SE transient slot, used and
  erased. Discoverable credentials (32 slots) are generated inside the SE
  and never leave it. `authenticatorReset` replaces the wrapping salt,
  invalidating every credential ever issued.
* Attestation: packed self-attestation for CTAP2 (privacy friendly, no
  batch certificate), self-signed certificate for U2F.

### `ccid/`

USB CCID 1.1 reader with one slot and extended-APDU exchange level:
power on/off (ATR `kAtr`, historical bytes "ArduHSM"), XfrBlock, slot
status, T=1 parameters, abort. Messages are reassembled by `dwLength` (up
to 4116 bytes, enough for a 4 KiB APDU). While an applet waits for a touch
the slot sends time-extension responses every 500 ms so the host does not
time out.

### Smart-card applets

| Applet | AID | Highlights |
|---|---|---|
| Management | `A0 00 00 05 27 47 11 17` | Device info TLV (serial, version, enabled applications), enable/disable applications, lock code. |
| OATH (YKOATH) | `A0 00 00 05 27 21 01` | 64 credentials, TOTP/HOTP with SHA-1/256/512, touch-required credentials, password (challenge/response), CALCULATE ALL with paging. Seeds stored sealed. |
| OpenPGP 3.4.1 | `D2 76 00 01 24 01 03 04 FF FE <serial> 00 00` | RSA 2048/3072/4096, NIST/Brainpool/secp256k1 ECDSA/ECDH, Ed25519, cv25519; key generation and import; PW1/PW3/RC with 3 retries; UIF touch policies; KDF-DO; signature counter; terminate/activate. Manufacturer 0xFFFE is in the range reserved for cards without a registered vendor number. |
| PIV | `A0 00 00 03 08` | SP 800-73-4 plus Yubico extensions: management key (AES-192 default, 3DES/AES-128/256), RSA 1024-4096, P-256/384, Ed25519, X25519, PIN and touch policies, attestation (self-signed attestation CA in slot F9), metadata, move/delete key. |
| OTP | `A0 00 00 05 27 20 01` | Two slots: Yubico OTP, HMAC-SHA1 challenge-response, HOTP, static password; configuration protocol compatible with ykman / ykpersonalize. |

**Reported version.** ykman enables features by firmware version number.
The Yubico-defined applets (Management, PIV, OTP) report version **5.7.0**
(`kCompatVersion`) for protocol compatibility; the real firmware version
(`DeviceIdentity::version`, 0.1.0) is what the device documentation and the
FIDO `firmwareVersion` field use.

### `portenta/`: the board layer

* `UsbDevice`: one `PluggableUSBModule` with three interfaces (FIDO HID,
  boot keyboard HID with feature report, CCID). OUT data is queued in
  interrupt context and processed by `loop()`. The Arduino core allows five
  IN endpoints; with the debug CDC port kept, the CCID interrupt endpoint
  is dropped (pcscd does not need it for a non-removable card).
* `Se05xSecureElement`, `KvStoreStorage`: see above.
* `ButtonPresence`: D1 (PK1) with internal pull-up, software debounce, a
  fresh press is required (a taped-down button never approves anything).
* `RgbIndicator`: active-low LED on PK5/PK6/PK7.

## Testing strategy

| Level | What | How |
|---|---|---|
| Unit | Every module, with official vectors (FIPS 180/197, SP 800-38A, RFC 2202/4231/5869/4226/6238/8032/7748, Yubico OTP vectors) | GoogleTest, `make test` |
| Memory safety | Same suite | `make test-asan` (AddressSanitizer + UndefinedBehaviorSanitizer) |
| Fault injection | SE failures, storage write failures, power-loss on PIN counters | `SoftSecureElement::failNext`, `RamStorage::failPutAfter` |
| Integration | The whole `Device` through raw CTAPHID reports and CCID messages | `tests/unit/test_device_integration.cpp` |
| End-to-end | The simulator binary driven over the vpcd protocol (OATH RFC 4226 code, PIV/Management serial) | `tests/sim/test_sim_vpcd.py` |
| Board code | Syntax and types against stubs copied from the real Arduino/mbed/SE05X headers, four build configurations | `tests/board-stubs/check.sh` |
| Hardware docs | BOM consistency, every schematic pin verified against the facts file, PDFs build | `tests/hardware/test_bom.py` |

**Firmware build.** `make firmware` (arduino-cli 1.6.1, core
`arduino:mbed_portenta` 4.6.0, library Arduino_SE05X 0.0.2, FQBN
`arduino:mbed_portenta:envie_m7`) compiles the whole sketch with
`--warnings all` and **zero warnings**. Footprint of v0.1.0:

| Section | Size | Limit |
|---|---:|---:|
| Flash (.text + .data) | 270 KiB + 6 KiB | 768 KiB with the default 50/50 M7/M4 split |
| RAM (.data + .bss) | 135 KiB | 511 KiB available to the M7 sketch |

The first real build found two errors the stub check could not see (the
order of `Arduino.h` and mbed headers, and linker symbols already declared
by mbed's `FlashIAP.h`); both are fixed.

**Interoperability with the real host tools** (`make test-interop`, run
on 2026-12-22 on Ubuntu 22.04 through the simulator): **9/9 passed**.

| Tool | Result |
|---|---|
| libfido2 `fido2-token -I` | CTAP2 getInfo, arduino-hsm AAGUID |
| libfido2 `fido2-cred` / `fido2-assert` | ES256 credential, attestation and assertion verified |
| OpenSSH 8.9 `ssh-keygen` | `ecdsa-sk` key, `-Y sign` / `-Y verify` |
| PC/SC (`opensc-tool`, vpcd) | card present, ATR "ArduHSM" |
| ykman 4.0.7 | info, OATH HOTP (RFC 4226: 755224), PIV ECCP256 key and certificate |
| GnuPG `gpg --card-status` | OpenPGP card 3.4 |

What is **not** tested yet: behavior on the real board (USB enumeration,
SE050C2, flash storage, button and LED), and the remaining tools
(`yubico-piv-tool`, OpenSC PKCS#11, browsers, `pam_u2f`).

## Extending the firmware

* **New smart-card applet:** implement `IApplet` (AID, `select`,
  `process`), keep secrets in `SealedStorage` or the SE, add it to
  `Device` and register it in `begin()`, add a `Capability` bit if it can
  be disabled, write `tests/unit/test_<name>_*.cpp` using `TestEnv`.
* **New board:** implement the five service interfaces and the USB
  endpoints, then instantiate `ahsm::Device` exactly like
  `arduino-hsm.ino`.
