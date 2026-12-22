# Designing an Open-Hardware Cryptographic Device

The companion project of this book designs a small USB cryptographic device
built from a general-purpose microcontroller and a certified secure element.
This chapter explains the design choices, the firmware architecture, the trust
boundaries, the USB interface options, what must be validated before freezing
the schematic, and, above all, the limits of such a device compared with a
certified HSM.

> **Note.** This chapter describes a design approach. It deliberately gives no
> pinout: every pin assignment, passive value and part variant must be checked
> against the current data sheets and application notes of the parts actually
> ordered.

## Goals and non-goals

| Goal | Non-goal |
|---|---|
| Learn and demonstrate how an HSM-like device is built end to end | Replace a certified HSM for production CA keys |
| Keep private keys inside a secure element that never exports them | Resist a well-equipped laboratory attacker with the device in hand |
| Expose a standard interface usable from Linux (PKCS#11 via CCID or a custom module) | Obtain FIPS 140-3 or Common Criteria certification |
| Enforce user presence and a policy per key in firmware | Achieve HSM-class throughput |
| Publish schematics, firmware and threat model | Hide design details as a security measure |

## Reference pair: RP2040 + NXP SE050

| Part | Role | Why it was chosen | Known weaknesses |
|---|---|---|---|
| Raspberry Pi RP2040 | Application MCU: USB device stack, command parsing, policy, UI (LEDs, button) | Dual Cortex-M0+, native USB 1.1 full-speed device, well-documented SDK, cheap, long availability (Raspberry Pi states production until at least January 2041, consulted 2026-12-21) | No secure boot, no flash encryption, no debug lock: firmware lives in external QSPI flash and SWD stays open; the BOOTSEL ROM mode lets anyone flash new firmware |
| NXP EdgeLock SE050 | Secure element: key generation and storage, signatures, ECDH, AES, HMAC, RNG, attestation | Common Criteria EAL6+ certified secure element (hardware and JCOP-based applet; verify current certificate for the exact variant), rich algorithm set, object policies, Plug & Trust open middleware | Algorithm set depends on the variant (SE050A/B/C/E/F...); I2C link is in clear unless Platform SCP03 is enabled; throughput limited |

### Communication link

| Parameter | Initial value | Notes |
|---|---|---|
| Bus | I2C, MCU as controller, SE050 as target | Validate pull-up values against bus capacitance |
| Clock | 400 kHz (Fast-mode) to start | Higher modes are supported by the SE050 according to NXP; verify in the data sheet before raising |
| Address | 0x48 (7-bit default) | Some variants or configurations may differ; verify |
| Protocol | ISO/IEC 7816-3 T=1 block protocol over I2C, carrying APDUs of the SE05x applet (NXP UM11225) | Implemented by the Plug & Trust middleware (`smCom` T=1oI2C layer) |
| Link protection | Platform SCP03 (GlobalPlatform secure channel between MCU and SE) | Without it, an attacker probing I2C sees commands and can inject them |

### Board elements

| Element | Purpose | Validation point |
|---|---|---|
| Status LEDs: green, red, blue | Ready / error / waiting for user presence | Current-limiting resistors, visibility through enclosure |
| User-presence button | Physical confirmation of sensitive operations | Debounce in firmware, cannot be pressed by software, distinct from BOOTSEL |
| SWD header or pads | Debug and production programming | Decide: test pads only, or header removed on production units; document that SWD cannot be locked on RP2040 |
| ESD protection | TVS array on USB D+/D- and VBUS | Capacitance compatible with full-speed USB |
| 12 MHz crystal | Required clock source for RP2040 USB | Load capacitors per crystal data sheet |
| QSPI flash | Firmware storage | Holds code and non-secret configuration only |
| Decoupling, regulator | 3.3 V supply from VBUS | SE050 supply range and inrush |

## Alternatives to the reference pair

| Secure element | Interface | Algorithms (summary; verify per variant) | Certification | Comments |
|---|---|---|---|---|
| NXP SE050 | I2C | RSA (up to 4096 on some variants), ECC NIST/Brainpool/Koblitz, Ed25519/X25519 (variant), AES, HMAC, HKDF | CC EAL6+ | Reference choice; richest set |
| NXP SE051 | I2C | SE050 superset with updatable applet (verify features) | CC EAL6+ (verify) | Allows applet updates in the field |
| Microchip ATECC608B | I2C or single-wire | ECC P-256 only (ECDSA, ECDH), SHA-256, HMAC, AES-128 (limited) | Vendor security claims; verify any CC/FIPS status | 16 slots, configuration locked once; no RSA, no Ed25519; good for FIDO-like P-256 only devices |
| Infineon OPTIGA Trust M | I2C (shielded connection) | ECC NIST and Brainpool, RSA 1024/2048, AES, HKDF, TLS PRF | CC EAL6+ (hardware; verify) | Shielded connection protects the I2C link; no Ed25519 (verify) |
| Infineon OPTIGA TPM | SPI / I2C | TPM 2.0 command set | CC, FIPS 140 per part | Standard API (tss2), but TPM semantics rather than HSM |
| Raspberry Pi RP2350 as MCU | n/a | Arm TrustZone-M, secure boot with OTP keys, glitch detectors | n/a | Fixes most RP2040 weaknesses; consider it for a second revision |

## Firmware architecture

The firmware is layered so that the security-relevant logic (policy, key
management, audit) is independent of the secure element and of the USB
transport.

![Firmware layering and classes](diagrams/36-firmware-classes.svg)

| Layer / class | Responsibility | Notes |
|---|---|---|
| USB transport (CCID or HID) | Framing, endpoints, timeouts | Untrusted input boundary: parse defensively, bounded lengths |
| CommandDispatcher | Maps a request to a service call | One entry point for audit and policy |
| PolicyEngine | Decides whether an operation is allowed: key usage flags, PIN state, user presence required, rate limits | Must run *before* any SE call; policy data stored with integrity (SE objects or MAC in flash) |
| KeyManager | Key slots, metadata, lifecycle (generate, import if allowed, delete, attest) | Maps logical key IDs to SE object IDs |
| CryptoService | Sign, verify, ECDH, encrypt, random | Never handles private key bytes |
| AuditLogger | Append-only log with hash chain | Store the head of the chain in an SE object or monotonic counter so log truncation is detectable |
| UserPresence | Button + LEDs, timeout | A "press within N seconds" window bound to one pending operation |
| SecureElementManager | Probes the bus, selects the backend, opens the secure channel | Handles SE reset and error recovery |
| ISecureElement (interface) | Abstract operations: `generateKey`, `sign`, `ecdh`, `getRandom`, `deleteObject`, `attest`, `readObject` | Implemented by backends |
| SE050Backend, ATECC608Backend, OptigaTrustMBackend | Translate to each SE command set | Capability discovery: report what the SE can do |
| HAL | I2C, GPIO, timers, USB peripheral, flash | Only layer that touches hardware registers |

### Sign operation with user presence

![Signature with user presence](diagrams/36-sign-flow.svg)

### Policy model

| Attribute | Example values | Enforced by |
|---|---|---|
| Allowed operations | `sign`, `decrypt`, `ecdh`, `none` | PolicyEngine, and where possible SE object policy |
| User presence | `always`, `once-per-session`, `never` | PolicyEngine + UserPresence |
| PIN | required / not required, retry counter | PolicyEngine; ideally the PIN is verified by the SE (SE050 user ID objects) so that firmware cannot bypass it |
| Exportability | Never (generated in SE) | SE object policy (cannot be overridden by firmware) |
| Rate limit | N operations per minute | PolicyEngine |
| Attestation | Key generated on device, signed by device attestation key | SE attestation + KeyManager |

## Trust boundary analysis

![Trust boundaries of the RP2040 + SE050 design](diagrams/36-trust-boundaries.svg)

The secure element protects the **confidentiality** of keys. It does not
protect against their **misuse**. Whoever controls the MCU firmware can ask the
SE to sign anything the SE policy allows, at any time, without pressing the
button. Consequences:

| Threat | Effect | Mitigation in this design | Residual risk |
|---|---|---|---|
| Malicious host software | Requests signatures on attacker-chosen data | User presence per operation, LED feedback, PIN | User approves a request they cannot inspect (no display) |
| Malicious firmware flashed via BOOTSEL or SWD | Bypasses PolicyEngine and button | Bind SE use to a secret the firmware cannot know: PIN verified by the SE, SE authentication objects; signed firmware is impossible to enforce on RP2040 | High on RP2040; RP2350 secure boot reduces it |
| I2C probing / injection | Read or inject APDUs | Platform SCP03 between MCU and SE | SCP03 keys stored in MCU flash, readable through SWD |
| Physical extraction of the SE | Attacker attacks the SE in a lab | SE certification (EAL6+) | Out of scope for a DIY device |
| Supply chain (counterfeit SE, modified board) | Backdoored device | SE attestation check against NXP root, published build reproducibility | Board-level implants |
| Side channels on the MCU | Leak PIN comparisons, policy decisions | Constant-time comparisons, PIN verified inside SE | MCU not hardened |
| Fault injection on the MCU (glitching) | Skip policy checks | Redundant checks, RP2350 glitch detectors in a later revision | RP2040 has no glitch detector |

**Design rule:** every protection that matters must be enforced *by the SE*
(object policies, PIN objects, non-exportable keys). Firmware-level checks are
defense in depth and user experience, not the security boundary.

## USB interface choices

| Option | How the host sees it | Middleware on Linux | Advantages | Drawbacks |
|---|---|---|---|---|
| CCID (smart-card class) | A smart-card reader with a card inserted | pcscd + libccid; OpenSC driver for PKCS#11 | Standard, driverless; if the firmware emulates an existing applet (SmartCard-HSM, PIV, OpenPGP), OpenSC, GnuPG and `ykman`-like tools work unmodified | APDU size limits, extended APDU support needed for RSA-4096; emulating an applet faithfully is a lot of work |
| HID (FIDO CTAPHID) | A FIDO authenticator | libfido2, browsers | No driver, browser access, user presence semantics built in | Only FIDO protocols; 64-byte reports; not a general HSM API |
| Vendor-specific (bulk endpoints) | An unknown device | libusb + custom PKCS#11 module + udev rule | Full freedom, efficient protocol (YubiHSM 2 model) | Everything to write and maintain; udev permissions required |
| Composite (CCID + HID) | Two interfaces | Both stacks | FIDO and PKCS#11 in one device | Complexity; must keep interfaces isolated |
| CDC-ACM (serial) | `/dev/ttyACM*` | None | Easy debug console | Must be disabled in production builds |

Recommendation for the first revision: **vendor-specific or CCID with a minimal
custom applet** during development, then CCID emulating the SmartCard-HSM command
set (as pico-hsm does) to reuse OpenSC, or a custom PKCS#11 module if the
command set diverges. The configurator's device knowledge base reserves an entry
for this prototype (matched by the product string `se050`, see the supported
hardware appendix).

## What must be validated before freezing the schematic

| Area | Item to validate | Source of truth |
|---|---|---|
| SE variant | Ordering code provides the needed algorithms (RSA size, Ed25519, curves) | NXP SE050 data sheet and variant table |
| SE electrical | Supply range, enable/reset pin behavior, power-up timing | SE050 data sheet |
| I2C | Pull-up values for 400 kHz and planned higher speeds, bus capacitance, clock stretching behavior with RP2040 I2C block | NXP UM10204 (I2C specification), RP2040 data sheet |
| I2C address | Default 0x48 and any address configuration | SE050 data sheet |
| RP2040 pins | I2C-capable GPIO for chosen instance, no conflict with QSPI, SWD, USB | RP2040 data sheet GPIO function table |
| USB | Crystal, series resistors on D+/D-, ESD part capacitance, connector | RP2040 hardware design guide |
| Flash | QSPI part supported by boot ROM | RP2040 hardware design guide |
| Debug | SWD access strategy and its security consequence | Threat model |
| BOOTSEL | Physical accessibility of the boot mode | Threat model |
| User presence | Button wiring separate from BOOTSEL, debounce | Firmware design |
| LEDs | Colors, current, visibility | Enclosure design |
| Enclosure | Tamper evidence (seals, potting) if desired | Threat model |
| Middleware | Plug & Trust middleware license and port to RP2040 | NXP Plug & Trust repository |
| Supply chain | Authorized distributors for SE parts; attestation verification at provisioning | Procurement |

## Existing open projects

| Project | Hardware | Firmware | Protocols | Lessons for this design |
|---|---|---|---|---|
| Nitrokey 3 | NXP LPC55S69 or nRF52840, plus SE050 on recent batches | Rust, Trussed framework | FIDO2, OpenPGP, PIV, OATH | Trussed separates apps from crypto backends, like ISecureElement; signed updates |
| SoloKeys (Solo v1, Solo 2) | STM32L432 (v1), LPC55S69 (Solo 2) | C (v1), Rust/Trussed (Solo 2) | FIDO2 | Open hardware FIDO2; firmware update security lessons |
| Gnuk | STM32F103 (FST-01, Nitrokey Start) | C, Chopstx RTOS | OpenPGP card | Keys in MCU flash: no secure element, honest documentation of limits |
| pico-keys: pico-fido, pico-hsm | RP2040, RP2350 | C | FIDO2 (pico-fido); SmartCard-HSM compatible HSM over CCID (pico-hsm) | Shows the RP2040 limits and the value of emulating an existing applet; no secure element by default |
| OpenSK | Nordic nRF52840 | Rust (Tock OS) | FIDO2 | Google research firmware; not a certified product |
| Tillitis TKey | Lattice iCE40 FPGA with RISC-V soft core | Open RTL + firmware | Loaded apps (SSH agent, signer) | Measured boot: keys derived from a unique device secret and the hash of the loaded app (compound device identifier); no persistent key storage |
| Nitrokey NetHSM | x86 server platform with TPM | OCaml unikernel (MirageOS) | REST, PKCS#11 | Open network HSM; shows the HA and API layers missing in a USB device |

## DIY device versus certified HSM

| Aspect | DIY RP2040 + SE050 | Certified HSM (e.g. FIPS 140-3 Level 3 network HSM) |
|---|---|---|
| Key confidentiality | SE-level (EAL6+ chip) | Module-level, validated boundary |
| Key misuse protection | Firmware policy on an unprotected MCU | Validated firmware, authenticated roles, secure boot |
| Firmware integrity | None on RP2040 | Signed firmware, validated update process |
| Physical security | Chip only; board is open | Tamper-evident or tamper-responsive enclosure, zeroization |
| Entropy | SE TRNG (not validated as a module entropy source) | Validated entropy source (SP 800-90B, ESV certificate) |
| Algorithms | SE capabilities, no CAVP certificates for the device | CAVP-validated implementations |
| Audit | Optional firmware log | Validated audit facility |
| Roles and quorum | Simple PIN | Crypto officer / user roles, M-of-N |
| Backup | Usually impossible (non-exportable SE keys) | Wrapped backup, cloning |
| Performance | Tens of operations per second at best (verify) | Thousands |
| Cost | Tens of euros | Thousands to tens of thousands of euros |
| Assurance claim | "Uses a CC EAL6+ certified secure element" | "FIPS 140-3 Level 3, certificate NNNN" |

### Why a DIY device cannot claim FIPS 140-3 or Common Criteria

* **Certification applies to a module boundary, not to a component.** The SE050
  certificate covers the SE050. The device boundary (MCU, firmware, USB
  interface, board) was never evaluated. Composite evaluation under Common
  Criteria exists, but it requires an evaluation of the composite product by a
  licensed laboratory with the SE vendor's evaluation evidence.
* **FIPS 140-3 requires** a Security Policy, a validated module (CMVP) tested by an
  accredited laboratory, CAVP certificates for every approved algorithm
  implementation, an ESV certificate for the entropy source, self-tests, defined
  roles and services, and physical security testing for the claimed level.
* **Cost and time.** Evaluations take many months and cost from tens of
  thousands to hundreds of thousands of euros, plus fees for each re-validation
  after a firmware change.
* **Configuration control.** A certified module is frozen in hardware and
  firmware versions; an open project that evolves continuously cannot keep a
  certificate valid.

The honest claim for the companion device is therefore: *"Private keys are
generated and stored in an NXP SE050 secure element, certified Common Criteria
EAL6+ as a component; the device as a whole is not certified."*

## Sources

1. Raspberry Pi, "RP2040 specifications" (production lifetime statement), https://www.raspberrypi.com/products/rp2040/specifications/ , consulted 2026-12-21.
2. Raspberry Pi, "RP2040 Datasheet" and "Hardware design with RP2040", https://datasheets.raspberrypi.com/rp2040/rp2040-datasheet.pdf , consulted 2026-12-21.
3. Raspberry Pi, "RP2350 now available to buy", https://www.raspberrypi.com/news/rp2350-now-available-to-buy/ , consulted 2026-12-21.
4. NXP, "EdgeLock SE050 Plug & Trust secure element" product page and data sheet, https://www.nxp.com/products/SE050 , consulted 2026-12-21.
5. NXP, UM11225 "NXP SE05x T=1 Over I2C Specification", https://www.nxp.com/docs/en/user-guide/UM11225.pdf , consulted 2026-12-21.
6. NXP, "Plug & Trust middleware", https://github.com/NXP/plug-and-trust , consulted 2026-12-21.
7. NXP, UM10204 "I2C-bus specification and user manual", https://www.nxp.com/docs/en/user-guide/UM10204.pdf , consulted 2026-12-21.
8. Microchip, "ATECC608B", https://www.microchip.com/en-us/product/atecc608b , consulted 2026-12-21.
9. Infineon, "OPTIGA Trust M", https://www.infineon.com/optiga-trust-m , consulted 2026-12-21.
10. Nitrokey, "nitrokey-3-firmware", https://github.com/Nitrokey/nitrokey-3-firmware , consulted 2026-12-21.
11. Trussed, https://github.com/trussed-dev/trussed , consulted 2026-12-21.
12. SoloKeys, "solo2", https://github.com/solokeys/solo2 , consulted 2026-12-21.
13. Free Software Initiative of Japan, "Gnuk", https://www.fsij.org/category/gnuk.html , consulted 2026-12-21.
14. Pol Henarejos, "pico-hsm" and "pico-fido", https://github.com/polhenarejos/pico-hsm and https://github.com/polhenarejos/pico-fido , consulted 2026-12-21.
15. Google, "OpenSK", https://github.com/google/OpenSK , consulted 2026-12-21.
16. Tillitis, "TKey developer handbook", https://dev.tillitis.se/ , consulted 2026-12-21.
17. NIST, "FIPS 140-3" and "Entropy Source Validation (ESV)", https://csrc.nist.gov/projects/cryptographic-module-validation-program and https://csrc.nist.gov/projects/cryptographic-module-validation-program/entropy-validations , consulted 2026-12-21.
18. Common Criteria, "Composite product evaluation for smart cards and similar devices", https://www.commoncriteriaportal.org/ , consulted 2026-12-21.
