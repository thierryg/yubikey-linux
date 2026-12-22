# Security Keys

A **security key** is a personal hardware authenticator: a USB and often NFC
device that holds one person's credentials (FIDO2 passkeys, PIV certificates,
OpenPGP keys, OATH seeds) and performs the private-key operations on their
behalf, usually after a PIN and a physical touch. It is not an HSM. It has no
multi-user access control, no audit log, no key backup by design and
microcontroller-class performance. Its strength lies elsewhere: it is cheap,
portable, phishing-resistant (FIDO2 binds credentials to the web origin) and
requires physical presence.

This chapter inventories the security key families relevant to a Linux user,
details the YubiKey 5 application set, compares the products, and gives a
selection method, a backup-key strategy, and an explicit list of what a security
key is *not*.

## Families of personal authenticators

| Family | Protocols | Examples | Category in this book |
|---|---|---|---|
| FIDO-only keys | FIDO U2F, FIDO2/CTAP2 (WebAuthn, passkeys, `sk-` SSH keys) | Yubico Security Key series, Google Titan, Feitian ePass FIDO, Token2 T2F2, Thetis, Swissbit iShield Key | Authentication device |
| Multi-application keys | FIDO2 + PIV + OpenPGP + OATH + OTP | YubiKey 5 series, Nitrokey 3, Feitian AllinPass (verify applets), Swissbit iShield Key Pro (verify) | Security key |
| OpenPGP tokens | OpenPGP card | Nitrokey Start (Gnuk), Nitrokey Pro 2, OpenPGP smart cards | Cryptographic token |
| Hardware secret managers | Typed passwords, TOTP, FIDO2, SSH/GPG via agent | OnlyKey | Secret manager |
| Biometric keys | FIDO2 with on-device fingerprint match | YubiKey Bio series, Feitian BioPass, Token2 Bio | Authentication device |

## Yubico

### Product lines (consulted 2026-12-21)

| Series | Models | Protocols | Notes |
|---|---|---|---|
| YubiKey 5 | 5 NFC (USB-A), 5C NFC (USB-C), 5C, 5 Nano, 5C Nano, 5Ci (USB-C + Lightning) | FIDO2, U2F, PIV, OpenPGP, OATH-TOTP/HOTP, Yubico OTP, challenge-response, static password | Flagship; firmware 5.7 since 2024 |
| YubiKey 5 FIPS | Same form factors | Same as YubiKey 5, FIPS-approved mode | FIPS 140-2 (firmware 5.4) and FIPS 140-3 (firmware 5.7) generations; verify the CMVP certificate for the purchased firmware |
| YubiKey 5 CSPN | Subset of form factors | Same as YubiKey 5 | ANSSI CSPN certification (verify current certificate and firmware) |
| Security Key | Security Key NFC, Security Key C NFC (and Enterprise Edition) | FIDO2, U2F only | Cheapest Yubico key; no PIV/OpenPGP/OTP |
| YubiKey Bio | Bio (USB-A, USB-C), Bio Multi-protocol Edition | FIDO2, U2F (Bio); FIDO2 + PIV (Multi-protocol Edition) | Fingerprint match on device; no NFC |
| YubiHSM 2 | See chapter on USB HSMs | HSM | Not a security key |

Yubico firmware is **not field-upgradable**. A vulnerability fixed in a later
firmware (for example the ECDSA side-channel "EUCLEAK" in the Infineon library,
fixed in 5.7) requires replacing the key. Read the firmware version with
`ykman info` before deploying a fleet.

### YubiKey 5 applications

The YubiKey 5 is a set of independent applications sharing one secure
microcontroller. Each application has its own storage, its own PIN or password,
and its own reset command. Resetting PIV does not touch FIDO2 credentials, and so
on.

![YubiKey 5 USB interfaces and applications](diagrams/31-yubikey-applications.svg)

| Application | USB interface | Credentials (firmware 5.7; earlier in brackets) | Secret / PIN | Linux tooling | Typical use |
|---|---|---|---|---|---|
| FIDO2 (CTAP 2.1) | FIDO HID | 100 discoverable credentials (25) ; unlimited non-discoverable | FIDO2 PIN (4-63 chars, 8 retries) | libfido2 (`fido2-token`), `ykman fido`, OpenSSH `sk-` keys, pam-u2f, systemd-cryptenroll | WebAuthn, passkeys, SSH, PAM, LUKS |
| FIDO U2F | FIDO HID | Unlimited (key wrapping) | None (touch) | libfido2, pam-u2f | Legacy second factor |
| PIV (SP 800-73-4) | CCID | Slots 9a, 9c, 9d, 9e + 20 retired slots (82-95) + f9 attestation | PIN (6-8), PUK, management key (3DES or AES on 5.4+) | `ykman piv`, `yubico-piv-tool`, OpenSC, `libykcs11.so` | X.509 login, smart-card SSH, S/MIME, VPN, code signing |
| OpenPGP card 3.4 | CCID | Signature, decryption, authentication keys + attestation key | User PIN, Admin PIN, Reset code | GnuPG `scdaemon`, `ykman openpgp` | Git and email signing, SSH via gpg-agent, `pass` |
| OATH | CCID | 64 credentials (32) | Optional access password | `ykman oath`, Yubico Authenticator | TOTP/HOTP codes |
| Yubico OTP | OTP HID (keyboard) | 2 slots shared with the next three | Access code (optional) | `ykman otp`, `ykpersonalize` | Yubico OTP validation (YubiCloud or own server) |
| Challenge-response | OTP HID | Same 2 slots | Access code | `ykman otp chalresp`, `ykchalresp` | KeePassXC, yubico-pam challenge-response, LUKS legacy scripts |
| Static password | OTP HID (keyboard) | Same 2 slots | Access code | `ykman otp static` | Legacy systems (weak: typed in clear) |
| HMAC-SHA1 / OATH-HOTP slot | OTP HID | Same 2 slots | Access code | `ykman otp hotp` | HOTP typed as keyboard |
| YubiHSM Auth | CCID | 32 credentials | Credential password | `yubihsm-auth` | Stores YubiHSM 2 session credentials |
| Secure channel (SCP03 / SCP11) | CCID | Card manager keys | Key set | `ykman` (5.7.2+ for SCP11; verify) | Protects APDUs over NFC or untrusted readers |

> **Note.** The "2 slots" of the OTP application are a short and a long touch.
> Slot 1 is pre-programmed with a Yubico OTP credential registered on YubiCloud;
> overwriting it is irreversible for that credential.

### Firmware 5.7 changes worth knowing

| Area | Change in 5.7 (Yubico release notes, consulted 2026-12-21) |
|---|---|
| FIDO2 | 100 discoverable credentials; CTAP 2.1 features such as enterprise attestation and PIN complexity policy |
| PIV | RSA 3072/4096, Ed25519 and X25519 key types; key move/delete |
| OpenPGP | RSA 4096 confirmed; Curve25519 since 5.2.3 |
| OATH | 64 credentials |
| Crypto library | Yubico's own library replaces the Infineon library affected by EUCLEAK (CVE: see the NinjaLab report) |

## Nitrokey

Nitrokey GmbH (Berlin) publishes open-source firmware and hardware designs.

| Model | Protocols | Hardware | Firmware | Status |
|---|---|---|---|---|
| Nitrokey 3A NFC, 3C NFC, 3A Mini | FIDO2, U2F, OpenPGP (opcard), PIV (piv-authenticator; feature status depends on release), OATH + password safe ("secrets app") | NXP LPC55S69 (NFC models) or Nordic nRF52840 (Mini), plus NXP SE050 secure element on recent batches (verify) | Rust, built on the Trussed framework; field-upgradable, signed | Current |
| Nitrokey Pro 2 | OpenPGP card, OTP (TOTP/HOTP), password safe | Smart card (OpenPGP card) + STM32 | Open source | Legacy |
| Nitrokey Storage 2 | As Pro 2 + encrypted mass storage | Smart card + STM32 + flash | Open source | Legacy |
| Nitrokey Start | OpenPGP (Gnuk) | STM32F103 (no secure element) | Gnuk | Legacy, cheap |
| Nitrokey FIDO2 | FIDO2, U2F | STM32 (Solo v1 based) | Open source | Replaced by Nitrokey 3 |
| Nitrokey Passkey | FIDO2 only | nRF52840 | Open source | Current (verify) |

The Nitrokey 3 is the main open-source alternative to the YubiKey 5: its
firmware can be audited and updated (`nitropy nk3 update`). The trade-off is that
updatability widens the attack surface (a signed update path) and that some
applications have lagged behind YubiKey feature parity; check the release notes
of the firmware you deploy.

## Other vendors

| Vendor | Product(s) | Protocols | Distinctive point |
|---|---|---|---|
| Google | Titan Security Key (USB-C/NFC 2023 generation; earlier USB-A/NFC and Bluetooth, the Bluetooth model was recalled in 2019 for a pairing flaw) | FIDO2, U2F | Passkey storage on the 2023 model (Google announced capacity in the hundreds; verify); earlier units built by Feitian |
| SoloKeys | Solo v1, Solo 2 | FIDO2, U2F (Solo 2 has CCID and planned PIV/OpenPGP via Trussed) | Fully open source (v1 in C, Solo 2 in Rust on LPC55S69); company activity has slowed, check availability |
| CryptoTrust | OnlyKey, OnlyKey DUO | FIDO2, U2F, TOTP, HOTP, typed passwords, OpenPGP/SSH via `onlykey-agent` | On-device 6-button PIN pad, 24 password slots, plausible deniability profile, self-destruct after failed PINs |
| Feitian | ePass FIDO, BioPass, AllinPass, ePass K9 (verify catalog) | FIDO2, U2F, some with PIV/OpenPGP/OATH | Large range, OEM for others |
| Token2 (Switzerland) | T2F2 PIN+ series, Bio series, programmable TOTP tokens | FIDO2, U2F, TOTP/HOTP | Very large passkey capacity on recent models (vendor claims; verify), low price |
| Thetis | Thetis FIDO2, Thetis Pro | FIDO2, U2F | Low cost |
| Swissbit | iShield Key, iShield Key Pro | FIDO2, U2F (Pro: PIV, OATH; verify) | Made in Germany/Switzerland, industrial supply chain |
| Kensington, HID, Thales (SafeNet eToken FIDO), Idem Key and others | Various | FIDO2 mostly | Enterprise distribution channels |

## Comparison tables

### Protocol coverage

| Product | FIDO2 | U2F | PIV | OpenPGP | OATH | Yubico OTP / chal-resp | PKCS#11 path |
|---|---|---|---|---|---|---|---|
| YubiKey 5 | Yes | Yes | Yes | Yes | Yes | Yes | `libykcs11.so` or OpenSC (PIV) |
| YubiKey Security Key | Yes | Yes | No | No | No | No | None |
| YubiKey Bio | Yes | Yes | Multi-protocol Edition only | No | No | No | PIV (MPE) |
| Nitrokey 3 | Yes | Yes | Firmware dependent | Yes | Yes | No (HOTP via secrets app) | OpenSC (PIV, OpenPGP) |
| Nitrokey Pro 2 | No | No | No | Yes | Yes | No | OpenSC (OpenPGP) |
| Google Titan | Yes | Yes | No | No | No | No | None |
| Solo 2 | Yes | Yes | Planned (verify) | Planned (verify) | No | No | None |
| OnlyKey | Yes | Yes | No | Via agent | TOTP | Chal-resp (HMAC-SHA1) | None |
| Swissbit iShield Key Pro | Yes | Yes | Verify | No | Verify | No | Verify |

### Hardware, openness and certifications

| Product | Connectors | NFC | Open-source firmware | Updatable firmware | Certifications (verify per model and firmware) |
|---|---|---|---|---|---|
| YubiKey 5 NFC / 5C NFC | USB-A / USB-C | Yes | No (SDKs and tools are open) | No | FIDO Certified; FIPS 140-2/140-3 for FIPS series; CSPN for CSPN series |
| YubiKey 5C / 5 Nano / 5C Nano | USB-C / USB-A | No | No | No | Same |
| YubiKey 5Ci | USB-C + Lightning | No | No | No | FIDO Certified |
| Nitrokey 3 NFC | USB-A / USB-C | Yes | Yes (Apache/MIT) | Yes (signed) | FIDO Certified (verify level) |
| Google Titan (2023) | USB-C | Yes | Partially (verify; OpenSK lineage) | No | FIDO Certified |
| Solo 2 | USB-A / USB-C | Yes | Yes | Yes | FIDO Certified (verify) |
| OnlyKey | USB-A / USB-C adapter | No | Yes | Yes | FIDO Certified (verify) |
| Token2 PIN+ | USB-A / USB-C | Yes (most) | No | No | FIDO Certified |
| Swissbit iShield Key | USB-A / USB-C | Yes | No | No | FIDO Certified (verify) |

FIDO Alliance certification has levels (L1 functional and basic security, L1+,
L2, L3 and L3+ with increasing hardware attack resistance). Most consumer keys are
certified at L1 or L2; check the FIDO certified products directory for the exact
level and firmware.

## How to choose

| Need | Recommended class | Example |
|---|---|---|
| Phishing-resistant web login and passkeys only | FIDO-only key | Yubico Security Key C NFC, Token2, Titan |
| Linux admin: SSH, sudo, Git signing, GPG, VPN certificates | Multi-application key | YubiKey 5C NFC, Nitrokey 3C NFC |
| Auditable firmware, sovereignty, update capability | Open-source key | Nitrokey 3, Solo 2 |
| Regulated environment (US federal, FIPS) | FIPS-validated key | YubiKey 5 FIPS series |
| French public-sector environment | CSPN-certified key | YubiKey 5 CSPN series (verify current certificate) |
| Shared kiosk or no-PIN biometric | Biometric key | YubiKey Bio |
| Offline password typing for legacy systems | Secret manager | OnlyKey |
| Server keys, CA keys, unattended signing | Not a security key | USB or network HSM |

Decision questions, in order:

1. **Protocols.** List every target (web, SSH, PAM, GPG, PIV, VPN, Wi-Fi
   802.1X). If anything beyond FIDO2 is needed, exclude FIDO-only keys.
2. **Connectors.** USB-C laptops, USB-A servers and KVMs, NFC phones. Prefer
   one model across the fleet.
3. **Certification.** Only when a policy requires it; it pins firmware versions.
4. **Openness and updates.** A non-updatable key is immune to malicious updates
   but stuck with its bugs; an updatable key is the reverse.
5. **Backup.** Budget two keys per person from day one.

**Author's recommendation for a Linux engineer:** YubiKey 5C NFC as primary,
plus a second key (another 5C NFC or 5 NFC) enrolled on the same services and
stored in a safe place.

## Backup key strategy

FIDO2 private keys cannot be exported: a lost key means lost credentials unless a
second key was enrolled. Different applications need different backup
approaches:

| Application | Backup method | Caveat |
|---|---|---|
| FIDO2 / passkeys / U2F | Enroll every key on every service; for SSH, generate one `sk-` key per token and add both public keys to `authorized_keys` | Services that allow only one key are a risk; prefer those that allow several |
| PAM (pam-u2f) | Add one line per key in `~/.config/Yubico/u2f_keys` (or the central mapping file) | Test login with each key separately |
| LUKS (systemd-cryptenroll) | Enroll both FIDO2 tokens and keep a recovery key (`--recovery-key`) offline | Never remove the passphrase slot before testing |
| OpenPGP | Generate keys offline (air-gapped), back them up to encrypted media, `keytocard` to both tokens; or keep a primary key offline and separate subkeys per token | On-card generation forbids backup by design |
| PIV | Either generate on-card (no backup, re-issue on loss) or generate off-card and import into both keys | Imported keys lose the "generated on device" attestation |
| OATH (TOTP) | Add the seed to both keys at enrollment time (scan the QR code twice) | Many services show the seed only once |
| Yubico OTP | Program a second credential on the backup key and register it | YubiCloud credentials cannot be duplicated |

> **Security.** A backup key stored next to the primary one protects against
> loss but not against theft or fire. Keep it off-site, and test it every few
> months: a backup that was never tested is a hypothesis.

## Limits: what a security key is not

| It is not... | Why | Use instead |
|---|---|---|
| A network HSM | One user, one host at a time, low throughput, no HA, no audit | Network or cloud HSM |
| A file storage device | No mass storage (except the legacy Nitrokey Storage); a few KB per application | Encrypted USB drive, LUKS volume |
| A full password manager | OATH stores codes, OTP slots store 2 static secrets at most | KeePassXC with challenge-response, Bitwarden/`pass` with the key as second factor |
| A disk encryption device by itself | LUKS needs an integration (systemd-cryptenroll FIDO2 or PKCS#11, clevis); the key only unlocks a keyslot | systemd-cryptenroll, clevis, tpm2 |
| A package signing appliance | DEB/RPM signing works indirectly (GPG subkey on the OpenPGP applet, touch per signature), unsuitable for CI throughput | USB/network HSM, signing service |
| A backup-able key store | FIDO keys are non-exportable; PIV and OpenPGP on-card keys too | Enroll several keys; generate offline when backup is mandatory |
| A tamper-evident audit device | No log of operations | YubiHSM 2 audit log, HSM |
| Immune to malware on the host | Malware can trigger operations when the user touches the key for something else | Touch policy "always", PIN per operation, cached touch disabled |

## Sources

1. Yubico, "YubiKey 5 Series technical manual", https://docs.yubico.com/hardware/yubikey/yk-tech-manual/ , consulted 2026-12-21.
2. Yubico, "YubiKey firmware 5.7 release notes and feature summary", https://docs.yubico.com/hardware/yubikey/yk-tech-manual/whats-new-in-fw.html , consulted 2026-12-21.
3. Yubico, "Products" catalog, https://www.yubico.com/products/ , consulted 2026-12-21.
4. Yubico, "ykman CLI user guide", https://docs.yubico.com/software/yubikey/tools/ykman/ , consulted 2026-12-21.
5. Yubico Security Advisory YSA-2024-03 (Infineon ECDSA side channel), https://www.yubico.com/support/security-advisories/ysa-2024-03/ , consulted 2026-12-21.
6. NinjaLab, "EUCLEAK: Side-channel attack on the YubiKey 5 series" (2024), https://ninjalab.io/eucleak/ , consulted 2026-12-21.
7. Nitrokey, documentation for Nitrokey 3, https://docs.nitrokey.com/nitrokeys/nitrokey3/ , consulted 2026-12-21.
8. Trussed framework, https://trussed.dev/ , consulted 2026-12-21.
9. Google, "Titan Security Key", https://store.google.com/product/titan_security_key , consulted 2026-12-21.
10. SoloKeys, https://solokeys.com/ and https://github.com/solokeys/solo2 , consulted 2026-12-21.
11. CryptoTrust, "OnlyKey documentation", https://docs.onlykey.io/ , consulted 2026-12-21.
12. Token2, product catalog, https://www.token2.com/shop/category/fido2-keys , consulted 2026-12-21.
13. Swissbit, "iShield Key", https://www.swissbit.com/en/products/ishield-key/ , consulted 2026-12-21.
14. FIDO Alliance, "FIDO Certified Products" and "Authenticator Certification Levels", https://fidoalliance.org/certification/authenticator-certification-levels/ , consulted 2026-12-21.
15. Yubico, pam-u2f, https://developers.yubico.com/pam-u2f/ , consulted 2026-12-21.
