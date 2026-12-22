# Appendix: Supported Hardware

This appendix lists the hardware known to the **yubikey-linux** configurator. It
is a rendering of the device knowledge base shipped with the application,
`src/yubikey_linux/data/devices.json` (schema version 1, 38 entries at the time
of writing). The knowledge base is a starting point: the configurator never
claims a function from the table alone. Every capability is confirmed, refined
or contradicted at run time by the device providers (`ykman`, `gpg --card-status`,
`fido2-token`, `pkcs11-tool`, `yubihsm-shell`, sysfs).

> **Note.** A device missing from this appendix is still handled: the generic
> rules (vendor ID, CCID or FIDO HID interface class, TPM in sysfs) recognize
> it with a lower confidence, and the providers probe what it really offers.

## How a device is identified

Identification is a chain of responsibility (`devices/identify.py`). Each rule
either recognizes the USB device or passes it to the next one; the first match
wins and records its **confidence**.

![Identification chain of the configurator](diagrams/90-identification-chain.svg)

| Order | Rule | Knowledge base key | Confidence label | Example |
|---|---|---|---|---|
| 1 | Exact USB vendor and product ID | `match.vid` + `match.pid` | `vidpid` | `1050:0407` is a YubiKey 4/5 with OTP+FIDO+CCID enabled |
| 2 | Regular expression on the USB product string | `match.product_regex` | `product` | `(?i)luna` for Thales Luna USB HSM |
| 3 | Vendor ID only (unknown product of a known security vendor) | `match.vid` without `pid` | `vendor` | `096e` (Feitian), `0529` (Thales/SafeNet) |
| 4 | Generic USB interface class | none (built in) | `class` | Any interface of class 0x0B (CCID) gives `smartcard_reader`; a HID interface with usage page 0xF1D0 (FIDO) gives `authentication_device`; both give `security_key` |
| 5 | Fallback | none | `none` | Category `unknown`, vendor name from the `vendors` table or USB manufacturer string |

Two further sources complete the chain:

* **ATR rules** (`match.atr_regex`, confidence `atr`). A smart card or CCID
  token is recognized from its Answer To Reset, read through PC/SC. The ATR is
  normalized to uppercase hexadecimal without separators before the regular
  expression is applied, so `3B:F8:...` and `3bf8...` are equivalent. Historical
  bytes often carry an ASCII marker: `48534D31` is "HSM1" (SmartCard-HSM),
  `597562694B6579` is "YubiKey". The lookup is implemented by
  `KnowledgeBase.by_atr()`; in the code base consulted for this edition it is not
  yet called by the USB identification chain, so ATR identification applies to
  cards and readers inspected through PC/SC (verify in the current release).
* **TPM via sysfs** (`devices/tpm.py`, confidence `sysfs`). TPMs are not USB
  devices. The detector enumerates `/sys/class/tpm/tpmN` (skipping `tpmrmN`),
  reads `tpm_version_major`, the ACPI description and HID, and reports one
  device per chip in category `trusted_platform` with capability `tpm2`
  `available` for a TPM 2.0 and `unsupported` for a TPM 1.2. The device node
  reported is `/dev/tpmrmN` (resource manager) when present, else `/dev/tpmN`.

### Confidence levels

| Confidence | Meaning | Trust in the static capability list |
|---|---|---|
| `vidpid` | Documented USB ID | High: the PID encodes which USB interfaces are enabled |
| `product` | USB product string matched a regular expression | Medium: strings can be spoofed or change with firmware |
| `atr` | Smart card ATR matched | Medium: identifies the applet family, not the exact firmware |
| `vendor` | Only the vendor ID is known | Low: capabilities come from probes only |
| `class` | Generic USB class rule | Low: only the transport is known |
| `sysfs` | Kernel TPM class entry | High for presence and version |
| `none` | Nothing matched | Device listed as unknown |

## Capability states

Every capability of a detected device carries one state
(`core/capability.py`, `CapabilityState`) and the source that established it.

| State | Meaning | Typical cause | What the GUI/CLI does |
|---|---|---|---|
| `available` | Confirmed usable | Probed on the device, or implied by an enabled USB interface | Offers the related usages and assistants |
| `unavailable` | The model supports it, but it cannot be used now | Application disabled on the YubiKey (`ykman config`), PIN blocked, required tool or PKCS#11 module not installed, connector not running | Shows the reason and the corrective action (enable, install, unblock) |
| `unsupported` | The hardware does not implement it | FIDO-only key asked for PIV; TPM 1.2 asked for TPM 2.0 | Hides or greys out the usage |
| `requires_firmware` | Needs a newer or different firmware | Example: EdDSA in PIV requires YubiKey firmware 5.7 | Explains which firmware is needed; Yubico firmware cannot be upgraded, Nitrokey 3 can |
| `unknown` | Could not be determined | No provider available for the device | Suggests installing the provider tool |

Merge rule: the knowledge base gives initial `available` states; probe results
from providers are authoritative and replace them. When a non-authoritative
source is merged, a more informative state (`unavailable`, `unsupported`,
`requires_firmware`) wins over `available`, which wins over `unknown`.

### Capability identifiers

| Identifier | Description |
|---|---|
| `fido_u2f` | FIDO U2F (CTAP1) second factor |
| `fido2` | FIDO2 / WebAuthn (CTAP2) authenticator |
| `otp_yubico` | Yubico OTP (44-character one-time password) |
| `oath_totp` | OATH TOTP (RFC 6238) on-device secrets |
| `oath_hotp` | OATH HOTP (RFC 4226) on-device secrets |
| `challenge_response` | HMAC-SHA1 challenge-response slot |
| `static_password` | Static password typed as a keyboard |
| `piv` | PIV smart card (NIST SP 800-73) X.509 keys |
| `openpgp` | OpenPGP card application |
| `pkcs11` | PKCS#11 access through a module |
| `hsm_native` | Native HSM command set (vendor SDK) |
| `smartcard_hsm` | SmartCard-HSM applet |
| `tpm2` | TPM 2.0 platform module |
| `rsa` | RSA key generation and use |
| `ecc` | ECC (NIST / Brainpool) keys |
| `eddsa` | EdDSA (Ed25519) keys |
| `aes` | AES symmetric keys |
| `hmac` | HMAC keys |

### USB interface labels

| Label | USB meaning | Linux access path |
|---|---|---|
| `otp` | HID keyboard interface used by the OTP application | `/dev/hidraw*`, `ykman otp` |
| `fido` | HID interface with FIDO usage page 0xF1D0 | `/dev/hidraw*`, libfido2 (udev `uaccess` rule needed) |
| `ccid` | Smart card interface class 0x0B | pcscd + libccid |
| `hid` | Generic HID (vendor protocol) | `/dev/hidraw*` |
| `vendor` | Vendor-specific class 0xFF | libusb (udev rule needed) |
| `mass_storage` | USB mass storage | block device |

## Known USB vendor IDs

| VID | Vendor |
|---|---|
| `1050` | Yubico |
| `20a0` | Nitrokey |
| `1209` | pid.codes (open hardware, e.g. SoloKeys) |
| `0483` | STMicroelectronics (SoloKeys v1) |
| `18d1` | Google |
| `096e` | Feitian |
| `1d50` | OpenMoko (OnlyKey) |
| `0529` | Thales / SafeNet (Aladdin) |
| `2ab6` | Raspberry Pi (RP2040 based projects) |
| `2e8a` | Raspberry Pi |

## Device catalog by category

### Multi-function hardware security key (`security_key`)

| Vendor | Model | Match | USB interfaces | Capabilities | Confidence | Notes |
|---|---|---|---|---|---|---|
| Yubico | YubiKey NEO (OTP) | `1050:0110` | otp | `otp_yubico`, `challenge_response`, `static_password` | vidpid | - |
| Yubico | YubiKey NEO (OTP+CCID) | `1050:0111` | otp, ccid | `otp_yubico`, `challenge_response`, `static_password`, `openpgp`, `piv`, `oath_totp`, `oath_hotp` | vidpid | - |
| Yubico | YubiKey NEO (CCID) | `1050:0112` | ccid | `openpgp`, `piv`, `oath_totp`, `oath_hotp` | vidpid | - |
| Yubico | YubiKey NEO (FIDO) | `1050:0113` | fido | `fido_u2f` | vidpid | - |
| Yubico | YubiKey NEO (OTP+FIDO) | `1050:0114` | otp, fido | `otp_yubico`, `challenge_response`, `fido_u2f` | vidpid | - |
| Yubico | YubiKey NEO (FIDO+CCID) | `1050:0115` | fido, ccid | `fido_u2f`, `openpgp`, `piv`, `oath_totp`, `oath_hotp` | vidpid | - |
| Yubico | YubiKey NEO (OTP+FIDO+CCID) | `1050:0116` | otp, fido, ccid | `otp_yubico`, `challenge_response`, `fido_u2f`, `openpgp`, `piv`, `oath_totp`, `oath_hotp` | vidpid | - |
| Yubico | YubiKey 4/5 (OTP only enabled) | `1050:0401` | otp | `otp_yubico`, `challenge_response`, `static_password` | vidpid | - |
| Yubico | YubiKey 4/5 or Security Key series (FIDO only enabled) | `1050:0402` | fido | `fido_u2f`, `fido2` | vidpid | - |
| Yubico | YubiKey 4/5 (OTP+FIDO) | `1050:0403` | otp, fido | `otp_yubico`, `challenge_response`, `static_password`, `fido_u2f`, `fido2` | vidpid | - |
| Yubico | YubiKey 4/5 (CCID only enabled) | `1050:0404` | ccid | `openpgp`, `piv`, `oath_totp`, `oath_hotp`, `pkcs11` | vidpid | - |
| Yubico | YubiKey 4/5 (OTP+CCID) | `1050:0405` | otp, ccid | `otp_yubico`, `challenge_response`, `static_password`, `openpgp`, `piv`, `oath_totp`, `oath_hotp`, `pkcs11` | vidpid | - |
| Yubico | YubiKey 4/5 (FIDO+CCID) | `1050:0406` | fido, ccid | `fido_u2f`, `fido2`, `openpgp`, `piv`, `oath_totp`, `oath_hotp`, `pkcs11` | vidpid | - |
| Yubico | YubiKey 4/5 (OTP+FIDO+CCID) | `1050:0407` | otp, fido, ccid | `otp_yubico`, `challenge_response`, `static_password`, `fido_u2f`, `fido2`, `openpgp`, `piv`, `oath_totp`, `oath_hotp`, `pkcs11` | vidpid | - |
| Yubico | YubiKey Plus (OTP+FIDO) | `1050:0410` | otp, fido | `otp_yubico`, `challenge_response`, `fido_u2f` | vidpid | - |
| Nitrokey | Nitrokey 3 (A/C, mini, NFC) | `20a0:42b2` | fido, ccid | `fido_u2f`, `fido2`, `openpgp`, `piv`, `oath_totp`, `oath_hotp`, `pkcs11` | vidpid | OpenPGP, PIV and OATH availability depends on the firmware release (opcard / piv-authenticator / secrets app). |
| Yubico | YubiKey (CCID interface, identified by ATR) | ATR regex `597562694B6579` | ccid | `openpgp`, `piv`, `oath_totp`, `oath_hotp`, `pkcs11` | atr | The ATR historical bytes carry the ASCII marker 'YubiKey'. |
| arduino-hsm (open hardware) | Portenta H7 + NXP SE050C2 (DIY prototype) | `1209:0001` + product regex `(?i)arduino-hsm` | fido, otp, ccid | `fido2`, `fido_u2f`, `openpgp`, `piv`, `oath_totp`, `oath_hotp`, `challenge_response`, `otp_yubico` | vidpid | Uncertified DIY prototype (companion `arduino-hsm` project). `1209:0001` is the shared pid.codes test PID, so the entry only matches when the USB product string contains `arduino-hsm`; it takes precedence over the generic SE050 rule. |

### Authentication device (FIDO2 / U2F / OTP) (`authentication_device`)

| Vendor | Model | Match | USB interfaces | Capabilities | Confidence | Notes |
|---|---|---|---|---|---|---|
| Yubico | YubiKey (Gen 1/2, Standard) | `1050:0010` | otp | `otp_yubico`, `challenge_response`, `static_password` | vidpid | - |
| Yubico | Security Key by Yubico (U2F/FIDO2) | `1050:0120` | fido | `fido_u2f`, `fido2` | vidpid | - |
| Nitrokey | Nitrokey FIDO U2F | `20a0:4287` | fido | `fido_u2f` | vidpid | - |
| Nitrokey | Nitrokey FIDO2 | `20a0:42b1` | fido | `fido_u2f`, `fido2` | vidpid | - |
| SoloKeys | Solo (v1) | `0483:a2ca` | fido | `fido_u2f`, `fido2` | vidpid | - |
| SoloKeys | Solo 2 | `1209:beee` | fido, ccid | `fido_u2f`, `fido2` | vidpid | - |
| Google | Titan Security Key (USB-C, 2023+) | `18d1:5026` | fido | `fido_u2f`, `fido2` | vidpid | - |
| Google | Titan Security Key (Feitian-built) | `096e:0858` | fido | `fido_u2f` | vidpid | - |
| Feitian | Feitian security key / token | VID `096e` (any PID) | - | reported at run time | vendor | Vendor-level match; capabilities are probed at run time. |
| Swissbit | iShield Key | product regex `(?i)ishield` | fido | `fido_u2f`, `fido2` | product | - |

### Cryptographic token (OpenPGP / PIV / PKCS#11) (`cryptographic_token`)

| Vendor | Model | Match | USB interfaces | Capabilities | Confidence | Notes |
|---|---|---|---|---|---|---|
| Nitrokey | Nitrokey Pro / Pro 2 | `20a0:4108` | ccid, hid | `openpgp`, `oath_totp`, `oath_hotp`, `pkcs11` | vidpid | - |
| Nitrokey | Nitrokey Storage / Storage 2 | `20a0:4109` | ccid, hid, mass_storage | `openpgp`, `oath_totp`, `oath_hotp`, `pkcs11` | vidpid | - |
| Nitrokey | Nitrokey Start (Gnuk) | `20a0:4211` | ccid | `openpgp` | vidpid | - |
| Thales (SafeNet) | SafeNet eToken / Luna family token | VID `0529` (any PID) | ccid | `pkcs11` | vendor | Requires the vendor SafeNet Authentication Client (libeToken.so) or Luna client (libCryptoki2_64.so). |
| Various | OpenPGP card (ISO 7816 / CCID) | ATR regex `0031[CF]573C001` | ccid | `openpgp` | atr | - |

### Hardware Security Module (`hsm`)

| Vendor | Model | Match | USB interfaces | Capabilities | Confidence | Notes |
|---|---|---|---|---|---|---|
| Yubico | YubiHSM 2 | `1050:0030` | vendor | `hsm_native`, `pkcs11`, `rsa`, `ecc`, `eddsa`, `aes`, `hmac` | vidpid | Accessed through yubihsm-connector (HTTP on 127.0.0.1:12345) or directly by libyubihsm over USB; PKCS#11 via yubihsm_pkcs11.so. |
| Nitrokey | Nitrokey HSM / HSM 2 (SmartCard-HSM) | `20a0:4230` | ccid | `smartcard_hsm`, `pkcs11`, `rsa`, `ecc`, `aes` | vidpid | Uses the CardContact SmartCard-HSM applet; PKCS#11 through OpenSC (opensc-pkcs11.so) or sc-hsm-embedded. |
| Thales | Luna USB HSM | product regex `(?i)luna` | - | `pkcs11`, `hsm_native` | product | Driven by the Thales Luna client (proprietary). Identification relies on the USB product string. |
| CardContact | SmartCard-HSM (card, USB token, MicroSD) | ATR regex `48534D31` | ccid | `smartcard_hsm`, `pkcs11`, `rsa`, `ecc`, `aes` | atr | The ATR historical bytes carry the ASCII marker 'HSM1'. |
| Open hardware | RP2040 + NXP SE050 USB HSM (project prototype) | product regex `(?i)se050` | vendor | reported at run time | product | Reserved for the companion open-hardware device; capabilities are reported by the device itself. |

### Hardware secret / password manager (`secret_manager`)

| Vendor | Model | Match | USB interfaces | Capabilities | Confidence | Notes |
|---|---|---|---|---|---|---|
| CryptoTrust | OnlyKey | `1d50:60fc` | hid, fido | `fido_u2f`, `fido2`, `oath_totp`, `static_password`, `challenge_response` | vidpid | - |

### Trusted platform hardware (TPM / Secure Element) (`trusted_platform`)

No static entry: devices of this category are recognized at run time (see the match rules below).

### Smart-card reader or CCID token (`smartcard_reader`)

No static entry: devices of this category are recognized at run time (see the match rules below).

### Unclassified device (`unknown`)

No static entry: devices of this category are recognized at run time (see the match rules below).

## Notes on specific entries

| Entry | Remark |
|---|---|
| YubiKey PIDs `0401` to `0407` | The PID reflects which USB interfaces are enabled, not the model: a YubiKey 5 NFC with only FIDO enabled presents `1050:0402`, the same as a Security Key. The `ykman` provider reads the real model, form factor, firmware and serial number |
| YubiKey NEO PIDs `0110` to `0116` | Same principle for the NEO generation |
| YubiHSM 2 `1050:0030` | Accessed through `yubihsm-connector` or directly by libyubihsm; needs a udev rule granting access to the connector user |
| Nitrokey HSM 2 `20a0:4230` and SmartCard-HSM ATR | Same applet; PKCS#11 through OpenSC or sc-hsm-embedded |
| Nitrokey 3 `20a0:42b2` | Applet availability (OpenPGP, PIV, OATH) depends on the firmware release; Nitrokey firmware is updatable, so `requires_firmware` is actionable |
| Thales entries | Vendor-level (`0529`) and product-string (`luna`) matches only; require proprietary clients |
| Google Titan (Feitian-built, `096e:0858`) | Listed with U2F only; probe with `fido2-token -I` for FIDO2 support |
| OnlyKey `1d50:60fc` | Category `secret_manager`; the OpenMoko VID is shared by many open projects, the PID identifies OnlyKey |
| RP2040 + SE050 prototype | Reserved for the companion open-hardware device (see the open-hardware chapter); capabilities are reported by the device itself |
| arduino-hsm `1209:0001` | Matches only with the product string `arduino-hsm Portenta H7 SE050 FIDO+CCID` (FIDO HID + keyboard HID + CCID); another board on the shared test PID falls back to the vendor or product rules. Not certified (FIDO Alliance, FIPS, CC): for experiments, not production secrets |

## Adding a device

1. Collect `lsusb -v -d VID:PID`, the product string, and for CCID devices the
   ATR (`pcsc_scan` or `opensc-tool --atr`).
2. Add an entry with a unique `id`, a `category` from the `categories` table and
   capability identifiers from the table above (the loader rejects unknown
   values and invalid regular expressions).
3. Set `confidence` to how the entry was established, and document any
   firmware dependency in `notes`.
4. Run the test suite; the knowledge base is validated at load time.

Without editing the package, a user definition does the same: the GUI
**New device** wizard (or a hand-written JSON file) stores one entry per file
in `~/.config/yubikey-linux/devices.d/<id>.json` (system-wide:
`/etc/yubikey-linux/devices.d/`). These files use the same schema, are
validated at start-up (invalid files are reported in **Settings**, never
fatal), add new ids in front of the built-in entries and replace a built-in
entry with the same id. A later directory wins over an earlier one. An optional
`udev_access` field (`hidraw`, `usb_device` or `none`) narrows the generated
udev rule; the GUI wizard sets `none` for FIDO / CCID devices and refuses to
open the hidraw nodes of a keyboard or mouse without an explicit confirmation.

## Sources

1. yubikey-linux, `src/yubikey_linux/data/devices.json`, `devices/identify.py`, `devices/knowledge.py`, `devices/tpm.py`, `core/capability.py` (project repository), consulted 2026-12-21.
2. Yubico, "YubiKey USB ID values", https://support.yubico.com/hc/en-us/articles/360016614920-YubiKey-USB-ID-Values , consulted 2026-12-21.
3. linux-usb.org, "The USB ID repository", http://www.linux-usb.org/usb-ids.html , consulted 2026-12-21.
4. Ludovic Rousseau, "Smart card ATR list", https://smartcard-atr.apdu.fr/ , consulted 2026-12-21.
5. pid.codes, "Open source USB PIDs", https://pid.codes/ , consulted 2026-12-21.
6. Linux kernel documentation, "TPM sysfs interface", https://docs.kernel.org/security/tpm/index.html , consulted 2026-12-21.
