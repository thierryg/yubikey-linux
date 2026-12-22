# arduino-hsm

An open-source, YubiKey-style USB security key and small HSM built on the
**Arduino Portenta H7** and its on-board **NXP EdgeLock SE050C2** secure
element.

> Status: development prototype (v0.1.0). Not certified (no FIPS 140-3, no
> Common Criteria, no FIDO certification). Read
> [docs/security-model.md](docs/security-model.md) before trusting it with
> real secrets.

## What it does

The device enumerates as a composite USB device with the same interfaces as
a YubiKey 5, and speaks the same public protocols, so that existing tools
work unchanged:

| Function | Interface | Protocol | Typical tools |
|---|---|---|---|
| FIDO2 / WebAuthn, U2F | HID (FIDO usage page) | CTAP 2.1, CTAP1/U2F | browsers, `fido2-token`, `ssh-keygen -t ed25519-sk`, `pam_u2f`, `systemd-cryptenroll` |
| OATH TOTP/HOTP | CCID | YKOATH | Yubico Authenticator, `ykman oath` |
| OpenPGP card | CCID | OpenPGP card 3.4.1 | GnuPG (`gpg --card-edit`), SSH via gpg-agent |
| PIV smart card | CCID | NIST SP 800-73-4 + Yubico extensions | `yubico-piv-tool`, `ykman piv`, OpenSC / PKCS#11 |
| OTP slots | HID keyboard, CCID | Yubico OTP, HMAC-SHA1 challenge-response, static password, HOTP | `ykman otp`, KeePassXC, `ykchalresp`-style users |
| Management | CCID | YubiKey management application | `ykman info` |

Keys are generated and used inside the SE050 whenever the protocol allows
it. Secrets that must be kept by the MCU (OATH seeds, OTP AES keys, PIN
verifiers, discoverable credential metadata) are stored in the STM32 flash
encrypted and authenticated with keys derived inside the SE050.

The device never claims to be a YubiKey: it uses the pid.codes open-source
USB vendor ID and its own name. Compatibility is at the protocol level.

## Repository layout

| Path | Content |
|---|---|
| `firmware/arduino-hsm/` | Arduino sketch: portable core (`src/ahsm/`) and board code (`src/portenta/`) |
| `host/` | Host build helpers: OpenSSL secure element, file storage, Linux simulator |
| `tests/unit/` | GoogleTest suites (run on the host against the same core sources) |
| `hardware/` | Schematic (PDF), bill of materials, cost estimate, enclosure |
| `docs/` | Architecture, protocol notes, security model, user guide (Markdown + PDF) |

## Screenshots

| | |
|---|---|
| <img src="docs/images/schematic-sheet-1.png" width="400"><br>Sheet 1: block diagram | <img src="docs/images/schematic-sheet-2.png" width="400"><br>Sheet 2: variant A, tactile switch on D1 |
| <img src="docs/images/schematic-sheet-3.png" width="400"><br>Sheet 3: variant B, TTP223 capacitive touch on D1 | <img src="docs/images/schematic-sheet-4.png" width="400"><br>Sheet 4: on-module reference (STM32H747, SE050C2, USB) |
| <img src="docs/images/enclosure.png" width="400"><br>Enclosure (OpenSCAD 2021.01 render) | <img src="docs/images/book-cover.png" width="250"><br>Project book (all documents in one PDF) |

The images are generated: `make hardware` refreshes them from the book
(`hardware/tools/make_book.py`) and the OpenSCAD renders.

## Quick start

```sh
make test            # build the core for the host and run the unit tests
make test-asan       # same, under AddressSanitizer and UBSan
make firmware-deps   # install the Arduino mbed core for the Portenta H7
make firmware        # compile the firmware with arduino-cli
make upload          # flash it (double-tap the reset button first)
make hardware        # schematic book PDF (schematic, enclosure, BOM, prices, code, all .md)
build/ahsm-sim       # run the firmware core on Linux (FIDO via uhid, smart card via vpcd)
```

Everything is gathered in one document:
[hardware/arduino-hsm-schematic.pdf](hardware/arduino-hsm-schematic.pdf)
(schematic and its explanation, OpenSCAD enclosure renders, BOM and cost,
price comparison with YubiKey and Nitrokey, firmware explanation, security
model, and every Markdown file of the repository as appendices).

See [docs/user-guide.md](docs/user-guide.md) for provisioning and daily use
on Linux, [docs/firmware-explained.md](docs/firmware-explained.md) for the
code, [docs/simulator.md](docs/simulator.md) for the simulator, and the companion configurator
[yubikey-linux](../README.md), the parent project, which detects the device.

## License

MIT, see [LICENSE](LICENSE).
