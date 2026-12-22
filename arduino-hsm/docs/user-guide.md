# User guide (Linux)

From a bare Portenta H7 to a working security key. Hardware assembly is in
`hardware/README.md`; this guide starts once the button is soldered.

## 1. Flash the firmware

```sh
make firmware-deps        # once: Arduino mbed core for the Portenta + Arduino_SE05X
make firmware             # compile
# double-tap the reset button to enter the bootloader
make upload PORT=/dev/ttyACM0
```

At the first boot the device creates its master key in the SE050 and
derives its serial number. The LED settles to the idle color. A blinking
red LED means a fatal error (for example a Portenta H7 Lite, which has no
SE050): see the debug serial port.

## 2. Check that Linux sees it

```sh
lsusb | grep 1209            # pid.codes vendor ID (development PID 0x0001)
fido2-token -L               # FIDO interface
pcsc_scan                    # CCID reader with the arduino-hsm ATR
```

The configurator `yubikey-linux` recognizes the device (its product string
contains "SE050") and installs the udev rules (`uaccess`) so that your
user can reach the HID and CCID interfaces.

## 3. First-use checklist (change every default)

| Application | Default | Change with |
|---|---|---|
| FIDO2 PIN | none | `fido2-token -S /dev/hidrawN` |
| OpenPGP user PIN / admin PIN | 123456 / 12345678 | `gpg --card-edit` then `admin`, `passwd` |
| PIV PIN / PUK | 123456 / 12345678 | `ykman --reader arduino-hsm piv access change-pin` / `change-puk` |
| PIV management key | 010203...08 (AES-192) | `ykman --reader arduino-hsm piv access change-management-key --generate --protect` |
| OATH password | none | `ykman --reader arduino-hsm oath access change` |

## 4. Typical uses

* **SSH with FIDO:** `ssh-keygen -t ed25519-sk -O resident -O verify-required`.
* **Linux login (PAM):** `pam_u2f` with `pamu2fcfg`, or let `yubikey-linux`
  configure it.
* **Disk unlock:** `systemd-cryptenroll --fido2-device=auto /dev/sdX`.
* **Git signing:** an `ed25519-sk` key with `gpg.format ssh`, or the
  OpenPGP signature key.
* **TOTP codes:** Yubico Authenticator or `ykman oath`.
* **Smart-card login / X.509:** PIV certificates through OpenSC PKCS#11.
* **Password managers:** HMAC-SHA1 challenge-response in OTP slot 2
  (KeePassXC).

Every operation that needs presence makes the LED blink: press the button.

## 5. Reset

* FIDO: `fido2-token -R` within 10 s after plugging in, then touch.
* OpenPGP: `gpg --card-edit`, `admin`, `factory-reset`.
* PIV: block PIN and PUK, then `ykman piv reset`.
* OATH: `ykman oath reset`.

## 6. Without hardware

Everything above can be tried with the simulator: see `docs/simulator.md`.
