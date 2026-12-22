# How the schematic works

This chapter walks through the four schematic sheets and explains why the
v0.1 hardware is built the way it is. Pin and signal names come from
[docs/research/hardware-facts.md](../research/hardware-facts.md) (primary
sources consulted on 2026-12-22). Items marked **TV-nn** are on the
TO VERIFY list in [hardware/README.md](../../hardware/README.md).

## Design goals

| Goal | Consequence for the hardware |
|---|---|
| Keys must never leave a secure element | Use a board that already carries one: the Portenta H7 **ABX00042** has an NXP EdgeLock **SE050C2** (U11). The Lite variants (ABX00045/46) only carry an ATECC608 and are not suitable. |
| No unverified electrical work | No custom PCB in v0.1: the secure element, the USB-C port, the RGB LED and the power supply are on the module, designed and tested by Arduino. The builder adds a single switch. |
| Physical user presence, like the gold contact of a YubiKey | One push-button (variant A) or one capacitive touch module (variant B) on an edge-header GPIO. The board has no user button (**TV-11**). |
| Reproducible by anyone | Off-the-shelf parts from a mainstream distributor, priced and dated in `hardware/bom.json`. |

## Sheet 1: block diagram

The host PC sees one USB device on the USB-C port. Inside the module:

* **STM32H747XI (Cortex-M7 + M4)** runs the firmware: USB stack, protocol
  parsers (CTAP, CCID/APDU), PIN logic, sealed storage in its internal
  flash. Only the M7 core is used.
* **USB3320C (U3)** is the high-speed USB PHY between the STM32 USB OTG HS
  controller and the USB-C connector. HID and CCID traffic is tiny, so the
  link speed (HS or FS, not verified) does not matter.
* **SE050C2 (U11)** holds the private keys and performs the signatures,
  key agreements and HMACs. It is an I2C target at address **0x48** on the
  MCU bus `Wire1` (PB7 = SDA, PB6 = SCL), powered from the module +3V1 rail,
  and switched on by **PI12 (`CRYPTO_EN`)** driven high.
* **RGB LED** on PK5/PK6/PK7, active low, shows the state (idle, busy,
  touch requested, error).
* The **user-presence input** is the only connection the builder makes.

## Sheet 2: variant A, tactile switch (recommended)

```
  +3V3 (inside the MCU)
     |
   [ internal pull-up, ~40 kOhm typical, TV-12 ]
     |
 D1 / PK1 o---------+
                    |
                   _|_  SW101 Omron B3F-1000 (normally open)
                   ---
                    |
 GND      o---------+
```

* **Circuit.** The switch shorts D1 to GND. The firmware configures D1 as
  `INPUT_PULLUP`, so the pin reads **HIGH when released** and **LOW when
  pressed** (active low). No external part is needed.
* **Why active low with a pull-up.** It needs one switch and two wires, it
  cannot inject a voltage into the MCU (the switch only connects to GND),
  and an unplugged or broken wire reads as "not pressed", which is the safe
  failure: no unwanted approval.
* **Debounce.** Mechanical contacts bounce for a few milliseconds. The
  firmware samples the pin and requires a stable level (software
  debounce). R101 (10 kOhm external pull-up) and C101 (100 nF) are drawn as
  **DNP** (do not populate) footprints: they are an option for long wires
  or a noisy environment, not a requirement (**TV-12**).
* **Short and long press.** The same switch serves the OTP slots: a short
  press types slot 1, a long press (held about 2.5 s or more) types slot 2,
  as on a YubiKey. During a FIDO, OpenPGP or PIV operation that requires
  presence, any press confirms.
* **Leg pairing (TV-04).** The B3F-1000 has four legs in two internally
  connected pairs; check with a meter which legs are switched before
  soldering.

## Sheet 3: variant B, capacitive touch module

The TTP223 module (U201, SunFounder ST0246) gives a YubiKey-like touch
surface with no moving part.

* VCC to **+3V3**, GND to **GND**, OUT to **D1**. Never power it from +5 V or
  VIN: its output would then exceed the 3.3 V logic level of the STM32.
* The firmware uses `INPUT` (no pull-up) and a configurable active level,
  because the output polarity and mode depend on the module's jumpers
  (**TV-05**, **TV-06**). Measure OUT idle and touched before building the
  firmware, and do not use the toggle mode.
* Trade-off: a capacitive pad can be triggered by a conductive object or
  moisture, and it draws a small idle current. The mechanical switch is the
  more predictable choice for a security device.

## Sheet 4: on-module reference (informational)

This sheet is not wiring for the builder. It documents what is already on
the module so that the firmware and the threat model rest on facts:

| Signal | MCU pin | Device | Notes |
|---|---|---|---|
| I2C SDA / SCL (`Wire1`) | PB7 / PB6 | U11 SE050C2 @ 0x48 | The same bus also serves the PMIC and other on-board devices (**TV-09**, **TV-10**). |
| `CRYPTO_EN` | PI12 | U11 ENA | HIGH = on; LOW = deep power-down. The SE050 reset pin is not routed to the MCU, so the firmware power-cycles it through ENA. |
| LEDR / LEDG / LEDB | PK5 / PK6 / PK7 | RGB LED | Active low. |
| USB HS ULPI | (internal) | U3 USB3320C | To the USB-C connector. |

### Security notes on the wiring

* **The I2C link between the MCU and the SE050 is not encrypted** unless the
  firmware enables NXP Platform SCP03. An attacker with physical access and
  probes on PB6/PB7 could observe commands and responses, including
  transient key material in the few cases where the firmware imports a key
  (non-discoverable FIDO credentials, key import). Keys generated inside
  the SE050 never cross the bus. See `docs/security-model.md`.
* **The SE050 is certified, the device is not.** The secure element's
  Common Criteria certificate covers the chip, not this module, its
  firmware or its USB interface.
* **Shared bus.** Other devices on `Wire1` could in theory disturb or
  observe transactions; the firmware treats any SE050 communication error as
  fatal for the current command and never falls back to software keys.

## Power and current

The module is bus powered from USB-C. The external parts add no meaningful
load: the switch draws only the pull-up current while pressed (about
0.1 mA at 3.3 V for a ~40 kOhm pull-up), the TTP223 module a few microamps
to a few milliamps depending on the module (TO VERIFY with its datasheet).

## Enclosure

`hardware/enclosure/arduino-hsm-case.scad` is a parametric two-part case:
a base with a USB-C opening, a bay and a 6 x 6 mm pocket for SW101 with a
wire channel, and a lid with a 3 mm hole for a light pipe over the RGB LED
and an optional pin hole for the reset button (double tap enters the
bootloader for firmware updates). The board dimensions in the file are
**TO VERIFY (TV-07)**: measure your board with calipers and adjust the
parameters before printing. Renders of the current parameters follow the
schematic sheets in this document.

> **Tool note.** The enclosure is modeled with **OpenSCAD**
> (https://openscad.org, free software, GPL-2.0). The STL files and the
> preview images in `hardware/enclosure/render/` were produced with
> OpenSCAD 2021.01 (official AppImage, SHA-256
> `f758528f2cd213f773c7a105fb63bf3b45bf754b0f586fbb7c9cd653ffcd0882`,
> checked against files.openscad.org) by `make hardware`, which runs
> `openscad -o case-<part>.stl -D 'part="<part>"' arduino-hsm-case.scad`
> for `part` = `base`, `lid` and `both`.
