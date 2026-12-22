# Porting notes: Arduino Portenta H7 (ABX00042, STM32H747XI + SE050C2)

This document describes the board layer in `firmware/arduino-hsm/src/portenta/`:
what it maps to on the hardware, which SE050 features it really uses, how
the USB function is laid out, and what to check on the bench before the
first real use.

Citations of the form **[HF §n]** point to
[`docs/research/hardware-facts.md`](../research/hardware-facts.md), section n.
Statements marked **UNVERIFIED** are design assumptions that only a test
on real hardware can confirm; each one has an entry in the bring-up
checklist at the end.

## 1. Files

| File | Role |
|------|------|
| `board_config.h` | Every pin, timing, flash address and build option of the port |
| `board.{h,cpp}` | `ArduinoClock` (IClock), `RgbIndicator` (IIndicator), `ButtonPresence` (IUserPresence + short/long press events), `fatalError()` |
| `se05x_secure_element.{h,cpp}` | `Se05xSecureElement`: `ahsm::ISecureElement` on the SE050C2 |
| `se05x_ext.{h,cpp}` | SE05x APDUs missing from Arduino_SE05X, ported from NXP Plug & Trust (BSD-3-Clause) |
| `se05x_curves.h` | Domain parameters written into the SE050 for non-default curves (NXP data, BSD-3-Clause) |
| `kv_storage.{h,cpp}` | `KvStoreStorage`: `ahsm::IStorage` on mbed `TDBStore` in internal flash |
| `usb_device.{h,cpp}` | `UsbDevice`: FIDO HID + keyboard HID + CCID as one `PluggableUSBModule` |

All of them are wrapped in `#if defined(ARDUINO_PORTENTA_H7_M7)`: arduino-cli
compiles every `.cpp` under `src/`, the host CMake build only `src/ahsm/`.

Real build (2026-12-22): `make firmware` with arduino-cli 1.6.1, core
`arduino:mbed_portenta` 4.6.0 and Arduino_SE05X 0.0.2 compiles the sketch
with `--warnings all` and zero warnings: 270 KiB of code, 135 KiB of
static RAM. Install the toolchain with `make firmware-deps`.

Host check (no ARM toolchain needed): `tests/board-stubs/check.sh`. It
compiles every board file with `-fsyntax-only` and the project warning set
against API stubs copied from the real core, mbed-os and Arduino_SE05X
headers, in four configurations (default, `AHSM_USB_NO_CDC`,
`AHSM_BUTTON_ACTIVE_HIGH`, 1024-byte APDU buffer), and checks the guard.
A clean run proves type-correctness against those declarations only, not
that the firmware links or works.

## 2. Hardware mapping

| Function | MCU / bus | Arduino name | Level | Source |
|----------|-----------|--------------|-------|--------|
| SE050C2 I²C | I2C1 = `Wire1`, PB7 SDA / PB6 SCL, 400 kHz, address 0x48 | (Arduino_SE05X) | | [HF §2] |
| SE050C2 enable (ENA, CRYPTO_EN) | PI12 | `PI_12` | high = on, low = deep power-down | [HF §2] |
| SE050C2 reset | not connected (RST_N inactive in I²C mode) | | power cycle through ENA | [HF §2] |
| User-presence button (variant A) | PK1 | `D1` | `INPUT_PULLUP`, switch to GND, LOW = pressed | [HF §5], `hardware/README.md` |
| User-presence touch (variant B, TTP223) | PK1 | `D1` | `INPUT`, polarity TO VERIFY (TV-05); build with `-DAHSM_BUTTON_ACTIVE_HIGH` if HIGH = touched | `hardware/README.md` |
| RGB LED | PK5 / PK6 / PK7 | `LEDR` / `LEDG` / `LEDB` | active low | [HF §1.4] |
| USB | OTG_HS (high speed, `MBED_CONF_TARGET_USB_SPEED = USE_USB_OTG_HS`) on the USB-C connector | | | [HF §1.3] |

Shared bus warning: `Wire1` also carries the PMIC (0x08) and, on the H7 full,
the ANX7625 bridge, whose address list in the datasheet includes 0x48
[HF §2, "Shared bus"]. Nothing else in the firmware may talk on `Wire1`
while an APDU is in flight, and the address overlap is checklist item B3.

Some boards carry an ATECC608 instead of (or next to) the SE050C2
[HF §1.1]. `Se05xSecureElement::begin()` then returns `IoError`; the
composition root must report it (red LED) rather than run without keys.

LED states (`RgbIndicator`): Idle = green, Busy = blue, WaitingTouch =
cyan blinking (400 ms), Wink = fast white blinking for 2 s then back,
Error = red. `fatalError()` blinks red at 2 Hz forever and prints the
reason on the CDC port when it exists.

Button gestures (`ButtonPresence::pollEvent()`, idle only): 50–1500 ms =
`ShortPress` (OTP slot 1), 2500–6000 ms = `LongPress` (OTP slot 2), anything
else is ignored. `waitForTouch()` only accepts a press that starts after the
wait began (a held or taped button never confirms), calls
`IWaitObserver::onWaitTick()` every 100 ms and debounces with 25 ms.

## 3. Memory budget

STM32H747XI M7 side [HF §1.2]: 2 MiB flash (bootloader in the first
256 KiB), 512 KiB AXI SRAM (`RAM` region of the linker script, where
`.data`, `.bss`, heap and main stack live), 128 KiB DTCM.

| Item | RAM (bytes) | Notes |
|------|-------------|-------|
| `UsbDevice` object | ~5 000 | FIDO RX ring 16 × 64, TX ring 4 × 64, CCID RX 4 × 512 + 512, TX 512, key queue 320, config descriptor 200 |
| `usb_device.cpp` packet scratch | 512 | |
| `Se05xSecureElement` scratch (static) | ~4 600 | response/work buffers 2 × 520, ID list 512, wipe list 512, RSA product accumulator 2 056 |
| Arduino_SE05X session + T=1 buffer | ~1 300 with the default 512-byte APDU buffer; ~2 300 with 1024 | |
| `KvStoreStorage` | 512 static + TDBStore heap (RAM table 8 B per key, two program-unit buffers) | heap allocated once in `begin()` |
| `ahsm::ccid::CcidSlot` (core) | ~8 300 | in/out messages of 4 116 bytes |

Flash: the curve tables are ~2 KiB; the board layer is expected to stay well
under 40 KiB. With the 1 MB/1 MB split the M7 sketch may use 768 KiB.

## 4. Persistent storage (internal flash)

| Range | Use |
|-------|-----|
| 0x08000000–0x0803FFFF | Arduino bootloader |
| 0x08040000–... | M7 sketch (max 768 KiB with split 50_50, 1 408 KiB with 75_25) |
| 0x08100000 / 0x08180000 | Start of the M4 image slot (split 50_50 / 75_25), unused by arduino-hsm |
| **0x081C0000–0x081FFFFF** | **`KvStoreStorage` (TDBStore, 2 × 128 KiB sectors, bank 2 sectors 6–7)** |

Constraints, all enforced or documented in `kv_storage.h`:

- Build with `split=50_50` (the default) or `split=75_25`, `security=none`.
  `split=100_0` lets the sketch grow into the region; `security=sien`
  (MCUboot) uses a primary slot of 0x1E0000 bytes from 0x08020000, i.e. the
  whole flash. `begin()` refuses to run when `__etext + .data` (+16 KiB
  margin) reaches 0x081C0000.
- Never flash an M4 sketch and never boot the M4 (`RPC.begin()`,
  `bootM4()`): the region is inside the M4 slot.
- The store is in bank 2 while the code runs from bank 1, so the M7 keeps
  executing during erase/program (no read-while-write stall on the same bank).
- Power-loss safety comes from TDBStore: append-only records with CRC and a
  master record per area; `set()` is atomic. See risk R4 for STM32H7 ECC.

## 5. USB layout

The core owns the device descriptor and the CDC serial port; `UsbDevice` adds
three interfaces after whatever was plugged before it (the CDC port is plugged
by the core's `_SerialUSB` global; the order of static constructors decides
the interface numbers, which is harmless).

### 5.1 Configuration descriptor (this module's part)

| # | Descriptor | Length | Content |
|---|------------|--------|---------|
| 0 | Interface | 9 | n+0, 2 endpoints, class 0x03 HID, subclass 0, protocol 0 |
| 1 | HID | 9 | bcdHID 1.11, report descriptor 34 bytes (usage page 0xF1D0, usage 0x01, 64-byte input and output) |
| 2 | Endpoint | 7 | interrupt IN, 64 bytes, bInterval 4 (HS: 1 ms) |
| 3 | Endpoint | 7 | interrupt OUT, 64 bytes, bInterval 4 |
| 4 | Interface | 9 | n+1, 1 endpoint, class 0x03, subclass 1 (boot), protocol 1 (keyboard) |
| 5 | HID | 9 | report descriptor: boot keyboard + 8-byte vendor (0xFF00) feature report |
| 6 | Endpoint | 7 | interrupt IN, 8 bytes, bInterval 4 |
| 7 | Interface | 9 | n+2, 2 (3 without CDC) endpoints, class 0x0B CCID |
| 8 | CCID class | 54 | `ahsm::ccid::kCcidClassDescriptor` (T=1, extended APDU level, 1 slot, max message 4 116) |
| 9 | Endpoint | 7 | bulk OUT, 512 bytes (HS) |
| 10 | Endpoint | 7 | bulk IN, 512 bytes (HS) |
| 11 | Endpoint | 7 | interrupt IN, 8 bytes, bInterval 8 (16 ms) — only with `AHSM_USB_NO_CDC` |

Module total: 134 bytes (141 with the CCID interrupt endpoint) after the 9-byte header, well
under the core's 400-byte `_config_descriptor` together with CDC (66 bytes).

Control requests handled: HID `GET_DESCRIPTOR` (HID, report), `SET_IDLE`,
`GET_IDLE`, keyboard `GET_PROTOCOL`/`SET_PROTOCOL`, keyboard
`GET_REPORT`/`SET_REPORT` (feature 8 bytes → `OtpHidTransport`, input,
output LEDs ignored), CCID `ABORT` (→ `CcidSlot::cancel()`).
`GET_CLOCK_FREQUENCIES` and `GET_DATA_RATES` are refused (the class
descriptor advertises zero entries).

### 5.2 Endpoint budget

The core's `USBPhyHw` for STM32 configures TX FIFOs for EP0–EP5 only
(found by disassembling `USBPhyHw::init` in the PORTENTA_H7_M7 `libmbed.a`:
table of TX FIFO sizes {512, 512, 512, 512, 512, 1023} for EP0..EP5) and
`endpoint_add()` asserts that the FIFO exists, so at most **5 IN endpoints**
besides EP0. OUT endpoints share one RX FIFO (EP1–EP7 available).

| Build | IN endpoints | OUT endpoints |
|-------|--------------|---------------|
| default (CDC kept) | CDC interrupt, CDC bulk, FIDO, keyboard, CCID bulk = **5/5** | CDC bulk, FIDO, CCID bulk = 3 |
| `AHSM_USB_NO_CDC` | FIDO, keyboard, CCID bulk, CCID interrupt = 4/5 | FIDO, CCID bulk = 2 |

`UsbDevice::init()` marks the configuration invalid (and refuses
`SET_CONFIGURATION`) if the resolver hands out an IN endpoint above 5.
Without the CCID interrupt endpoint the host cannot be told about slot
changes; this is fine because the "card" is always present (libccid and
Windows poll `GetSlotStatus`).

### 5.3 Identity (VID/PID, strings) and dropping CDC

The core takes VID/PID from `BOARD_VENDORID`/`BOARD_PRODUCTID` (0x2341/0x025B)
and the product string from `BOARD_NAME` ("Envie M7") in the variant's
`pins_arduino.h`; the manufacturer string "Arduino" is hard-coded in
`PluggableUSBDevice.cpp`; the serial number is the MCU unique ID. To present
the identity of `ahsm/device/identity.h`:

1. Copy `variants/PORTENTA_H7_M7` of the installed core to a custom variant
   `PORTENTA_H7_M7_AHSM` and set `BOARD_VENDORID 0x1209`,
   `BOARD_PRODUCTID 0x0001` (pid.codes test PID: development only, see
   [HF §7]; request a real PID before distributing) and
   `BOARD_NAME "arduino-hsm Portenta H7 SE050 FIDO+CCID"`.
2. Add a board entry (e.g. in a `boards.local.txt`) copying `envie_m7` with
   `build.variant=PORTENTA_H7_M7_AHSM` **and** `build.board=PORTENTA_H7_M7`:
   the recipe derives `-DARDUINO_{build.board}`, and every board file is
   guarded by `ARDUINO_PORTENTA_H7_M7`. The variant's `includes.txt`,
   `defines.txt`, `cflags.txt`, `cxxflags.txt`, `ldflags.txt`,
   `linker_script.ld` and `libs/libmbed.a` must be copied too.
3. Manufacturer string: patch `string_imanufacturer_desc()` in the core
   (`cores/arduino/USB/PluggableUSBDevice.cpp`) or accept "Arduino".

Release builds should drop the CDC serial port: `SERIAL_CDC` cannot simply be
undefined because it also compiles out `PluggableUSBDevice.cpp` (the whole
pluggable stack). The minimal core patch is to guard the global
`USBSerial _SerialUSB(false);` in `USBSerial.cpp` and the
`_SerialUSB.begin(115200);` call in `main.cpp` with a new macro, then build
with `-DAHSM_USB_NO_CDC`. Without CDC the 1200-baud "touch" reset used by
arduino-cli upload is gone: enter the bootloader by double-tapping RESET.

## 6. SE050 feature coverage

`supports()` is true exactly for the rows marked "yes".

| `ISecureElement` call | SE050 command(s) | Status |
|-----------------------|------------------|--------|
| `begin` | ENA low 10 ms → high 20 ms, `SE05X.begin()` (SessionOpen), `GetVersion` | yes (timings UNVERIFIED, R2) |
| `random` | `GetRandom` in 128-byte chunks | yes |
| `uniqueId` | `ReadObject 0x7FFF0206` (18 bytes) | yes |
| `exists` / `erase` | `CheckObjectExists` / `DeleteSecureObject` | yes; firmware id range only |
| `generate` P-256, P-384 | `WriteECKey` (key pair, no values) | yes |
| `generate` P-521, secp256k1, brainpoolP256/384/512r1 | `ReadECCurveList`; if absent `CreateECCurve` + 5 × `SetECCurveParam`; then `WriteECKey` | yes (curve creation UNVERIFIED on SE050C2, R5) |
| `generate` Ed25519, X25519 | `WriteECKey` with curve 0x40 / 0x41 | yes |
| `generate` RSA-1024/2048/3072 | `WriteRSAKey` (CRT, size only) | yes |
| `generate` RSA-4096 | same | only when built with `CONFIG_PLUGANDTRUST_APDU_BUFFER_SIZE ≥ 600` (use 1024), else `NotSupported` |
| `generate` HmacKey | 32 bytes from `GetRandom` → `WriteSymmKey` (HMAC) | yes (secret briefly in MCU RAM, wiped) |
| `importPrivate` EC/Ed25519/X25519 | `WriteECKey` private part only (X25519 scalar byte-reversed, as NXP sss does) | yes; `publicKey()` of such objects returns `Denied` (SE 6985) |
| `importPrivate` RSA | CRT import, 7 × `WriteRSAKey` (P with size, Q, DP, DQ, QINV, E, N); N = p·q on the MCU | yes when p, q, dp, dq, qinv, e are all given; `NotSupported` otherwise (TODO: derive CRT parts) |
| `importSecret` | `WriteSymmKey` HMAC, ≤ 64 bytes | yes |
| `publicKey` | EC: `ReadObject` (04‖X‖Y); 25519: `ReadObject` + byte reversal; RSA: `ReadRSA` modulus + exponent | yes |
| `typeOf` | `ReadType`, then `GetECCurveId` (applet 3.x generic EC types) or curve-specific types (applet ≥ 7.2), `ReadRSA` length | yes (8-entry cache) |
| `ecdsaSign` | `ECDSASign` with SHA/224/256/384/512 algorithm chosen by digest length; DER from SE, raw via `ecdsaDerToRaw` | yes |
| `ed25519Sign` | `EdDSASign` (pure, 0xA3), R and S byte-reversed | yes for messages ≤ APDU buffer − 22 bytes (490 by default), else `InvalidArgument` |
| `rsaPrivate` | `RSADecrypt` NO_PAD (raw RSA) | yes (sizes as `generate`) |
| `ecdh` | `ECDHGenerateSharedSecret` (X25519: peer and result byte-reversed) | yes |
| `hmacSha256` | `MACOneShot_G` HMAC-SHA256 | yes for data ≤ 490 bytes |
| `counterIncrement` | `CreateCounter` (4 bytes, on first use), `IncCounter`, `ReadObject` | yes (byte order of the value UNVERIFIED, R6) |
| `wipeAll` | `ReadIDList` (filter 0xFF) → delete ids in [0x41480000, 0x4148FFFF]; repeated ≤ 4 passes | yes (`ReadIDList` offset unit UNVERIFIED, harmless) |

Every write is refused outside `oid::kBase .. kBase + 0xFFFF`; NXP objects
(0x7FFFxxxx, 0xF000xxxx) can never be modified or deleted.

Status words: 9000 → Ok; 6A80/6700/6984 → InvalidArgument;
6982/6985/6986 → Denied; 6A84 → NoSpace; 66A6 and transport failures →
IoError (the next call power-cycles the SE and reopens the session); anything
else → CryptoError.

APDU buffer: the reduced NXP layer uses `MAX_APDU_BUFFER = 512` unless
`CONFIG_PLUGANDTRUST_APDU_BUFFER_SIZE` is defined. For RSA-4096 build with
`--build-property "compiler.cpp.extra_flags=-DCONFIG_PLUGANDTRUST_APDU_BUFFER_SIZE=1024"`
and the same for `compiler.c.extra_flags` (the library's C files must see it).

## 7. Boot sequence (composition root)

1. Globals: `portenta::UsbDevice usb;` must be a global (its constructor plugs
   into `PluggableUSBD()` before the core's `main()` calls
   `PluggableUSBD().begin()`). `KvStoreStorage`, `Se05xSecureElement`,
   `ArduinoClock`, `RgbIndicator`, `ButtonPresence` can be globals too.
2. `setup()`: `indicator.begin()`, `button.begin()`; `storage.begin()` and
   `se.begin()` → on failure `portenta::fatalError("...", status)`.
3. Build the core objects (dispatcher, applets, `TouchGate`, `CtapHid`,
   `CcidSlot`, `OtpHidTransport`), then wire them:
   `ctapHid.setReportSource(&usb)`, `usb.setCcidSlot(&slot)`,
   `usb.setOtpTransport(&otpHid)`. `usb` is the `IHidOut`, `IBulkOut` and
   `IKeyboardOut` given to those objects.
4. `loop()`: `ctapHid.poll()`, `usb.pollCcid()`, `otpHid.poll()`,
   `button.pollEvent()` → OTP slot 1/2, `indicator.tick()`.

## 8. Risks and bring-up checklist

| Id | Check | How |
|----|-------|-----|
| B1 | The board has an SE050C2 (not only an ATECC608) | `se.begin()` returns Ok; `uniqueId()` gives 18 bytes; `appletVersion()` printed on CDC |
| B2 | Applet version | expect 3.x on SE050C2; note it (drives curve-type decoding and X25519 handling) |
| B3 | No address clash on `Wire1` 0x48 with the ANX7625 (H7 full) | logic analyser on PB6/PB7 during `begin()`; NAK-free T=1 frames |
| B4 | Button wiring and polarity (TV-05 for TTP223) | `isPressed()` follows the switch; pick `AHSM_BUTTON_ACTIVE_HIGH` accordingly |
| B5 | USB enumerates with all interfaces | `lsusb -v`: FIDO HID, keyboard, CCID; `pcsc_scan` sees the reader; `fido2-token -L` lists the device |
| B6 | Flash split | `make firmware` with `split=50_50` or `75_25`; `storage.begin()` returns Ok |
| R1 | Endpoint FIFO limit | enumerate with CDC: 5 IN endpoints exactly; with `AHSM_USB_NO_CDC`, 4 |
| R2 | ENA timings (10 ms off, 20 ms settle) | power-cycle loop of 1 000 `begin()`/`end()` without failure |
| R3 | DMA and buffers | USB buffers are members of a global (AXI SRAM, not DTCM); if the HAL uses DMA and data is corrupted, check cache maintenance |
| R4 | STM32H7 flash ECC after power loss during a program operation: a torn 256-bit flash word can raise an ECC double error (BusFault) when TDBStore reads it back | cut power during `put()` loops; if a BusFault occurs, add an ECC-error handler or move the store to a region TDBStore can reformat |
| R5 | Curve creation for P-521, secp256k1, brainpool on SE050C2 | `generate()` each type, sign, verify on the host |
| R6 | Counter value byte order | two `counterIncrement()` calls must return n and n+1 |
| R7 | Ed25519 signing with an imported private-only object | `importPrivate(Ed25519)` + `ed25519Sign()` verified on the host; if refused, import the public key too |
| R8 | mbed `FlashIAP` on bank 2 of the STM32H747 | `storage.begin()`, `put`, reboot, `get` |
| R9 | `CcidSlot` treats packets shorter than 64 bytes as end of message while the HS bulk endpoint uses 512-byte packets; a well-behaved host is unaffected | TODO: pass the endpoint packet size to `CcidSlot` |
