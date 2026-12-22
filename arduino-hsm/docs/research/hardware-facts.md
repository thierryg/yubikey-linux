# Hardware research: Arduino Portenta H7 (SE050C2) as a YubiKey-style USB HSM

All sources were consulted on **2026-12-22**. "UNVERIFIED" means I could not confirm the item in a primary source.
Local copies of the PDFs and git clones used for this note are in `/tmp/claude-1000/s/704114022896/scratchpad/pdf/` and `/tmp/claude-1000/s/704114022896/scratchpad/dl/`.

Primary sources used in this note:

| Tag | Source | URL |
|---|---|---|
| [DS] | Arduino Portenta H7 Collective Datasheet (ABX00042/ABX00045/ABX00046), "Modified: 19/12/2026", change log rev 9 (10/12/2026) | https://docs.arduino.cc/resources/datasheets/ABX00042-ABX00045-ABX00046-datasheet.pdf |
| [SCH] | Portenta H7 schematic, ID SL-ABX00042, **Revision V4.10**, dated 5/16/2023, 10 sheets | https://docs.arduino.cc/resources/schematics/ABX00042-schematics.pdf |
| [PIN] | Portenta H7 full pinout, "Last update: 13/11/2024" | https://docs.arduino.cc/resources/pinouts/ABX00042-full-pinout.pdf |
| [CORE] | ArduinoCore-mbed, HEAD a7b3f94b (2026-11-26); latest tag 4.6.0 (2026-05-20) | https://github.com/arduino/ArduinoCore-mbed |
| [LIB] | Arduino_SE05X library, v0.0.2 (2026-06-30), HEAD d8b929e (2026-12-16) | https://github.com/arduino-libraries/Arduino_SE05X |
| [NXP-DS] | NXP SE050 Product data sheet, Rev. 3.8, 18 October 2023 | https://www.nxp.com/docs/en/data-sheet/SE050-DATASHEET.pdf |
| [AN12436] | NXP AN12436 "SE050 configurations", Rev. 2.4, 8 July 2024 | https://www.nxp.com/docs/en/application-note/AN12436.pdf |

---

## 1. Portenta H7 variants, MCU, memory, USB, LED, buttons

### 1.1 Which SKU carries the SE050C2

From [DS], the comparison table on page 1 and the topology table in §5.1:

| SKU | Name | Secure element / crypto chip |
|---|---|---|
| ABX00042 | Portenta H7 | "Security: ATECC608 / NXP SE050C2" (both are listed) |
| ABX00045 | Portenta H7 Lite | ATECC608 only |
| ABX00046 | Portenta H7 Lite Connected | ATECC608 only |

- The §5.1 topology table lists `U11 Crypto chip (NXP®)*` and `U16 Crypto chip (Microchip®)`, with the footnote `* = Only with Portenta H7`. **The NXP SE050C2 is only on the full Portenta H7 (ABX00042).** The Lite boards do not have it.
- §1.6 "Secure Element: SE050C2 … Supported boards: H7 full". §1.5 says the ATECC608 is "(optional)" and lists it for "All" boards.
- The [DS] change log records "18/08/2022, rev 2: Add Secure Element specs (SE050C2)". That is when the SE050C2 entered the documentation.
- [SCH] V4.10, sheet 5 "Cryptochip.SchDoc", shows both footprints on the same I²C bus: `U11 SE050C2HQ1/Z01SDZ` ("I2C Address: 0x48") and `U16 ATECC608A-MAHDA-T`.
- **UNVERIFIED:** I found no primary source that says which board revisions or production lots ship with the SE050C2 populated instead of, or in addition to, the ATECC608. Detect the chip at runtime: probe I²C address 0x48 after driving CRYPTO_EN high (see §2), or read the SE050 version.
  - Background, not a primary source: Arduino forum thread "Lack of SE05X support" (June 2025) https://forum.arduino.cc/t/lack-of-se05x-support/1391307.
- The core reads the board revision from OTP at runtime: `boardRevision() >= BOARD_REVISION(4,10)` in `variants/PORTENTA_H7_M7/variant.cpp` [CORE].

### 1.2 MCU and memory ([DS] §1.1 and §1.2)

- **MCU:** ST STM32H747XI, dual core. In [DS] §2.3 and [PIN] the part is "STM32H747XIH6".
  - Arm Cortex-M7 "at up to 480 MHz with double-precision FPU and 16K data + 16K instruction L1 cache".
  - Arm Cortex-M4 "at up to 240 MHz with FPU, Adaptive real-time accelerator (ART Accelerator)".
- **Internal memory:** "2Mbytes of Flash Memory with read-while-write support" and "1 Mbyte of RAM".
- **MCU security:** "ROP, PC-ROP, active tamper".
- **External memory:** 8 MByte SDRAM and 16 MByte QSPI flash, on all variants. The block diagram in [DS] names the flash `MX25L12833FZ2I`.
- **Flash split in the Arduino IDE** (`boards.txt`, board id `envie_m7`) [CORE]: 1MB M7 + 1MB M4, 1.5MB M7 + 0.5MB M4, or 2MB M7 with the M4 in SDRAM. There is also a "Security" menu: None, or "Signature + Encryption" (MCUboot/imgtool).

### 1.3 USB

- **[DS] §1.3:** "USB-C® — High speed (optional/FUll Speed USB) — Host and Device operation — Power Delivery support (optional) — DisplayPort (H7 full)".
- **USB PHY:** [DS] §5.1 lists "U3 USB HS PHY". The block diagram and [SCH] name the part `USB3320C-EZK-TR` (Microchip USB3320C, ULPI). The ULPI pins are listed in `cores/arduino/mbed/targets/TARGET_STM/TARGET_STM32H7/TARGET_STM32H747xI/TARGET_PORTENTA_H7/PinNames.h`, for example `USB_OTG_HS_ULPI_CK = PA_5`, `USB_OTG_HS_ULPI_D0 = PA_3`, `USB_OTG_HS_ULPI_DIR = PC_2` [CORE].
- **USB peripheral used by the core:** `variants/PORTENTA_H7_M7/mbed_config.h` contains `#define MBED_CONF_TARGET_USB_SPEED USE_USB_OTG_HS // set by target:PORTENTA_H7` [CORE]. The USB-C device port runs on the STM32 OTG_HS controller through the ULPI PHY.
  - **UNVERIFIED:** whether the device enumerates at 480 Mbit/s HS or falls back to FS. The STM USBPhy implementation is precompiled in `libmbed.a`.
  - This does not matter for a security key, because FIDO HID and CCID traffic is tiny.
- **[SCH] top sheet** shows both `USB_HS` and `USB_FS` nets. The second (FS) port is routed to the high-density connector ([PIN]: "USB0 D-/USB1 D-").
- **Device mode on USB-C works in ArduinoCore-mbed** [CORE]:
  - `pins_arduino.h` defines `SERIAL_CDC 1`, `BOARD_VENDORID 0x2341`, `BOARD_PRODUCTID 0x025b` and `BOARD_NAME "Envie M7"`.
  - `cores/arduino/main.cpp` runs `PluggableUSBD().begin(); _SerialUSB.begin(115200);` before `setup()` whenever `SERIAL_CDC` is defined. **Every sketch is therefore already a composite USB device with a CDC-ACM interface**, using VID:PID 0x2341:0x025b.
  - `PluggableUSBD()` in `cores/arduino/USB/PluggableUSBDevice.cpp` constructs the device with `BOARD_VENDORID/BOARD_PRODUCTID` when those are defined. They are defined for this variant, so **a different VID/PID (for example pid.codes 0x1209) requires a modified or forked variant (`pins_arduino.h`)**. There is no sketch-level hook.
  - `USBPhyHw.h` (STM) defines `NB_ENDPOINT 8` and `MAX_PACKET_SIZE_EP0 (64)`. Budget the endpoints for a composite device: CDC uses 3, FIDO HID needs IN+OUT, CCID needs bulk IN+OUT and optionally interrupt IN, and a keyboard (OTP) HID needs IN.
- **USB_MAX_POWER** is `(500)` in `pins_arduino.h`.

### 1.4 RGB LED

- **[PIN]:** "RGB LED — red A8 LEDR, green C7 LEDG, blue D7 LEDB". A8, C7 and D7 are BGA ball names. There is also a separate "Battery Charger LED".
- **[CORE] `pins_arduino.h`:** `#define LEDR (23u)`, `#define LEDG (24u)`, `#define LEDB (25u)`, `#define PIN_LED (24u)` and `LED_BUILTIN PIN_LED` (green).
- **[CORE] `variant.cpp`** maps them to MCU pins: `PK_5 // LEDR`, `PK_6 // LEDG`, `PK_7 // LEDB`. [SCH] shows the nets PK5, PK6 and PK7, and the LED part `SMLP34RGB2W3`.
- **Active low.** `initVariant()` in `variant.cpp` contains `// Turn off LED from bootloader  pinMode(PK_6, OUTPUT); digitalWrite(PK_6, HIGH);`, so writing HIGH turns the LED off [CORE]. The OpenMV Portenta H7 quickref (secondary source) also says "RGB LED red channel (active low)": https://docs.openmv.io/openmvcam/quickref/arduino-portenta-h7.html

### 1.5 Buttons

- **No user push button found.** The text of [SCH] contains no user switch, and [DS] lists none.
  - **UNVERIFIED:** whether a user button is absent on every revision. Treat the board as having no usable user-presence button.
- **Reset button:** the board has a momentary RESET button on NRST, and double-pressing it enters the Arduino bootloader.
  - Secondary sources: OpenMV quickref ("RESET — both an exposed pin on the top header and a momentary switch on the side of the board, tied to the SoC's NRST line") and NuttX (https://nuttx.apache.org/docs/latest/platforms/arm/stm32h7/boards/portenta-h7/index.html: "Press the reset button twice. The green LED should start flashing rapidly.").
  - The Arduino bootloader page https://docs.arduino.cc/tutorials/portenta-h7/updating-the-bootloader returned an empty body to my fetch, so the exact Arduino wording is UNVERIFIED.
- [PIN] shows a "RESET  NRST" pin on the MKR-style header.
- **Consequence for the HSM design:** user presence (touch to confirm) needs an **external** tactile switch or capacitive touch module on an edge GPIO.

---

## 2. How the SE050C2 is wired on the Portenta H7

| Item | Value | Source |
|---|---|---|
| Part | `U11 SE050C2HQ1/Z01SDZ` (HX2QFN20) | [SCH] V4.10 sheet 5 "Cryptochip.SchDoc" |
| I²C address | Schematic note "I2C Address: 0x48" (7-bit) | [SCH]; [DS] §3.3 "Secure Element (0x48)"; [NXP-DS] "The default target address of the SE050 is configured to 0x48." |
| I²C address in the library | `#define SMCOM_I2C_ADDRESS (0x90)`, the 8-bit form; `axI2CWrite` does `addr = addr >> 1` → 0x48 | [LIB] `src/lib/t1oi2c/phNxpEsePal_i2c.h`, `src/lib/platform/arduino/sm_i2c.cpp` |
| I²C pins on U11 | SDA = pin 9, SCL = pin 10. The sheet nets are `I2C SDA` / `I2C SCL` (ports `POI2C0SDA` / `POI2C0SCL`), shared with U16 ATECC608A | [SCH] sheet 5 |
| MCU I²C pins | `I2C_SDA_INTERNAL (PB_7)`, `I2C_SCL_INTERNAL (PB_6)`, aliased as `I2C_SDA1/I2C_SCL1` → **`Wire1`**; `#define CRYPTO_WIRE Wire1` | [CORE] `variants/PORTENTA_H7_M7/pins_arduino.h` |
| Shared bus | [DS] §3.3: "J1 — I2C1 — HD pins 43-45 — Shared — Secure Element (0x48), PMIC (0x08), ANALOGX (0x54, 0x58, 0x70, 0x72, 0x7A, 0x7E, 0x48)". [SCH] has PB7 on HD pin 43 and PB6 on HD pin 45. Note that ANALOGX lists 0x48 too: the ANX7625 MIPI-to-USB-C/DP bridge, present only on the H7 full, appears to share that address | [DS], [SCH] |
| Enable pin | SE050 pin 11 `ENA` ← net `CRYPTO_EN` ← MCU **PI12** | [SCH] sheet 5 and the STM32 sheet ("PI12 … POCRYPTO0EN / CRYPTO_EN") |
| Enable pin in software | `#define SE050_ENA_PIN PI_12` (for `ARDUINO_PORTENTA_H7_M7 && ARDUINO_ARCH_MBED`); `begin()` calls `pinMode(SE050_ENA_PIN, OUTPUT); digitalWrite(SE050_ENA_PIN, HIGH);` | [LIB] `src/SE05X.cpp` |
| ENA semantics | "Deep Power-down mode enable, if not used then connect to VCC". Pulling ENA low → Deep Power-down (no state retention, <5 µA); "To leave the Deep Power-down mode pad ENA has to be pulled up to a logic '1' level." | [NXP-DS] Table 5 and §5 |
| Reset pin | SE050 pin 14 `ISO_RST` / RST_N is not connected to the MCU on the schematic. [NXP-DS]: "The RST_N pin can only be used as external reset source if the ISO7816 interface is enabled. If only the I²C interface is enabled, the RST_N pad has no effect." **The power cycle is therefore done through ENA (PI12).** | [SCH], [NXP-DS] |
| Supply | SE050 VIN (pin 12) and VCC (pin 18) on `+3V1`, with 100 nF decoupling (C1, C131) | [SCH] sheet 5 |
| I²C clock | The library sets `CryptoWire->setClock(400000)` on mbed | [LIB] `sm_i2c.cpp` |

---

## 3. SE050C2 capabilities (NXP)

The per-variant matrix is [AN12436] Rev 2.4, Table 1. SE050C1 and SE050C2 share one column; the only difference between them is the temperature range. [NXP-DS] Rev 3.8 Table 2 gives the family-wide features.

| Feature | SE050C (C1/C2) per AN12436 Table 1 | Notes |
|---|---|---|
| NIST curves 192–521 bit | ✔ | P-256/384/521 included |
| Brainpool 160–512 bit | ✔ | |
| Koblitz 160–256 bit | ✔ | secp256k1 is in this range. AN12436 says "160 bit to 256 bit"; [NXP-DS] says "192 bit to 256 bit" (wording differs) |
| Twisted Edwards Ed25519 / EdDSA | ✔ | EdDSA ✔ in the "ECC Crypto Schemes" rows |
| Montgomery Curve25519 (X25519 ECDH) | ✔ | |
| Montgomery Curve448 | ✘ | Only SE050E2 and OM-SE050ARD-E. [NXP-DS] marks it "[1] New feature of the new generation" |
| ECDSA / ECDH / ECDHE | ✔ / ✔ / ✔ | PAKE: no column marked |
| RSA "up to 4096" | ✔ | The C column has a plain ✔. The "(>= 2048 bit) (no RSA plain)" restriction applies to SE050F2 only. Variant C is pre-provisioned with RSA2048 and RSA4096 keys (Table 12), so 2048 and 4096 are present. **CRT vs plain on C2: both available per the table**; the explicit "RSA in plain not supported / CRT only" note is in §2.1 for SE050F only. Per-size limits for 3072 on C2: not listed separately (UNVERIFIED beyond "up to 4096") |
| 3DES 2K/3K | ✔ | |
| AES 128/192/256 | ✔ | Modes CBC/CTR/ECB ✔. **CCM and GCM ✘ on C** (E2 only) |
| SHA-1/224/256/384/512 | ✔ | |
| HMAC, CMAC | ✔ | GMAC ✘ on C |
| KDF | TLS KDF / TLS PSK ✔, Wi-Fi KDF (PBKDF2) ✔, OPC_UA KDF ✔ | AN12436 has no explicit **HKDF** row. [NXP-DS] lists "HKDF, PBKDF2, PRF (TLS-PSK), MIFARE-AES-KDF" as family features. HKDF on C2 is therefore likely but **UNVERIFIED per variant**. [LIB] has `POLICY_OBJ_ALLOW_HKDF … // Only applicable for applet >= 7.2` |
| TRNG / DRBG | ✔ NIST SP800-90B/AIS31, SP800-90A/AIS20 | |
| TPM functionalities, Pre-provisioned | ✔ | |
| I²C target / I²C controller | ✔ / ✔ (controller up to 3.4 Mbit/s per the table) | ISO14443 contactless ✔ on C (antenna pins LA/LB are NC on the Portenta) |
| Temperature | SE050C2: −40 °C to 105 °C | C1: −25 to 85 °C |
| Power-Down (state retention) / Deep Power-Down | ✔ / ✔ (<5 µA) | |
| Variant identifier (OEF ID) | Table 2: SE050C2 = **A201**, SE050C1 = A200 | **Inconsistency inside AN12436:** Table 6 (default Platform SCP keys, previous generation) lists "SE050C1 A201" and "SE050C2 A200". Read the ID from the chip rather than trusting either table |

**Secure object types** ([NXP-DS] §3.1.2): Symmetric Key (AES, 3DES), ECC Key, RSA Key, HMAC Key, Binary File, **User ID**, **Counter** (monotonic), Hash-Extend register. Each object can carry access-control policies ([NXP-DS] §3.1.3). The chip supports "2 simultaneous sessions" plus a default session, and transient objects.

**Attestation:** Variant C is pre-provisioned ([AN12436] Table 12) with die-individual ECC256 and RSA2048 "Root of Trust signing key (used to attest new generated keys)":

| Key | Key ID | Certificate ID |
|---|---|---|
| ECC256 attestation key | 0xF0000012 | 0xF0000013 |
| RSA2048 attestation key | 0xF0000010 | 0xF0000011 |

Variant C also holds connectivity keys 0xF0000000/0xF0000002 (not erasable) and cloud keys 0xF00001xx (erasable). [LIB] exposes `Se05x_API_ReadObject_W_Attst`.

**Memory:** "Secured user flash memory up to 50 kB" and "User memory 50 kB" ([NXP-DS]). Write endurance: "up to 100 Mio write cycles / 25 years". **Maximum number of objects and maximum single-object size: UNVERIFIED.** They are not in [NXP-DS] or [AN12436]; they are probably in AN12413, the "SE050 IoT applet APDU specification" (https://www.nxp.com/docs/en/application-note/AN12413.pdf), which I could not retrieve.

**Other:** CC EAL6+ (HW+JCOP), FIPS 140-2 L3 platform, JavaCard 3.0.5, GP 2.3.1 ([NXP-DS] Table 2). The SE050 is a closed NXP IoT applet; you cannot load your own JavaCard applet on it.

---

## 4. Arduino software support for the SE05X and the USB device stack

### 4.1 SE05X library history in ArduinoCore-mbed [CORE] (important)

1. `libraries/SE05X` was added on 2022-01-26 with `architectures=mbed_portenta`.
2. Commit **c409b443 (2022-03-07), "SE05X: remove mbed_portenta from supported platforms"**, changed it to `architectures=mbed_nicla`, which is Nicla Vision only.
3. The NXP Plug&Trust middleware (`COMPONENT_SE050`: hostlib, sss, `ex_sss_boot`, `fsl_sss_api.h`, `se05x_APDU.h`) was **only compiled into the NICLA_VISION `libmbed.a`**. At tag 4.5.0 the PORTENTA_H7_M7 `libmbed.a` contains 0 `se05x` strings, while NICLA_VISION contains 878.
4. PR #1111 (merged 2026-05-20, tag **4.6.0**) removed the library and the mbed SE050 component from the core entirely:
   - 494f82ba "se05x: remove arduino library from the core"
   - 3de052f3 "se05x: remove component from mbed os"
   - 8d50a8d8 "se05x: removing header files from mbedos"
5. **Today the core contains no SE05X library and no sss / Plug&Trust headers for any board.**

The old in-core `SE05XClass` API (before removal) also exposed `getObjectHandle(int, sss_object_t*)` and `ex_sss_boot_ctx_t* getDeviceCtx()`. It is irrelevant for the H7 because it never compiled there.

### 4.2 Current library: `arduino-libraries/Arduino_SE05X` v0.0.2 [LIB]

- `library.properties`: `architectures=renesas_portenta,zephyr_main,mbed_portenta`.
- CI compiles the examples for `arduino:mbed_portenta:envie_m7` (Portenta H7, mbed), `arduino:zephyr_main:portentah7`, the Portenta C33 and the Nicla Vision.
- Include `<Arduino_SE05X.h>`, which includes `SE05X.h`. The global object is `extern SE05XClass SE05X;`. Public API:

```cpp
int  begin();                       // drives ENA PI_12 high, Se05x_API_SessionOpen()
void end();                         // Se05x_API_SessionClose()
int  serialNumber(byte sn[]);                 // SE05X_SN_LENGTH = 18
int  serialNumber(byte sn[], size_t length);
String serialNumber();
long random(long max);
long random(long min, long max);
int  random(byte data[], size_t length);
int  generatePrivateKey(int keyID, byte keyBuf[], size_t keyBufMaxLen, size_t* keyLen);
int  generatePublicKey (int keyID, byte keyBuf[], size_t keyBufMaxLen, size_t* keyLen);
int  importPublicKey   (int keyID, const byte publicKey[], size_t keyLen);
int  SHA256(const uint8_t *buffer, size_t size, uint8_t *digest);
int  beginSHA256();
int  updateSHA256(const byte in[], size_t inLen);
int  endSHA256(byte out[], size_t* outLen);
int  SHA256(const byte in[], size_t inLen, byte out[], size_t outMaxLen, size_t* outLen);
int  Sign  (int keyID, const byte hash[], size_t hashLen, byte sig[], size_t maxSigLen, size_t* sigLen);
int  Verify(int keyID, const byte hash[], size_t hashLen, const byte sig[], size_t sigLen);
int  readBinaryObject (int ObjectId, byte data[], size_t dataMaxLen, size_t* length);
int  writeBinaryObject(int ObjectId, const byte data[], size_t length);
int  existsBinaryObject(int objectId);
int  deleteBinaryObject(int objectId);
int  deleteAllObjects();
int  AES_ECB_encrypt(int objectId, const byte data[], size_t data_length, byte output[], size_t *output_len);
int  AES_ECB_decrypt(int objectId, const byte data[], size_t data_length, byte output[], size_t *output_len);
int  writeAESKey (int ObjectId, const byte data[], size_t length);
int  writeHMACKey(int ObjectId, const byte data[], size_t length);
int  HMAC_Generate(int objectId, uint8_t mac_operation, const byte data[], size_t data_length, byte output[], size_t *output_len);
/* ECCX08 legacy API */
int  generatePrivateKey(int slot, byte publicKey[]);
int  generatePublicKey(int slot, byte publicKey[]);
int  ecdsaVerify(const byte message[], const byte signature[], const byte pubkey[]);
int  ecSign(int slot, const byte message[], byte signature[]);
int  readSlot(int slot, byte data[], int length);
int  writeSlot(int slot, const byte data[], int length);
inline int locked();  inline int lock();  inline int writeConfiguration(const byte data[]=nullptr);
inline Se05xSession_t* getSession();   // raw session handle for direct Se05x_API_* calls
```

- **Middleware bundled with the library:** a reduced NXP APDU layer ("Copyright 2021,2022,2024,2026 NXP", Apache-2.0). It is **not** the full Plug&Trust `sss` API.
  - Files: `src/lib/apdu/se05x_APDU_apis.h`, `se05x_APDU_impl.c`, `se05x_tlv.[ch]`, `se05x_types.h`, `smCom.[ch]`; the T=1-over-I²C stack in `src/lib/t1oi2c/` (`phNxpEse_Api.c`, `phNxpEseProto7816_3.c`, `phNxpEsePal_i2c.c`); the Arduino port in `src/lib/platform/arduino/` (`sm_i2c.cpp` → `Wire1` on Portenta H7 mbed, `sm_port`, `sm_timer`).
  - `se05x_APDU_apis.h` is included by `SE05X.h`, so a sketch can call it directly through `SE05X.getSession()`.
- **The only `Se05x_API_*` functions present:** CheckObjectExists, CipherOneShot, CreateCryptoObject, CreateECCurve, CreateSession, DeleteAll, DeleteAll_Iterative, DeleteCryptoObject, DeleteECCurve, DeleteSecureObject, DigestFinal/Init/OneShot/Update, ECDHGenerateSharedSecret, ECDSASign, ECDSAVerify, GetRandom, GetVersion, MACOneShot_G, MACOneShot_V, PBKDF2_extended, ReadCryptoObjectList, ReadECCurveList, ReadIDList, ReadObject, ReadObject_W_Attst, ReadSize, ReadType, SessionClose, SessionOpen, SetECCurveParam, WriteBinary, WriteECKey, WriteSymmKey.
- **Curve enum in `se05x_types.h`:** only `kSE05x_ECCurve_NIST_P256 (0x03)` and `kSE05x_ECCurve_NIST_P384 (0x04)`.
- **Missing from this library:** EdDSA/Ed25519, X25519, RSA (WriteRSAKey, RSA sign/decrypt), counters (WriteCounter), UserID, HKDF and Brainpool/Koblitz curves. To use them on the H7, either:
  - add the missing APDU wrappers yourself, following NXP's APDU spec AN12413, or
  - port the full NXP Plug&Trust middleware: https://github.com/NXP/plug-and-trust ("Plug & Trust middleware to use secure element SE050", last push 2026-12-03). NXP also publishes https://github.com/NXPPlugNTrust/nano-package (last push 2026-12-18).
- **UNVERIFIED:** I did not compile the library on hardware. Its CI matrix lists `arduino:mbed_portenta:envie_m7`.

### 4.3 USB device stack in ArduinoCore-mbed [CORE]

- `cores/arduino/USB/PluggableUSBDevice.h` provides `namespace arduino { class PluggableUSBDevice; namespace internal { class PluggableUSBModule {...} } }` and `arduino::PluggableUSBDevice& PluggableUSBD();`.
- A custom interface subclasses `internal::PluggableUSBModule(uint8_t numIfs)` and implements these pure virtuals:

```cpp
virtual const uint8_t *configuration_desc(uint8_t index) = 0;
virtual void callback_state_change(USBDevice::DeviceState new_state) = 0;
virtual uint32_t callback_request(const USBDevice::setup_packet_t *setup, USBDevice::RequestResult *result, uint8_t** data) = 0;
virtual bool callback_request_xfer_done(const USBDevice::setup_packet_t *setup, bool aborted) = 0;
virtual bool callback_set_configuration(uint8_t configuration) = 0;
virtual void callback_set_interface(uint16_t interface, uint8_t alternate) = 0;
virtual void init(EndpointResolver& resolver) = 0;
virtual const uint8_t *string_iinterface_desc() = 0;
virtual uint8_t getProductVersion() = 0;
virtual void callback_reset();          // non-pure
```

  - Helpers: `read_start / read_finish / write_start / write_finish / endpoint_stall / endpoint_abort`.
  - Register the module with `PluggableUSBD().plug(this)`.
  - `PluggableUSBDevice::configuration_desc` concatenates the interface descriptors of each plugged module into one configuration (`PluggableUSBDevice.cpp`).
- `cores/arduino/USB/USBCDC.h`, `PluggableUSBSerial.h` and `USBSerial.cpp`: the CDC is always plugged as `_SerialUSB` (§1.3).
- `libraries/USBHID/src/PluggableUSBHID.h`: `class USBHID : public internal::PluggableUSBModule`.
  - Constructor: `USBHID(bool connect_blocking = true, uint8_t output_report_length = 64, uint8_t input_report_length = 64, uint16_t vendor_id = 0x1234, uint16_t product_id = 0x0006, uint16_t product_release = 0x0001)`.
  - Methods: `send / send_nb / read / read_nb / ready`.
  - Protected virtual `report_desc()`, `report_desc_length()`, `string_iproduct_desc()`, `string_iinterface_desc()`, `configuration_desc()`. Override `report_desc()` to provide the FIDO usage page 0xF1D0 descriptor with 64-byte reports.
  - The library also contains `USBKeyboard.h`, `USBMouse.h`, `USBMouseKeyboard.h`, `USBHID_Types.h` and `USBHID.cpp`.
- The internal mbed headers are under `cores/arduino/mbed/drivers/usb/include/usb/internal/USBDevice.h` (plus `USBDescriptor.h`, `USBDevice_Types.h`, `EndpointResolver.h`, included by `PluggableUSBDevice.h`).
- **No CCID class (0x0B) is provided** anywhere in the core or its libraries (grep for "ccid" found nothing relevant).
  - A composite **HID (FIDO) + CCID (class 0x0B, bulk IN/OUT, plus an optional interrupt IN) + CDC** device is architecturally possible: write a `PluggableUSBModule` that emits a CCID interface descriptor with the 0x21 CCID class descriptor and two bulk endpoints.
  - Constraints: `NB_ENDPOINT 8` in `targets/TARGET_STM/USBPhyHw.h`, and the VID/PID is fixed by the variant (§1.3).
  - **UNVERIFIED:** a working example. I found none in the core.
- **Alternative core:** `arduino:zephyr_main:portentah7` also exists (it is in the Arduino_SE05X CI). I did not investigate its USB stack.

---

## 5. Edge headers (MKR-style) for a button

From [PIN] (Last update 13/11/2024) and [CORE] `variant.cpp`:

| Arduino pin | MCU pin | Other function per [PIN] |
|---|---|---|
| D0 | PH15 | PWM 6 |
| D1 | PK1 | PWM 5 |
| D2 | PJ11 | PWM 4. [CORE] also `#define LORA_IRQ_DUMB (PJ_11)` (Vision Shield LoRa only) |
| D3 | PG7 | PWM 3. [CORE] `LORA_BOOT0 (PG_7)` |
| D4 | PC7 | PWM 2. [CORE] `LORA_RESET (PC_7)` |
| D5 | PC6 | PWM 1 |
| D6 | PA8 | PWM 0 |
| D7 | PI0 | SPI1 CS |
| D8 / D9 / D10 | PC3 / PI1 / PC2 | SPI1 COPI / CK / CIPO |
| D11 / D12 | PH8 / PH7 | I2C SDA / SCL on the MKR header. [PIN] labels them I2C0 (and I2C3) and maps them to J1-44/J1-46. This is the "Free" I²C0 bus in [DS] §3.3 |
| D13 / D14 | PA10 / PA9 | UART1 RX / TX |
| A0–A6 | PA0_C, PA1_C, PC2_C, PC3_C, PC2, PC3, PA4 | ADC |

- **Power pins on the same headers** ([PIN]): `+5V`, `VIN`, `+3V3`, `GND`, `AREF`, `RESET (NRST)`.
- **Electrical limits** ([PIN]): "Output current sunk by any I/O and control pin is 20 mA"; "Total output current sourced/sunk by sum of all I/Os and control pins is 140 mA". Logic level is 3.3 V.
- **Suggested button pin:** **D0 (PH15)** or **D1 (PK1)**, used with `pinMode(pin, INPUT_PULLUP)` and the switch to `GND`. They are not tied to LoRa or the Vision Shield, unlike D2–D4. STM32 GPIOs have internal pull-ups, and the core supports `INPUT_PULLUP` (`variants/PORTENTA_H7_M7/pinmode_arduino.h`). For a TTP223 module, wire VCC → `+3V3`, GND → `GND`, SIG → D0.
- **Carrier needed?** No. The USB-C, the SE050C2 and the MKR-style edge pins are all on the module itself. [DS] §4.1 lists the Breakout, Max Carrier and Hat Carrier as optional "Accessories (Not Included)". The MKR headers are designated `JANALOG` and `JDIGITAL` ([DS] §5.1).
  - **UNVERIFIED in text:** whether the edge pads are plated through-holes at 2.54 mm pitch suitable for soldering wires or headers. The mechanical drawings in [DS] §7 are images. Check visually or with calipers before designing an enclosure.
  - The Portenta Breakout has a BOOT DIP switch (SW1) and a Power ON button (PB1) (https://support.arduino.cc/hc/en-us/articles/4402095376402-DIP-switches-on-Portenta-Breakout-board). It is not needed for this project.

---

## 6. Prices (EUR)

Checked on **2026-12-22**. DigiKey FR prices were read on live product pages; Arduino Store prices come from search snippets only.

| Item | Source | Price |
|---|---|---|
| Portenta H7 ABX00042 | DigiKey FR, https://www.digikey.fr/en/products/detail/arduino/ABX00042/11657626 | **€104.66 excl. VAT / €125.59 incl. VAT**, qty 1, 208 in stock (live page) |
| Portenta H7 ABX00042 | Arduino Store, https://store.arduino.cc/portenta-h7 | **€120.80, VAT included** (search snippet; the live page returned HTTP 429 to every fetch, so this is **UNVERIFIED on the live page**). Other storefront snippets: en-lt €119.79 incl. VAT; en-pt €121.77 |
| Portenta H7 Lite ABX00045 | — | **Not applicable: it has no SE050C2** ([DS] §5.1). Price not retrieved (Arduino Store HTTP 429) |
| Tactile switch 6×6 mm, Omron/Aratas B3F-1000 (SPST-NO, THT, 100 gf, 4.3 mm actuator), DigiKey SW400-ND | https://www.digikey.fr/en/products/detail/omron-electronics-inc-emc-div/B3F-1000/33150 | €0.32 excl. VAT / €0.384 incl. VAT, 43,012 in stock |
| Tactile switch 12×12 mm | — | UNVERIFIED (not retrieved) |
| Capacitive touch module TTP223, SunFounder ST0246 | https://www.digikey.fr/en/products/detail/sunfounder/ST0246/22116807 | €3.23 excl. VAT / €3.876 incl. VAT, 30 in stock |
| USB-A to USB-C cable 1 m, USB 2.0, CNC Tech 105-1032-BL-B0100 (unshielded) | https://www.digikey.fr/en/products/detail/cnc-tech/105-1032-BL-B0100/8747899 | €9.93 excl. VAT / €11.916 incl. VAT, 19 in stock |
| Alternative cable, shielded, L-com CAU2CA-1M | https://www.digikey.fr/en/products/detail/l-com/CAU2CA-1M/21289237 | €44.77 excl. VAT / €53.72 incl. VAT (expensive) |
| Enclosure: Hammond 1591ATCL, polycarbonate, clear cover, 100.00 × 50.00 × 24.82 mm, DigiKey HM957-ND | https://www.digikey.fr/en/products/detail/hammond-manufacturing/1591ATCL/1090768 | €9.03 excl. VAT / €10.836 incl. VAT, 156 in stock |
| Enclosure: 3D-printed | — | Material cost only; no vendor price (UNVERIFIED). The Portenta H7 outline is 66.04 × 25.4 mm (memory, not checked: the [DS] drawing is an image) |

- **Mouser FR and Farnell FR** product pages timed out ("No data for 30s"). No price retrieved from them.
- **Rough BOM total**, using DigiKey FR prices incl. VAT and the Hammond box: about **€125.59 + €0.38 (or €3.88 for TTP223) + €11.92 + €10.84 ≈ €149 – €152**, before shipping.

---

## 7. pid.codes (VID 0x1209)

- https://pid.codes/1209/: "PIDs in the range 0x0000 - 0x0FFF are reserved for assignment to common tasks, such as testing, generic USB-CDC devices, etc." Entries **0x0001 through 0x0010** are each listed as "pid.codes Test PID".
- https://pid.codes/1209/0001/ (the same text applies to each test PID): "This PID is reserved for use in private testing. Anyone may assign it to their device while they're testing in-house but it MUST NOT be used on any device that will be redistributed, sold, or manufactured. Source code and configuration that references this VID/PID should warn users that the PID is not universally unique and should not be used outside test environments."
- https://pid.codes/howto/ — rules for a permanent PID:
  - The project must be "Licensed under a recognized open source or open source hardware license", with a LICENSE file in the repository.
  - "If your project involves both hardware and software, both need to be licensed under recognised OSS and OSHW licenses."
  - Request a PID by GitHub PR: fork the repo, add an org `index.md` and a PID directory `index.md`. You may request any unused number "except those reserved (0xxx and 1xxx)".
- Reminder (§1.3): to actually present 0x1209:xxxx on the Portenta, you must override `BOARD_VENDORID/BOARD_PRODUCTID` in a custom variant or board definition.

---

## 8. Protocol specifications

| Spec | URL | Note |
|---|---|---|
| FIDO CTAP 2.1 (PS 2021-06-15) | https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html | CTAPHID transport, authenticatorMakeCredential/GetAssertion, clientPIN, credMgmt |
| FIDO CTAP 2.2 (PS 2025-07-14) | https://fidoalliance.org/specs/fido-v2.2-ps-20250714/fido-client-to-authenticator-protocol-v2.2-ps-20250714.html | Current widely deployed revision (hmac-secret-mc, persistentPinUvAuthToken, etc.) |
| FIDO CTAP 2.3 (PS 2026-02-26) | https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html | Newest, listed on https://fidoalliance.org/specifications/download/ |
| FIDO U2F Raw Message Formats v1.2 (PS 2017-04-11) | https://fidoalliance.org/specs/fido-u2f-v1.2-ps-20170411/fido-u2f-raw-message-formats-v1.2-ps-20170411.html (archive: https://web.archive.org/web/20220621122647/https://fidoalliance.org/specs/fido-u2f-v1.2-ps-20170411/fido-u2f-raw-message-formats-v1.2-ps-20170411.html) | U2F_REGISTER/AUTHENTICATE/VERSION APDUs (CTAP1) |
| FIDO U2F HID Protocol v1.2 | https://fidoalliance.org/specs/fido-u2f-v1.2-ps-20170411/fido-u2f-hid-protocol-v1.2-ps-20170411.html (archive link as above, with the hid-protocol filename) | HID framing (usage page 0xF1D0, 64-byte reports, INIT/MSG/PING/WINK) |
| YKOATH protocol (Yubico) | https://developers.yubico.com/OATH/YKOATH_Protocol.html | OATH applet APDUs (PUT, LIST, CALCULATE, VALIDATE…) for TOTP/HOTP over CCID |
| OpenPGP Smart Card Application 3.4.1 | https://gnupg.org/ftp/specs/OpenPGP-smart-card-application-3.4.1.pdf | The OpenPGP card applet (AID D2 76 00 01 24 01…) |
| NIST SP 800-73-4 (PIV) | https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-73-4.pdf | **Withdrawn July 15, 2024**, superseded by SP 800-73-5 parts 1–3 (https://csrc.nist.gov/pubs/sp/800/73/pt1/5/final, …/pt2/5/final, …/pt3/5/final). Yubico tooling still follows the 73-4 command set |
| Yubico PIV extensions | https://developers.yubico.com/PIV/Introduction/Yubico_extensions.html | Non-standard INS: SET MGM KEY, RESET, GET VERSION, GET SERIAL, ATTEST, SET PIN RETRIES, IMPORT KEY, GET METADATA, etc. |
| Yubico OTP | https://developers.yubico.com/OTP/OTPs_Explained.html | OTP format (public ID + AES-128 encrypted token, modhex) |
| ykpers (yubikey-personalization) | https://github.com/Yubico/yubikey-personalization (docs: https://developers.yubico.com/yubikey-personalization/) | OTP-slot config protocol over HID feature reports. Frame/config structs in `ykcore/ykdef.h` and `ykcore/ykcore.c`; status in `ykcore/ykstatus.h`. Last commit 2022-06-13 |
| Yubico Management app / yubikit | https://github.com/Yubico/yubikey-manager (docs: https://developers.yubico.com/yubikey-manager/) | Management app: `packages/yubikit/yubikit/management.py`. Also `yubiotp.py` (OTP slots and challenge-response), `oath.py`, `openpgp.py`, `piv.py`, `ctap2.py`, `core/otp.py`, `core/smartcard/__init__.py`, `hsmauth.py` (HEAD 2026-12-09; the paths moved under `packages/yubikit/` — the old `yubikit/…` paths return 404) |
| USB CCID 1.1 (Rev 1.10) | https://www.usb.org/sites/default/files/DWG_Smart-Card_CCID_Rev110.pdf | Interface class 0x0B, bulk-OUT PC_to_RDR / bulk-IN RDR_to_PC messages, class descriptor 0x21 |

The FIDO URLs return HTTP 403 to `curl` (bot protection), but the FIDO download page lists them.

---

## Key caveats for the design

1. **SE05X support on the Portenta H7 is new and minimal.** The in-core library never supported the H7. Use `Arduino_SE05X` 0.0.2 (released 2026-06-30), which exposes only P-256/P-384 ECDSA/ECDH, AES-ECB, HMAC, SHA-256, PBKDF2, binary objects and RNG. **Ed25519, X25519, RSA, counters, UserID and HKDF must be implemented by extending the APDU layer** (AN12413) or by porting `NXP/plug-and-trust`.
   - What this means for YubiKey parity:
     - FIDO2 (P-256, plus EdDSA if extended): feasible.
     - OATH (HMAC-SHA1/256): HMAC is available.
     - OpenPGP: RSA-2048/4096 and Ed25519/Cv25519 need the extensions.
     - PIV: RSA-2048 and P-256/P-384, with RSA needing the extensions.
2. **CCID is not provided by the core.** It must be written as a `PluggableUSBModule`.
3. **The VID/PID is hard-coded** to 0x2341:0x025b in the variant, and a CDC interface is always present.
4. **No user button on the board** → add an external switch or TTP223 on D0/D1.
5. **The ATECC608 shares the I²C bus.** On boards that have both chips, address 0x48 is the SE050C2. The ATECC608's default address is not given in the Arduino sources I read (UNVERIFIED).
6. **The SE050 is an NXP-applet-based secure element, not a programmable JavaCard.** All PIN logic, the FIDO state machine and the attestation format live in STM32 firmware. Protect that firmware with STM32 RDP (readout protection) and the MCUboot "Signature + Encryption" option.
