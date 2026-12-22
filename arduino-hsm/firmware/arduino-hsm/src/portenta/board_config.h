// SPDX-License-Identifier: MIT
/**
 * @file board_config.h
 * @brief Every board-level constant of the Portenta H7 port in one place.
 *
 * Sources (see docs/research/hardware-facts.md, abbreviated [HF §n]):
 *  - SE050C2 enable pin PI12 (CRYPTO_EN), I2C on Wire1 at 0x48 [HF §2].
 *  - RGB LED on LEDR/LEDG/LEDB = PK5/PK6/PK7, active low [HF §1.4].
 *  - No user button on the board; external switch on an edge pin [HF §1.5,
 *    §5]. hardware/README.md fixes it on D1 (PK1).
 *  - Internal flash 2 MB, sketch at 0x08040000 [HF §1.2, core boards.txt].
 *
 * Build options (define with --build-property compiler.cpp.extra_flags=...):
 *  - AHSM_BUTTON_ACTIVE_HIGH: user-presence input is active high (TTP223
 *    module variant B in its default push-pull mode). Default: active low
 *    with INPUT_PULLUP (variant A, switch to GND).
 *  - AHSM_USB_NO_CDC: the core was patched not to plug its CDC serial
 *    (release build, docs/porting/portenta-h7.md). Frees two IN endpoints,
 *    so the CCID interrupt-IN endpoint is enabled.
 */
#pragma once

#if defined(ARDUINO_PORTENTA_H7_M7)

#include <Arduino.h>
#include <stdint.h>

namespace portenta {
namespace config {

// --- User presence -----------------------------------------------------------
/** Edge-header pin of the user-presence button: D1 = MCU PK1 (hardware/README.md). */
static const pin_size_t kButtonPin = D1;  // PK1
#if defined(AHSM_BUTTON_ACTIVE_HIGH)
/** Variant B (TTP223): the module drives the line, high when touched. TO VERIFY TV-05. */
static const bool kButtonActiveLow = false;
#else
/** Variant A: switch to GND with the MCU pull-up, LOW when pressed. */
static const bool kButtonActiveLow = true;
#endif
/** A level must be stable this long to be accepted (firmware debounce). */
static const uint32_t kDebounceMs = 25;
/** Presses shorter than this are ignored as glitches. */
static const uint32_t kMinPressMs = 50;
/** Upper bound of a short press (OTP slot 1). */
static const uint32_t kShortPressMaxMs = 1500;
/** Lower bound of a long press (OTP slot 2). Presses in between are ignored. */
static const uint32_t kLongPressMinMs = 2500;
/** Presses longer than this are ignored (stuck button, object resting on it). */
static const uint32_t kLongPressMaxMs = 6000;
/** Period of IWaitObserver::onWaitTick while waiting for a touch. */
static const uint32_t kWaitTickMs = 100;

// --- RGB LED (active low) ----------------------------------------------------
static const pin_size_t kLedRed = LEDR;    // PK5
static const pin_size_t kLedGreen = LEDG;  // PK6
static const pin_size_t kLedBlue = LEDB;   // PK7
static const uint32_t kBlinkPeriodMs = 400;
static const uint32_t kWinkDurationMs = 2000;

// --- SE050C2 -------------------------------------------------------------------
/** CRYPTO_EN (SE050 ENA, deep power-down when low). Same pin as Arduino_SE05X. */
static const PinName kSeEnablePin = PI_12;
/**
 * ENA low time and settle time after ENA high for a power cycle.
 * UNVERIFIED: conservative firmware choices, no timing found in [NXP-DS];
 * measure during bring-up (docs/porting/portenta-h7.md, checklist).
 */
static const uint32_t kSePowerOffMs = 10;
static const uint32_t kSePowerOnSettleMs = 20;

// --- Persistent storage (internal flash, see kv_storage.h) ---------------------
/** Start of the key-value store: bank 2, sectors 6 and 7. */
static const uint32_t kKvFlashStart = 0x081C0000u;
/** Two 128 KiB erase units: the minimum TDBStore needs (two areas). */
static const uint32_t kKvFlashSize = 0x00040000u;
/** End of the internal flash (2 MiB from 0x08000000). */
static const uint32_t kFlashEnd = 0x08200000u;
/** First address of the M7 sketch (boards.txt upload.address_m7, security none). */
static const uint32_t kSketchStart = 0x08040000u;

static_assert(kKvFlashStart + kKvFlashSize == kFlashEnd, "KV region must end at the end of flash");
static_assert(kKvFlashStart >= kSketchStart, "KV region overlaps the bootloader");

}  // namespace config
}  // namespace portenta

#endif  // ARDUINO_PORTENTA_H7_M7
