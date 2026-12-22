// SPDX-License-Identifier: MIT
/**
 * @file board.h
 * @brief Clock, user-presence button, RGB LED and fatal-error path of the
 *        Portenta H7 port (ahsm/platform/platform.h implementations).
 *
 * Hardware (docs/research/hardware-facts.md §1.4, §1.5, §5; hardware/README.md):
 *  - The Portenta H7 has no user button. The user-presence input is an
 *    external switch on edge pin D1 (MCU PK1) to GND, read with the MCU
 *    pull-up (INPUT_PULLUP), LOW = pressed. Variant B replaces the switch by
 *    a TTP223 touch module on the same pin: build with
 *    -DAHSM_BUTTON_ACTIVE_HIGH when the module drives HIGH on touch
 *    (polarity TO VERIFY, TV-05). See board_config.h (kButtonPin = D1).
 *  - RGB LED on LEDR/LEDG/LEDB (PK5/PK6/PK7), active low (HIGH = off).
 *
 * Everything here runs in the main loop (no interrupts): the button is
 * sampled by waitForTouch() and pollEvent(), and the LED animation advances
 * in RgbIndicator::tick().
 */
#pragma once

#if defined(ARDUINO_PORTENTA_H7_M7)

#include <stdint.h>

#include "../ahsm/common/status.h"
#include "../ahsm/platform/platform.h"
#include "board_config.h"

namespace portenta {

/** User-presence input: edge pin D1 = MCU PK1, as drawn in the schematic. */
constexpr pin_size_t kUserButtonPin = D1;  // PK1
static_assert(kUserButtonPin == config::kButtonPin, "board.h and board_config.h disagree on the button pin");

/** ahsm::IClock on the Arduino millis() counter. */
class ArduinoClock : public ahsm::IClock {
public:
    uint32_t millis() override;
};

/** ahsm::IIndicator on the active-low RGB LED, animated by tick(). */
class RgbIndicator : public ahsm::IIndicator {
public:
    explicit RgbIndicator(ahsm::IClock& clock);

    /** Configure the three LED pins as outputs, LED off. */
    void begin();

    /** Select the state to render. Wink lasts kWinkDurationMs, then reverts. */
    void set(ahsm::Indicator state) override;

    /** Advance blinking; call at least every ~50 ms from the main loop. */
    void tick();

    ahsm::Indicator state() const { return state_; }

private:
    void write(bool r, bool g, bool b);

    ahsm::IClock& clock_;
    ahsm::Indicator state_;
    ahsm::Indicator beforeWink_;
    uint32_t since_;
};

/** Button gesture seen while idle, for the OTP slots. */
enum class ButtonEvent : uint8_t {
    None,
    ShortPress,  ///< kMinPressMs .. kShortPressMaxMs: OTP slot 1.
    LongPress,   ///< kLongPressMinMs .. kLongPressMaxMs: OTP slot 2.
};

/**
 * ahsm::IUserPresence on the D1 button with software debounce.
 *
 * waitForTouch() requires a fresh press: if the button is already held
 * when the wait starts it must be released first, so a stuck or taped
 * button never confirms anything. A press consumed by waitForTouch() does
 * not also produce a ButtonEvent.
 */
class ButtonPresence : public ahsm::IUserPresence {
public:
    ButtonPresence(ahsm::IClock& clock, RgbIndicator* indicator);

    /** Configure the input pin (INPUT_PULLUP, or INPUT for active-high modules). */
    void begin();

    /**
     * Block until a debounced press, a timeout or a cancel. Calls
     * observer->onWaitTick() about every kWaitTickMs and ticks the LED.
     */
    ahsm::Presence waitForTouch(uint32_t timeoutMs, ahsm::IWaitObserver* observer) override;

    /** Debounced level right now. */
    bool isPressed() override;

    /**
     * Idle-time gesture detection; call from the main loop. Reports the
     * gesture once, when the button is released.
     */
    ButtonEvent pollEvent();

    /** Pure classification of a press duration (exposed for tests and docs). */
    static ButtonEvent classify(uint32_t pressMs);

private:
    /** Sample the pin and update the debounced state. */
    void sample();
    bool rawPressed() const;

    ahsm::IClock& clock_;
    RgbIndicator* indicator_;
    bool stable_;        ///< Debounced level (true = pressed).
    bool lastRaw_;
    uint32_t rawSince_;  ///< When lastRaw_ was first seen.
    uint32_t pressStart_;
    bool consumed_;      ///< Current press already used by waitForTouch().
};

/**
 * Unrecoverable error: red LED blinking forever (2 Hz), the reason printed
 * on the debug CDC port when present. Never returns; the USB stack keeps
 * running in its interrupt context, so the host sees the device but no
 * applet answers.
 */
[[noreturn]] void fatalError(const char* reason, ahsm::Status status);

}  // namespace portenta

#endif  // ARDUINO_PORTENTA_H7_M7
