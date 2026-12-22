// SPDX-License-Identifier: MIT
/**
 * @file board.cpp
 * @brief Clock, D1 user-presence button, RGB LED and fatal-error path.
 */
#if defined(ARDUINO_PORTENTA_H7_M7)

#include "board.h"

#include <Arduino.h>

using ahsm::Indicator;
using ahsm::Presence;

namespace portenta {

// ---------------------------------------------------------------- clock ----
uint32_t ArduinoClock::millis() { return static_cast<uint32_t>(::millis()); }

// ------------------------------------------------------------ indicator ----
RgbIndicator::RgbIndicator(ahsm::IClock& clock)
    : clock_(clock), state_(Indicator::Idle), beforeWink_(Indicator::Idle), since_(0) {}

void RgbIndicator::begin() {
    pinMode(config::kLedRed, OUTPUT);
    pinMode(config::kLedGreen, OUTPUT);
    pinMode(config::kLedBlue, OUTPUT);
    write(false, false, false);
    since_ = clock_.millis();
    tick();
}

void RgbIndicator::write(bool r, bool g, bool b) {
    // Active low: LOW lights the LED.
    digitalWrite(config::kLedRed, r ? LOW : HIGH);
    digitalWrite(config::kLedGreen, g ? LOW : HIGH);
    digitalWrite(config::kLedBlue, b ? LOW : HIGH);
}

void RgbIndicator::set(Indicator state) {
    if (state == Indicator::Wink && state_ != Indicator::Wink) beforeWink_ = state_;
    if (state != state_ || state == Indicator::Wink) since_ = clock_.millis();
    state_ = state;
    tick();
}

void RgbIndicator::tick() {
    const uint32_t now = clock_.millis();
    const uint32_t elapsed = now - since_;
    const bool phase = ((elapsed / (config::kBlinkPeriodMs / 2)) & 1u) == 0;
    switch (state_) {
        case Indicator::Idle: write(false, true, false); break;    // green
        case Indicator::Busy: write(false, false, true); break;    // blue
        case Indicator::WaitingTouch:                              // blinking white-ish (green+blue)
            write(false, phase, phase);
            break;
        case Indicator::Wink: {
            if (elapsed >= config::kWinkDurationMs) {
                state_ = beforeWink_;
                since_ = now;
                tick();
                return;
            }
            const bool fast = ((elapsed / (config::kBlinkPeriodMs / 4)) & 1u) == 0;
            write(fast, fast, fast);  // fast white
            break;
        }
        case Indicator::Error: write(true, false, false); break;  // red
    }
}

// --------------------------------------------------------------- button ----
ButtonPresence::ButtonPresence(ahsm::IClock& clock, RgbIndicator* indicator)
    : clock_(clock),
      indicator_(indicator),
      stable_(false),
      lastRaw_(false),
      rawSince_(0),
      pressStart_(0),
      consumed_(false) {}

void ButtonPresence::begin() {
    // Variant A: switch to GND, MCU pull-up. Variant B (TTP223) drives the
    // line itself, so no pull resistor.
    pinMode(config::kButtonPin, config::kButtonActiveLow ? INPUT_PULLUP : INPUT);
    lastRaw_ = rawPressed();
    stable_ = lastRaw_;
    rawSince_ = clock_.millis();
    pressStart_ = rawSince_;
    // A button held at boot is treated as already used: it must be released
    // before it counts (no confirmation from a stuck switch).
    consumed_ = stable_;
}

bool ButtonPresence::rawPressed() const {
    const bool high = digitalRead(config::kButtonPin) == HIGH;
    return config::kButtonActiveLow ? !high : high;
}

void ButtonPresence::sample() {
    const uint32_t now = clock_.millis();
    const bool raw = rawPressed();
    if (raw != lastRaw_) {
        lastRaw_ = raw;
        rawSince_ = now;
        return;
    }
    if (raw != stable_ && now - rawSince_ >= config::kDebounceMs) {
        stable_ = raw;
        if (stable_) {
            pressStart_ = rawSince_;  // edge time, not the debounce end
            consumed_ = false;
        }
    }
}

bool ButtonPresence::isPressed() {
    sample();
    return stable_;
}

ButtonEvent ButtonPresence::classify(uint32_t pressMs) {
    if (pressMs >= config::kMinPressMs && pressMs <= config::kShortPressMaxMs) return ButtonEvent::ShortPress;
    if (pressMs >= config::kLongPressMinMs && pressMs <= config::kLongPressMaxMs) return ButtonEvent::LongPress;
    return ButtonEvent::None;
}

ButtonEvent ButtonPresence::pollEvent() {
    const bool wasPressed = stable_;
    sample();
    if (wasPressed && !stable_) {  // release edge
        const uint32_t held = rawSince_ - pressStart_;
        if (consumed_) {
            consumed_ = false;
            return ButtonEvent::None;
        }
        return classify(held);
    }
    return ButtonEvent::None;
}

Presence ButtonPresence::waitForTouch(uint32_t timeoutMs, ahsm::IWaitObserver* observer) {
    const Indicator previous = indicator_ != nullptr ? indicator_->state() : Indicator::Idle;
    if (indicator_ != nullptr) indicator_->set(Indicator::WaitingTouch);
    const uint32_t start = clock_.millis();
    uint32_t lastTick = start;
    sample();
    // A press already in progress does not count: wait for release first.
    bool armed = !stable_;
    Presence result = Presence::Timeout;
    for (;;) {
        sample();
        if (!stable_) {
            armed = true;
        } else if (armed && !consumed_) {
            consumed_ = true;  // do not also report a ButtonEvent for this press
            result = Presence::Confirmed;
            break;
        }
        const uint32_t now = clock_.millis();
        if (now - start >= timeoutMs) break;
        if (now - lastTick >= config::kWaitTickMs) {
            lastTick = now;
            if (observer != nullptr && !observer->onWaitTick()) {
                result = Presence::Cancelled;
                break;
            }
        }
        if (indicator_ != nullptr) indicator_->tick();
        delay(2);
    }
    if (indicator_ != nullptr) indicator_->set(previous);
    return result;
}

// ---------------------------------------------------------- fatal error ----
void fatalError(const char* reason, ahsm::Status status) {
    pinMode(config::kLedRed, OUTPUT);
    pinMode(config::kLedGreen, OUTPUT);
    pinMode(config::kLedBlue, OUTPUT);
    digitalWrite(config::kLedGreen, HIGH);
    digitalWrite(config::kLedBlue, HIGH);
    uint32_t n = 0;
    for (;;) {
#if !defined(AHSM_USB_NO_CDC)
        if ((n % 8u) == 0) {  // every ~2 s: the host may open the port late
            Serial.print("arduino-hsm FATAL: ");
            Serial.print(reason != nullptr ? reason : "?");
            Serial.print(" status=");
            Serial.println(static_cast<int>(status));
        }
#else
        (void)reason;
        (void)status;
#endif
        digitalWrite(config::kLedRed, (n & 1u) ? HIGH : LOW);
        ++n;
        delay(250);
    }
}

}  // namespace portenta

#endif  // ARDUINO_PORTENTA_H7_M7
