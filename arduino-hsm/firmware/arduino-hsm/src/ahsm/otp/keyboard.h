// SPDX-License-Identifier: MIT
/**
 * @file keyboard.h
 * @brief Turns text and YubiKey scan codes into HID keyboard key presses.
 *
 * The OTP slots "type" their output through the keyboard HID interface
 * (IKeyboardOut). Key codes are HID usage IDs (USB HID Usage Tables,
 * section 10, Keyboard/Keypad page 0x07). Text is mapped with the US
 * layout. Modhex ("cbdefghijklnrtuv") was chosen by Yubico because those
 * usages produce the same letters on most national layouts, so OTPs
 * survive AZERTY/QWERTZ hosts; digits use the top row or, with
 * kExtUseNumericKeypad, the numeric keypad.
 *
 * Static password slots store YubiKey scan codes: the low 7 bits are the
 * HID usage and bit 7 means "with Shift" (yubikit / ykman scancodes).
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "../platform/transport.h"

namespace ahsm {
namespace otp {

/** HID modifier bits (byte 0 of a boot keyboard report). */
static const uint8_t kModLeftShift = 0x02;

/** A few usages used directly. */
namespace hid_usage {
static const uint8_t kEnter = 0x28;
static const uint8_t kTab = 0x2B;
}  // namespace hid_usage

/**
 * Accumulates key presses and sends them in one IKeyboardOut::typeKeys()
 * call. Capacity is fixed (kCapacity keys); appends beyond it fail and set
 * a sticky overflow flag.
 */
class KeyboardTyper {
public:
    static const size_t kCapacity = 128;

    KeyboardTyper() : count_(0), overflow_(false), numericKeypad_(false) {}

    /** Type digits on the numeric keypad instead of the top row. */
    void setNumericKeypad(bool on) { numericKeypad_ = on; }

    /**
     * Map one printable US-ASCII character, '\t' or '\n' to a key press
     * (US layout). @return false for unmappable characters.
     */
    static bool charToKey(char c, uint8_t& modifier, uint8_t& usage);

    /** Append one character. @return false when unmappable or full. */
    bool appendChar(char c);
    /** Append a NUL-terminated or @p len-long string. */
    bool appendString(const char* s, size_t len);
    /** Append a YubiKey scan code (usage | 0x80 for Shift). */
    bool appendScanCode(uint8_t code);
    /** Append a raw (modifier, usage) pair. */
    bool appendKey(uint8_t modifier, uint8_t usage);

    size_t size() const { return count_; }
    bool overflow() const { return overflow_; }
    const uint8_t* modifiers() const { return modifiers_; }
    const uint8_t* usages() const { return usages_; }
    void clear() {
        count_ = 0;
        overflow_ = false;
    }

    /** Send the accumulated keys. @return false on overflow or USB failure. */
    bool flush(IKeyboardOut& kb);

private:
    uint8_t modifiers_[kCapacity];
    uint8_t usages_[kCapacity];
    size_t count_;
    bool overflow_;
    bool numericKeypad_;
};

}  // namespace otp
}  // namespace ahsm
