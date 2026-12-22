// SPDX-License-Identifier: MIT
#include "keyboard.h"

namespace ahsm {
namespace otp {

const size_t KeyboardTyper::kCapacity;

namespace {
struct Punct {
    char c;
    uint8_t usage;
    bool shift;
};
const Punct kPunct[] = {
    {' ', 0x2C, false}, {'-', 0x2D, false}, {'_', 0x2D, true},  {'=', 0x2E, false}, {'+', 0x2E, true},
    {'[', 0x2F, false}, {'{', 0x2F, true},  {']', 0x30, false}, {'}', 0x30, true},  {'\\', 0x31, false},
    {'|', 0x31, true},  {';', 0x33, false}, {':', 0x33, true},  {'\'', 0x34, false}, {'"', 0x34, true},
    {'`', 0x35, false}, {'~', 0x35, true},  {',', 0x36, false}, {'<', 0x36, true},  {'.', 0x37, false},
    {'>', 0x37, true},  {'/', 0x38, false}, {'?', 0x38, true},  {'!', 0x1E, true},  {'@', 0x1F, true},
    {'#', 0x20, true},  {'$', 0x21, true},  {'%', 0x22, true},  {'^', 0x23, true},  {'&', 0x24, true},
    {'*', 0x25, true},  {'(', 0x26, true},  {')', 0x27, true},  {'\t', 0x2B, false}, {'\n', 0x28, false},
};
}  // namespace

bool KeyboardTyper::charToKey(char c, uint8_t& modifier, uint8_t& usage) {
    modifier = 0;
    if (c >= 'a' && c <= 'z') {
        usage = static_cast<uint8_t>(0x04 + (c - 'a'));
        return true;
    }
    if (c >= 'A' && c <= 'Z') {
        modifier = kModLeftShift;
        usage = static_cast<uint8_t>(0x04 + (c - 'A'));
        return true;
    }
    if (c >= '1' && c <= '9') {
        usage = static_cast<uint8_t>(0x1E + (c - '1'));
        return true;
    }
    if (c == '0') {
        usage = 0x27;
        return true;
    }
    for (size_t i = 0; i < sizeof kPunct / sizeof kPunct[0]; ++i) {
        if (kPunct[i].c == c) {
            usage = kPunct[i].usage;
            modifier = kPunct[i].shift ? kModLeftShift : 0;
            return true;
        }
    }
    return false;
}

bool KeyboardTyper::appendKey(uint8_t modifier, uint8_t usage) {
    if (count_ >= kCapacity) {
        overflow_ = true;
        return false;
    }
    modifiers_[count_] = modifier;
    usages_[count_] = usage;
    ++count_;
    return true;
}

bool KeyboardTyper::appendChar(char c) {
    if (numericKeypad_ && c >= '0' && c <= '9') {
        return appendKey(0, c == '0' ? static_cast<uint8_t>(0x62) : static_cast<uint8_t>(0x59 + (c - '1')));
    }
    uint8_t mod, usage;
    if (!charToKey(c, mod, usage)) return false;
    return appendKey(mod, usage);
}

bool KeyboardTyper::appendString(const char* s, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        if (!appendChar(s[i])) return false;
    }
    return true;
}

bool KeyboardTyper::appendScanCode(uint8_t code) {
    return appendKey((code & 0x80) != 0 ? kModLeftShift : 0, static_cast<uint8_t>(code & 0x7F));
}

bool KeyboardTyper::flush(IKeyboardOut& kb) {
    if (overflow_) return false;
    if (count_ == 0) return true;
    bool ok = kb.typeKeys(modifiers_, usages_, count_);
    count_ = 0;
    return ok;
}

}  // namespace otp
}  // namespace ahsm
