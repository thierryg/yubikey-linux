// SPDX-License-Identifier: MIT
#include "otp_defs.h"

namespace ahsm {
namespace otp {

const char kModhexAlphabet[17] = "cbdefghijklnrtuv";

uint16_t crc16(ByteView data) {
    uint16_t crc = 0xFFFF;
    for (size_t i = 0; i < data.size(); ++i) {
        crc = static_cast<uint16_t>(crc ^ data[i]);
        for (int b = 0; b < 8; ++b) {
            bool lsb = (crc & 1) != 0;
            crc = static_cast<uint16_t>(crc >> 1);
            if (lsb) crc = static_cast<uint16_t>(crc ^ 0x8408);
        }
    }
    return crc;
}

bool modhexEncode(ByteView data, char* out, size_t cap) {
    if (cap < 2 * data.size()) return false;
    for (size_t i = 0; i < data.size(); ++i) {
        out[2 * i] = kModhexAlphabet[data[i] >> 4];
        out[2 * i + 1] = kModhexAlphabet[data[i] & 0x0F];
    }
    return true;
}

namespace {
int modhexValue(char c) {
    for (int i = 0; i < 16; ++i) {
        if (kModhexAlphabet[i] == c) return i;
    }
    return -1;
}
}  // namespace

bool modhexDecode(const char* s, size_t len, uint8_t* out, size_t cap) {
    if ((len & 1) != 0 || cap < len / 2) return false;
    for (size_t i = 0; i < len; i += 2) {
        int hi = modhexValue(s[i]);
        int lo = modhexValue(s[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i / 2] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

}  // namespace otp
}  // namespace ahsm
