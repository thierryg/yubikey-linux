// SPDX-License-Identifier: MIT
#include "secure.h"

namespace ahsm {

void secureZero(void* p, size_t n) {
    // Writing through a volatile pointer prevents dead-store elimination.
    volatile uint8_t* v = static_cast<volatile uint8_t*>(p);
    while (n--) {
        *v++ = 0;
    }
}

bool ctEqual(const uint8_t* a, const uint8_t* b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0;
}

}  // namespace ahsm
