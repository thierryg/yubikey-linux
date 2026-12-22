// SPDX-License-Identifier: MIT
/**
 * @file secure.h
 * @brief Helpers for handling secret material.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "bytes.h"

namespace ahsm {

/** Overwrite @p n bytes with zeros in a way the optimizer cannot elide. */
void secureZero(void* p, size_t n);

/** Constant-time comparison of two equal-length buffers. */
bool ctEqual(const uint8_t* a, const uint8_t* b, size_t n);

/** Constant-time comparison; different lengths compare unequal. */
inline bool ctEqual(ByteView a, ByteView b) {
    return a.size() == b.size() && ctEqual(a.data(), b.data(), a.size());
}

/**
 * RAII guard that wipes a buffer when it leaves scope.
 *
 * @code
 *   uint8_t key[32];
 *   Wipe wipe(key, sizeof key);
 * @endcode
 */
class Wipe {
public:
    Wipe(void* p, size_t n) : p_(p), n_(n) {}
    ~Wipe() { secureZero(p_, n_); }
    Wipe(const Wipe&) = delete;
    Wipe& operator=(const Wipe&) = delete;

private:
    void* p_;
    size_t n_;
};

/** Fixed buffer that is wiped on destruction; use for keys and PINs. */
template <size_t N>
class SecretBuffer : public FixedBuffer<N> {
public:
    SecretBuffer() = default;
    SecretBuffer(const SecretBuffer&) = delete;
    SecretBuffer& operator=(const SecretBuffer&) = delete;
    ~SecretBuffer() { secureZero(this->data(), N); }
    void wipe() {
        secureZero(this->data(), N);
        this->clear();
    }
};

}  // namespace ahsm
