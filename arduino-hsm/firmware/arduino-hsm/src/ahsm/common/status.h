// SPDX-License-Identifier: MIT
/**
 * @file status.h
 * @brief Error model shared by every layer of the firmware.
 *
 * The firmware is built without C++ exceptions (embedded toolchains disable
 * them), so every fallible operation returns a Status. Transport layers map
 * a Status to their own wire codes (CTAP2 status bytes, ISO 7816 status
 * words, CCID slot errors).
 */
#pragma once

#include <stdint.h>

namespace ahsm {

/** Result of a fallible operation. Ok is the only success value. */
enum class Status : uint8_t {
    Ok = 0,
    InvalidArgument,   ///< Malformed or out-of-range input.
    BufferTooSmall,    ///< Caller-provided output buffer is too short.
    NotFound,          ///< Object, key or record does not exist.
    AlreadyExists,     ///< Object, key or record exists already.
    NoSpace,           ///< Persistent storage or secure element is full.
    CryptoError,       ///< Cryptographic primitive failed.
    IoError,           ///< Communication with a peripheral failed.
    NotSupported,      ///< Algorithm or feature not available on this device.
    AuthFailed,        ///< Wrong PIN, wrong MAC, wrong key.
    Blocked,           ///< Retry counter exhausted.
    Timeout,           ///< User presence or peripheral timed out.
    Denied,            ///< Policy refused the operation.
    Cancelled,         ///< Host cancelled the operation.
    InvalidState,      ///< Operation not valid in the current state.
    Corrupted,         ///< Stored data failed an integrity check.
};

/** @return a stable, human readable name for @p s (never null). */
const char* toString(Status s);

/** @return true when @p s is Status::Ok. */
inline bool ok(Status s) { return s == Status::Ok; }

}  // namespace ahsm

/** Propagate a non-Ok Status to the caller. */
#define AHSM_TRY(expr)                                   \
    do {                                                 \
        ::ahsm::Status ahsm_try_status_ = (expr);        \
        if (ahsm_try_status_ != ::ahsm::Status::Ok) {    \
            return ahsm_try_status_;                     \
        }                                                \
    } while (0)
