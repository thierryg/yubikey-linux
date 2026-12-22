// SPDX-License-Identifier: MIT
/**
 * @file slot_config.h
 * @brief The 52-byte YubiKey slot configuration record (ykdef.h YK_CONFIG).
 *
 * Wire layout (yubikit yubiotp.py _build_config):
 *
 * | Offset | Size | Field                                         |
 * |--------|------|-----------------------------------------------|
 * | 0      | 16   | fixed: public id / token id / scan codes      |
 * | 16     | 6    | uid: private id, or HMAC key bytes 16..19     |
 * | 22     | 16   | key: AES-128 key or HMAC key bytes 0..15      |
 * | 38     | 6    | accCode: access code protecting the slot      |
 * | 44     | 1    | fixedSize: number of meaningful fixed bytes   |
 * | 45     | 1    | extFlags                                      |
 * | 46     | 1    | tktFlags                                      |
 * | 47     | 1    | cfgFlags                                      |
 * | 48     | 2    | RFU (zero)                                    |
 * | 50     | 2    | ~CRC-16 of bytes 0..49, little-endian         |
 */
#pragma once

#include "../common/status.h"
#include "otp_defs.h"

namespace ahsm {
namespace otp {

/** What a configured slot does. */
enum class SlotMode : uint8_t {
    YubicoOtp,      ///< AES-128 one-time password typed on touch.
    StaticPassword, ///< Scan codes typed on touch.
    StaticTicket,   ///< Legacy generated static password (not supported).
    OathHotp,       ///< RFC 4226 code typed on touch.
    ChalRespYubico, ///< Challenge-response, Yubico OTP mode (6-byte challenge).
    ChalRespHmac,   ///< Challenge-response, HMAC-SHA1 (64-byte challenge).
};

struct SlotConfig {
    uint8_t fixed[kFixedSize] = {0};
    uint8_t uid[kUidSize] = {0};
    uint8_t key[kKeySize] = {0};
    uint8_t accCode[kAccCodeSize] = {0};
    uint8_t fixedSize = 0;
    uint8_t extFlags = 0;
    uint8_t tktFlags = 0;
    uint8_t cfgFlags = 0;

    /**
     * Parse a 52-byte record and check its CRC.
     * @return InvalidArgument for a wrong size, a bad CRC or a fixedSize
     *         larger than 16.
     */
    static Status parse(ByteView raw, SlotConfig& out);

    /** Serialize to 52 bytes, computing the CRC. */
    void serialize(uint8_t out[kConfigSize]) const;

    /** Classify the configuration from its flags. */
    SlotMode mode() const;

    /** True for modes triggered by the button (not challenge-response). */
    bool touchTriggered() const;

    /** @return true when the access code is not all zero. */
    bool hasAccessCode() const;

    /** Wipe every field (keys included). */
    void wipe();
};

/** @return true when all @p n bytes are zero. */
bool allZero(const uint8_t* p, size_t n);

}  // namespace otp
}  // namespace ahsm
