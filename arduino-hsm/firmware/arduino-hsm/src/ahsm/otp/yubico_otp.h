// SPDX-License-Identifier: MIT
/**
 * @file yubico_otp.h
 * @brief Yubico OTP token construction (AES-128, modhex).
 *
 * The 16-byte plaintext token (https://developers.yubico.com/OTP/OTPs_Explained.html,
 * yubico-c test-vectors.txt):
 *
 * | Offset | Size | Field                                        |
 * |--------|------|----------------------------------------------|
 * | 0      | 6    | uid: private id                              |
 * | 6      | 2    | useCtr, little-endian (1..0x7FFF)            |
 * | 8      | 3    | tstp: 8 Hz timestamp, little-endian          |
 * | 11     | 1    | sessionCtr                                   |
 * | 12     | 2    | rnd, little-endian                           |
 * | 14     | 2    | ~CRC-16 of bytes 0..13, little-endian        |
 *
 * The token is encrypted with AES-128-ECB under the slot key and typed as
 * modhex(public id) || modhex(ciphertext).
 */
#pragma once

#include "../common/status.h"
#include "otp_defs.h"

namespace ahsm {
namespace otp {

struct OtpTokenFields {
    uint8_t uid[kUidSize] = {0};
    uint16_t useCtr = 0;
    uint32_t timestamp = 0;  ///< 24 bits used.
    uint8_t sessionCtr = 0;
    uint16_t random = 0;
};

/** Build the 16-byte plaintext token, CRC included. */
void buildToken(const OtpTokenFields& f, uint8_t out[16]);

/** Build and encrypt a token with the 16-byte AES @p key. */
Status encryptToken(const OtpTokenFields& f, const uint8_t key[kKeySize], uint8_t out[16]);

/**
 * Format a complete OTP string: modhex(publicId) || modhex(cipher).
 * @param out receives 2 * (publicIdLen + 16) characters plus a NUL.
 * @return BufferTooSmall when @p cap is too small.
 */
Status formatOtp(ByteView publicId, const uint8_t cipher[16], char* out, size_t cap);

}  // namespace otp
}  // namespace ahsm
