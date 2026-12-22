// SPDX-License-Identifier: MIT
#include "yubico_otp.h"

#include <string.h>

#include "../common/secure.h"
#include "../crypto/cipher.h"

namespace ahsm {
namespace otp {

void buildToken(const OtpTokenFields& f, uint8_t out[16]) {
    memcpy(out, f.uid, kUidSize);
    out[6] = static_cast<uint8_t>(f.useCtr);
    out[7] = static_cast<uint8_t>(f.useCtr >> 8);
    out[8] = static_cast<uint8_t>(f.timestamp);
    out[9] = static_cast<uint8_t>(f.timestamp >> 8);
    out[10] = static_cast<uint8_t>(f.timestamp >> 16);
    out[11] = f.sessionCtr;
    out[12] = static_cast<uint8_t>(f.random);
    out[13] = static_cast<uint8_t>(f.random >> 8);
    uint16_t crc = static_cast<uint16_t>(~crc16(ByteView(out, 14)));
    out[14] = static_cast<uint8_t>(crc);
    out[15] = static_cast<uint8_t>(crc >> 8);
}

Status encryptToken(const OtpTokenFields& f, const uint8_t key[kKeySize], uint8_t out[16]) {
    uint8_t plain[16];
    Wipe wipe(plain, sizeof plain);
    buildToken(f, plain);
    Aes aes;
    AHSM_TRY(aes.setKey(ByteView(key, kKeySize)));
    aes.encryptBlock(plain, out);
    return Status::Ok;
}

Status formatOtp(ByteView publicId, const uint8_t cipher[16], char* out, size_t cap) {
    size_t need = 2 * (publicId.size() + 16) + 1;
    if (cap < need) return Status::BufferTooSmall;
    modhexEncode(publicId, out, cap);
    modhexEncode(ByteView(cipher, 16), out + 2 * publicId.size(), cap - 2 * publicId.size());
    out[need - 1] = '\0';
    return Status::Ok;
}

}  // namespace otp
}  // namespace ahsm
