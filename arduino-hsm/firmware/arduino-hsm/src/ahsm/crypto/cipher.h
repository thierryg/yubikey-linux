// SPDX-License-Identifier: MIT
/**
 * @file cipher.h
 * @brief Portable AES (FIPS 197) and triple DES (SP 800-67), ECB and CBC.
 *
 * Used for: CTAP2 PIN/UV auth protocols (AES-256-CBC), PIV management key
 * authentication (3DES, AES-128/192/256), Yubico OTP (AES-128 ECB) and
 * OpenPGP PSO:DECIPHER with AES (optional). Table-free byte-oriented code:
 * slower than T-tables but without data-dependent table lookups indexed by
 * the key schedule (the S-box lookup remains; see docs/security.md).
 */
#pragma once

#include "../common/bytes.h"
#include "../common/status.h"

namespace ahsm {

/** AES with a 128, 192 or 256-bit key. Wipes the key schedule. */
class Aes {
public:
    static const size_t kBlockSize = 16;
    Aes();
    ~Aes();
    /** @return InvalidArgument unless key is 16, 24 or 32 bytes. */
    Status setKey(ByteView key);
    void encryptBlock(const uint8_t in[16], uint8_t out[16]) const;
    void decryptBlock(const uint8_t in[16], uint8_t out[16]) const;

private:
    uint8_t rk_[240];
    int rounds_;
};

/** Triple DES (EDE, 24-byte key; 16-byte keys use K1 as K3). */
class TripleDes {
public:
    static const size_t kBlockSize = 8;
    TripleDes();
    ~TripleDes();
    /** @return InvalidArgument unless key is 16 or 24 bytes. */
    Status setKey(ByteView key);
    void encryptBlock(const uint8_t in[8], uint8_t out[8]) const;
    void decryptBlock(const uint8_t in[8], uint8_t out[8]) const;

private:
    uint32_t sk_[3][32];
};

/** Block cipher selected at run time (for PIV management keys). */
enum class CipherAlg : uint8_t { TripleDes, Aes128, Aes192, Aes256 };

/** Key length (24, 16, 24, 32) and block length (8 or 16) of @p a. */
size_t cipherKeySize(CipherAlg a);
size_t cipherBlockSize(CipherAlg a);

/**
 * Encrypt or decrypt whole blocks in ECB mode. @p len must be a multiple
 * of the block size; in and out may alias.
 */
Status ecb(CipherAlg a, ByteView key, bool encrypt, const uint8_t* in, uint8_t* out, size_t len);

/** CBC mode without padding; @p iv has the block size. in/out may alias. */
Status cbc(CipherAlg a, ByteView key, bool encrypt, const uint8_t* iv, const uint8_t* in, uint8_t* out, size_t len);

}  // namespace ahsm
