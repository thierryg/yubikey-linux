// SPDX-License-Identifier: MIT
/**
 * @file hmac.h
 * @brief HMAC (RFC 2104) and HKDF (RFC 5869) over the portable hashes.
 */
#pragma once

#include "hash.h"

namespace ahsm {

/** Incremental HMAC with a runtime hash algorithm. Wipes its state. */
class Hmac {
public:
    Hmac(HashAlg alg, ByteView key);
    ~Hmac();
    void update(ByteView data);
    /** Writes hashSize(alg) bytes. */
    void finish(uint8_t* out);

private:
    HashAlg alg_;
    Hasher inner_;
    uint8_t opad_[128];
};

/** One-shot HMAC; @p out holds hashSize(alg) bytes. */
void hmac(HashAlg alg, ByteView key, ByteView data, uint8_t* out);

/** HMAC-SHA256 convenience. */
inline void hmacSha256(ByteView key, ByteView data, uint8_t out[32]) { hmac(HashAlg::Sha256, key, data, out); }

/**
 * HKDF-SHA256 (extract then expand). @p outLen at most 255 * 32.
 * @return InvalidArgument when outLen is too large.
 */
Status hkdfSha256(ByteView salt, ByteView ikm, ByteView info, uint8_t* out, size_t outLen);

}  // namespace ahsm
