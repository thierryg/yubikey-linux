// SPDX-License-Identifier: MIT
/**
 * @file hmac.cpp
 * @brief HMAC (RFC 2104 / FIPS 198-1) and HKDF-SHA256 (RFC 5869).
 */
#include "hmac.h"

#include "../common/secure.h"

namespace ahsm {

Hmac::Hmac(HashAlg alg, ByteView key) : alg_(alg), inner_(alg), opad_() {
    const size_t bs = hashBlockSize(alg);
    uint8_t k[128];
    memset(k, 0, sizeof k);
    if (key.size() > bs) {
        // Keys longer than the block are hashed first (RFC 2104 section 2).
        hashOnce(alg, key, k);
    } else if (!key.empty()) {
        memcpy(k, key.data(), key.size());
    }
    uint8_t ipad[128];
    for (size_t i = 0; i < bs; ++i) {
        ipad[i] = static_cast<uint8_t>(k[i] ^ 0x36);
        opad_[i] = static_cast<uint8_t>(k[i] ^ 0x5c);
    }
    inner_.update(ByteView(ipad, bs));
    secureZero(ipad, sizeof ipad);
    secureZero(k, sizeof k);
}

Hmac::~Hmac() { secureZero(opad_, sizeof opad_); }

void Hmac::update(ByteView data) { inner_.update(data); }

void Hmac::finish(uint8_t* out) {
    uint8_t ih[64];
    const size_t hs = hashSize(alg_);
    inner_.finish(ih);
    Hasher outer(alg_);
    outer.update(ByteView(opad_, hashBlockSize(alg_)));
    outer.update(ByteView(ih, hs));
    outer.finish(out);
    secureZero(ih, sizeof ih);
}

void hmac(HashAlg alg, ByteView key, ByteView data, uint8_t* out) {
    Hmac h(alg, key);
    h.update(data);
    h.finish(out);
}

Status hkdfSha256(ByteView salt, ByteView ikm, ByteView info, uint8_t* out, size_t outLen) {
    if (outLen > 255 * 32) {
        return Status::InvalidArgument;
    }
    // Extract: PRK = HMAC(salt, IKM); an absent salt is HashLen zeros.
    static const uint8_t kZeroSalt[32] = {0};
    uint8_t prk[32];
    hmac(HashAlg::Sha256, salt.empty() ? ByteView(kZeroSalt) : salt, ikm, prk);
    // Expand: T(i) = HMAC(PRK, T(i-1) || info || i).
    uint8_t t[32];
    size_t tLen = 0;
    size_t done = 0;
    for (uint8_t i = 1; done < outLen; ++i) {
        Hmac h(HashAlg::Sha256, ByteView(prk, sizeof prk));
        h.update(ByteView(t, tLen));
        h.update(info);
        h.update(ByteView(&i, 1));
        h.finish(t);
        tLen = sizeof t;
        size_t take = outLen - done < sizeof t ? outLen - done : sizeof t;
        memcpy(out + done, t, take);
        done += take;
    }
    secureZero(prk, sizeof prk);
    secureZero(t, sizeof t);
    return Status::Ok;
}

}  // namespace ahsm
