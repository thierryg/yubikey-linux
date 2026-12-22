// SPDX-License-Identifier: MIT
/**
 * @file hash.cpp
 * @brief Portable SHA-1 / SHA-256 / SHA-384 / SHA-512 (FIPS 180-4).
 *
 * Straightforward compression functions following FIPS 180-4 sections
 * 6.1 (SHA-1), 6.2 (SHA-256), 6.4 (SHA-512) and 6.5 (SHA-384). The message
 * length counter is 64 bits; inputs longer than 2^61 bytes are not
 * supported (far beyond anything the device processes).
 */
#include "hash.h"

#include "../common/secure.h"

namespace ahsm {

namespace {

inline uint32_t rotl32(uint32_t x, unsigned n) { return (x << n) | (x >> (32 - n)); }
inline uint32_t rotr32(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }
inline uint64_t rotr64(uint64_t x, unsigned n) { return (x >> n) | (x << (64 - n)); }

inline uint64_t loadBe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

const uint32_t kSha256K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

const uint64_t kSha512K[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};

/**
 * Shared Merkle-Damgard buffering: feed @p data into @p buf (block size
 * @p bs), calling @p block for every full block.
 */
template <typename F>
void mdUpdate(uint8_t* buf, size_t bs, size_t& used, uint64_t& total, ByteView data, F block) {
    if (data.empty()) return;
    const uint8_t* p = data.data();
    size_t n = data.size();
    total += n;
    if (used != 0) {
        size_t take = bs - used;
        if (take > n) take = n;
        memcpy(buf + used, p, take);
        used += take;
        p += take;
        n -= take;
        if (used == bs) {
            block(buf);
            used = 0;
        }
    }
    while (n >= bs) {
        block(p);
        p += bs;
        n -= bs;
    }
    if (n != 0) {
        memcpy(buf, p, n);
        used = n;
    }
}

/** Append 0x80, zeros and the big-endian bit length (@p lenBytes wide). */
template <typename F>
void mdPad(uint8_t* buf, size_t bs, size_t used, uint64_t total, size_t lenBytes, F block) {
    buf[used++] = 0x80;
    if (used > bs - lenBytes) {
        memset(buf + used, 0, bs - used);
        block(buf);
        used = 0;
    }
    memset(buf + used, 0, bs - used);
    // Bit length fits in 64 bits; the upper part of a 128-bit field is 0.
    storeBe64(buf + bs - 8, total << 3);
    block(buf);
}

}  // namespace

size_t hashSize(HashAlg a) {
    switch (a) {
        case HashAlg::Sha1: return 20;
        case HashAlg::Sha256: return 32;
        case HashAlg::Sha384: return 48;
        case HashAlg::Sha512: return 64;
    }
    return 0;
}

size_t hashBlockSize(HashAlg a) {
    return (a == HashAlg::Sha384 || a == HashAlg::Sha512) ? 128 : 64;
}

// ---- SHA-1 ------------------------------------------------------------------

Sha1::Sha1() { reset(); }
Sha1::~Sha1() {
    secureZero(h_, sizeof h_);
    secureZero(buf_, sizeof buf_);
}

void Sha1::reset() {
    h_[0] = 0x67452301;
    h_[1] = 0xEFCDAB89;
    h_[2] = 0x98BADCFE;
    h_[3] = 0x10325476;
    h_[4] = 0xC3D2E1F0;
    total_ = 0;
    used_ = 0;
}

void Sha1::block(const uint8_t* p) {
    uint32_t w[80];
    for (int i = 0; i < 16; ++i) w[i] = loadBe32(p + 4 * i);
    for (int i = 16; i < 80; ++i) w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3], e = h_[4];
    for (int i = 0; i < 80; ++i) {
        uint32_t f, k;
        if (i < 20) {
            f = (b & c) | (~b & d);
            k = 0x5A827999;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDC;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6;
        }
        uint32_t t = rotl32(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = rotl32(b, 30);
        b = a;
        a = t;
    }
    h_[0] += a;
    h_[1] += b;
    h_[2] += c;
    h_[3] += d;
    h_[4] += e;
    secureZero(w, sizeof w);
}

void Sha1::update(ByteView data) {
    mdUpdate(buf_, kBlockSize, used_, total_, data, [this](const uint8_t* p) { block(p); });
}

void Sha1::finish(uint8_t out[kDigestSize]) {
    mdPad(buf_, kBlockSize, used_, total_, 8, [this](const uint8_t* p) { block(p); });
    for (int i = 0; i < 5; ++i) storeBe32(out + 4 * i, h_[i]);
    reset();
}

void Sha1::hash(ByteView data, uint8_t out[kDigestSize]) {
    Sha1 h;
    h.update(data);
    h.finish(out);
}

// ---- SHA-256 ----------------------------------------------------------------

Sha256::Sha256() { reset(); }
Sha256::~Sha256() {
    secureZero(h_, sizeof h_);
    secureZero(buf_, sizeof buf_);
}

void Sha256::reset() {
    static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    memcpy(h_, iv, sizeof h_);
    total_ = 0;
    used_ = 0;
}

void Sha256::block(const uint8_t* p) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) w[i] = loadBe32(p + 4 * i);
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3], e = h_[4], f = h_[5], g = h_[6], h = h_[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + kSha256K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    h_[0] += a;
    h_[1] += b;
    h_[2] += c;
    h_[3] += d;
    h_[4] += e;
    h_[5] += f;
    h_[6] += g;
    h_[7] += h;
    secureZero(w, sizeof w);
}

void Sha256::update(ByteView data) {
    mdUpdate(buf_, kBlockSize, used_, total_, data, [this](const uint8_t* p) { block(p); });
}

void Sha256::finish(uint8_t out[kDigestSize]) {
    mdPad(buf_, kBlockSize, used_, total_, 8, [this](const uint8_t* p) { block(p); });
    for (int i = 0; i < 8; ++i) storeBe32(out + 4 * i, h_[i]);
    reset();
}

void Sha256::hash(ByteView data, uint8_t out[kDigestSize]) {
    Sha256 h;
    h.update(data);
    h.finish(out);
}

// ---- SHA-512 / SHA-384 ------------------------------------------------------

Sha512::Sha512(bool sha384) : sha384_(sha384) { reset(); }
Sha512::~Sha512() {
    secureZero(h_, sizeof h_);
    secureZero(buf_, sizeof buf_);
}

void Sha512::reset() {
    static const uint64_t iv512[8] = {0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL,
                                      0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
                                      0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL};
    static const uint64_t iv384[8] = {0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL, 0x9159015a3070dd17ULL,
                                      0x152fecd8f70e5939ULL, 0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL,
                                      0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL};
    memcpy(h_, sha384_ ? iv384 : iv512, sizeof h_);
    total_ = 0;
    used_ = 0;
}

void Sha512::block(const uint8_t* p) {
    uint64_t w[80];
    for (int i = 0; i < 16; ++i) w[i] = loadBe64(p + 8 * i);
    for (int i = 16; i < 80; ++i) {
        uint64_t s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        uint64_t s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint64_t a = h_[0], b = h_[1], c = h_[2], d = h_[3], e = h_[4], f = h_[5], g = h_[6], h = h_[7];
    for (int i = 0; i < 80; ++i) {
        uint64_t S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
        uint64_t ch = (e & f) ^ (~e & g);
        uint64_t t1 = h + S1 + ch + kSha512K[i] + w[i];
        uint64_t S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = S0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    h_[0] += a;
    h_[1] += b;
    h_[2] += c;
    h_[3] += d;
    h_[4] += e;
    h_[5] += f;
    h_[6] += g;
    h_[7] += h;
    secureZero(w, sizeof w);
}

void Sha512::update(ByteView data) {
    mdUpdate(buf_, kBlockSize, used_, total_, data, [this](const uint8_t* p) { block(p); });
}

void Sha512::finish(uint8_t* out) {
    mdPad(buf_, kBlockSize, used_, total_, 16, [this](const uint8_t* p) { block(p); });
    uint8_t full[64];
    for (int i = 0; i < 8; ++i) storeBe64(full + 8 * i, h_[i]);
    memcpy(out, full, sha384_ ? 48 : 64);
    secureZero(full, sizeof full);
    reset();
}

void Sha512::hash(ByteView data, uint8_t out[kDigestSize]) {
    Sha512 h(false);
    h.update(data);
    h.finish(out);
}

void Sha512::hash384(ByteView data, uint8_t out[48]) {
    Sha512 h(true);
    h.update(data);
    h.finish(out);
}

// ---- Runtime selection --------------------------------------------------------

void hashOnce(HashAlg a, ByteView data, uint8_t* out) {
    Hasher h(a);
    h.update(data);
    h.finish(out);
}

Hasher::Hasher(HashAlg a) : alg_(a), sha1_(), sha256_(), sha512_(a == HashAlg::Sha384) {}

void Hasher::update(ByteView data) {
    switch (alg_) {
        case HashAlg::Sha1: sha1_.update(data); break;
        case HashAlg::Sha256: sha256_.update(data); break;
        case HashAlg::Sha384:
        case HashAlg::Sha512: sha512_.update(data); break;
    }
}

void Hasher::finish(uint8_t* out) {
    switch (alg_) {
        case HashAlg::Sha1: sha1_.finish(out); break;
        case HashAlg::Sha256: sha256_.finish(out); break;
        case HashAlg::Sha384:
        case HashAlg::Sha512: sha512_.finish(out); break;
    }
}

}  // namespace ahsm
