// SPDX-License-Identifier: MIT
/**
 * @file asn1.cpp
 * @brief ECDSA DER <-> raw conversion, DigestInfo prefixes, PKCS#1 v1.5.
 *
 * DER ECDSA signatures follow SEC 1 v2 section C.8 / RFC 3279 section 2.2.3:
 * SEQUENCE { r INTEGER, s INTEGER } with minimal two's-complement integers.
 */
#include "asn1.h"

#include "../common/secure.h"

namespace ahsm {

namespace {

/** Write one positive INTEGER from an unsigned big-endian magnitude. */
bool writeDerUint(ByteWriter& w, ByteView v) {
    size_t i = 0;
    while (i + 1 < v.size() && v[i] == 0) ++i;  // Minimal: strip leading zeros.
    ByteView m = v.sub(i);
    bool pad = m.empty() || (m[0] & 0x80) != 0;  // Keep the value positive.
    size_t len = m.size() + (pad ? 1 : 0);
    if (m.empty()) len = 1;
    w.u8(0x02);
    if (len >= 0x80) w.u8(0x81);
    w.u8(static_cast<uint8_t>(len));
    if (m.empty()) return w.u8(0x00);
    if (pad) w.u8(0x00);
    return w.bytes(m);
}

/** Read a DER length (short form or 0x81 / 0x82). */
bool readDerLength(ByteReader& r, size_t& len) {
    uint8_t b = r.u8();
    if (b < 0x80) {
        len = b;
    } else if (b == 0x81) {
        len = r.u8();
        if (len < 0x80) return false;  // Non-minimal.
    } else if (b == 0x82) {
        len = r.u16();
        if (len < 0x100) return false;
    } else {
        return false;
    }
    return r.ok();
}

/** Read a positive INTEGER into @p out of exactly @p n bytes, left-padded. */
bool readDerUint(ByteReader& r, size_t n, uint8_t* out) {
    if (r.u8() != 0x02) return false;
    size_t len = 0;
    if (!readDerLength(r, len) || len == 0) return false;
    ByteView v = r.bytes(len);
    if (!r.ok()) return false;
    if (v[0] & 0x80) return false;  // Negative.
    // A leading zero is only allowed in front of a byte with the top bit set.
    if (v.size() > 1 && v[0] == 0 && (v[1] & 0x80) == 0) return false;
    size_t i = 0;
    while (i < v.size() && v[i] == 0) ++i;
    ByteView m = v.sub(i);
    if (m.size() > n) return false;
    memset(out, 0, n - m.size());
    if (!m.empty()) memcpy(out + (n - m.size()), m.data(), m.size());
    return true;
}

const uint8_t kPrefixSha1[] = {0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e,
                               0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14};
const uint8_t kPrefixSha256[] = {0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                                 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20};
const uint8_t kPrefixSha384[] = {0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                                 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30};
const uint8_t kPrefixSha512[] = {0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                                 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40};

/** 0xFF when a == b, else 0x00, without branches. */
inline uint8_t ctEqMask(uint8_t a, uint8_t b) {
    uint32_t x = static_cast<uint32_t>(a ^ b);
    return static_cast<uint8_t>(((x - 1u) >> 8) & 0xFFu);
}

/** All-ones when @p x is non-zero, else 0. */
inline uint32_t ctNonZeroMask(uint32_t x) { return static_cast<uint32_t>(0u - ((x | (0u - x)) >> 31)); }

}  // namespace

Status ecdsaRawToDer(ByteView raw, uint8_t* der, size_t& derLen) {
    if (raw.empty() || (raw.size() & 1) != 0 || raw.size() > 2 * 66) {
        return Status::InvalidArgument;
    }
    const size_t n = raw.size() / 2;
    // Encode the two integers first into a scratch buffer to learn the length.
    uint8_t body[2 * (2 + 1 + 66) + 2];
    ByteWriter b(body, sizeof body);
    writeDerUint(b, raw.sub(0, n));
    writeDerUint(b, raw.sub(n, n));
    if (!b.ok()) {
        return Status::InvalidArgument;
    }
    ByteWriter w(der, derLen);
    w.u8(0x30);
    if (b.size() >= 0x80) w.u8(0x81);
    w.u8(static_cast<uint8_t>(b.size()));
    w.bytes(b.view());
    if (!w.ok()) {
        return Status::BufferTooSmall;
    }
    derLen = w.size();
    return Status::Ok;
}

Status ecdsaDerToRaw(ByteView der, size_t n, uint8_t* raw) {
    if (n == 0 || n > 66) {
        return Status::InvalidArgument;
    }
    ByteReader r(der);
    if (r.u8() != 0x30) return Status::InvalidArgument;
    size_t len = 0;
    if (!readDerLength(r, len) || len != r.remaining()) return Status::InvalidArgument;
    if (!readDerUint(r, n, raw) || !readDerUint(r, n, raw + n) || !r.atEnd()) {
        return Status::InvalidArgument;
    }
    return Status::Ok;
}

ByteView digestInfoPrefix(HashAlg a) {
    switch (a) {
        case HashAlg::Sha1: return ByteView(kPrefixSha1);
        case HashAlg::Sha256: return ByteView(kPrefixSha256);
        case HashAlg::Sha384: return ByteView(kPrefixSha384);
        case HashAlg::Sha512: return ByteView(kPrefixSha512);
    }
    return ByteView();
}

Status pkcs1Type1Pad(ByteView payload, uint8_t* out, size_t modulusLen) {
    // RFC 8017 section 9.2: at least 8 bytes of FF padding.
    if (out == nullptr || modulusLen < payload.size() + 11) {
        return Status::InvalidArgument;
    }
    const size_t ps = modulusLen - payload.size() - 3;
    out[0] = 0x00;
    out[1] = 0x01;
    memset(out + 2, 0xFF, ps);
    out[2 + ps] = 0x00;
    if (!payload.empty()) memmove(out + 3 + ps, payload.data(), payload.size());
    return Status::Ok;
}

Status pkcs1Type2Unpad(ByteView block, ByteView& msg) {
    msg = ByteView();
    const size_t n = block.size();
    if (n < 11 || n > 0xFFFF) {
        return Status::InvalidArgument;
    }
    // Scan every byte regardless of where the separator is (RFC 8017
    // section 7.2.2 note: do not leak which check failed).
    uint32_t good = ctEqMask(block[0], 0x00) & ctEqMask(block[1], 0x02);
    uint32_t found = 0;   // 0xFF once the separator has been seen.
    uint32_t sepIdx = 0;  // Index of the first zero after the header.
    for (size_t i = 2; i < n; ++i) {
        uint32_t isZero = ctEqMask(block[i], 0x00);
        uint32_t first = isZero & ~found & 0xFFu;
        sepIdx |= static_cast<uint32_t>(i) & (0u - (first & 1u));
        found |= isZero;
    }
    good &= found;
    // At least eight padding bytes: separator index >= 10.
    good &= ~ctNonZeroMask((sepIdx - 10u) & 0x80000000u) & 0xFFu;
    if ((good & 0xFFu) != 0xFFu) {
        return Status::InvalidArgument;
    }
    msg = block.sub(sepIdx + 1);
    return Status::Ok;
}

}  // namespace ahsm
