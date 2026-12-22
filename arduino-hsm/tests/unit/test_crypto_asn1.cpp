// SPDX-License-Identifier: MIT
/**
 * @file test_crypto_asn1.cpp
 * @brief ECDSA DER/raw conversion, DigestInfo prefixes, PKCS#1 v1.5.
 */
#include <gtest/gtest.h>

#include "ahsm/crypto/asn1.h"
#include "fakes.h"

using namespace ahsm;
using ahsm::test::hex;
using ahsm::test::toHex;
using ahsm::test::view;

namespace {

std::string toDer(const std::vector<uint8_t>& raw) {
    uint8_t der[160];
    size_t len = sizeof der;
    if (ecdsaRawToDer(view(raw), der, len) != Status::Ok) return "error";
    return toHex(der, len);
}

}  // namespace

TEST(Asn1, RawToDerMinimalIntegers) {
    // r with top bit set gets a 00 prefix; s with leading zeros is stripped.
    std::vector<uint8_t> raw(64, 0);
    raw[0] = 0x80;
    raw[31] = 0x01;
    raw[62] = 0x7f;
    raw[63] = 0xff;
    EXPECT_EQ(toDer(raw), "3027022100" + toHex(raw.data(), 32) + "02027fff");
}

TEST(Asn1, RawToDerZeroValues) {
    std::vector<uint8_t> raw(64, 0);
    EXPECT_EQ(toDer(raw), "3006020100020100");
}

TEST(Asn1, RawToDerP521UsesLongForm) {
    std::vector<uint8_t> raw(132, 0xff);
    raw[0] = 0x01;
    raw[66] = 0x01;
    // Each INTEGER: 02 42 (66 bytes, top bit clear) = 68 bytes, total 136.
    std::string der = toDer(raw);
    EXPECT_EQ(der.substr(0, 10), "3081880242");
    std::vector<uint8_t> back(132);
    std::vector<uint8_t> d = hex(der);
    ASSERT_EQ(ecdsaDerToRaw(view(d), 66, back.data()), Status::Ok);
    EXPECT_EQ(back, raw);
}

TEST(Asn1, RoundTripRandomish) {
    for (int seed = 0; seed < 200; ++seed) {
        std::vector<uint8_t> raw(64);
        for (size_t i = 0; i < raw.size(); ++i) raw[i] = static_cast<uint8_t>((seed * 131 + i * 17) ^ (i < 3 ? 0 : seed));
        if (seed % 3 == 0) raw[0] = raw[1] = 0;  // Leading zeros in r.
        if (seed % 5 == 0) raw[32] = 0x80;       // Top bit in s.
        std::vector<uint8_t> der = hex(toDer(raw));
        std::vector<uint8_t> back(64);
        ASSERT_EQ(ecdsaDerToRaw(view(der), 32, back.data()), Status::Ok);
        ASSERT_EQ(back, raw);
    }
}

TEST(Asn1, RawToDerErrors) {
    uint8_t der[8];
    size_t len = sizeof der;
    std::vector<uint8_t> raw(64, 0x11);
    EXPECT_EQ(ecdsaRawToDer(view(raw), der, len), Status::BufferTooSmall);
    std::vector<uint8_t> odd(63, 1);
    len = sizeof der;
    EXPECT_EQ(ecdsaRawToDer(view(odd), der, len), Status::InvalidArgument);
    len = sizeof der;
    EXPECT_EQ(ecdsaRawToDer(ByteView(), der, len), Status::InvalidArgument);
}

TEST(Asn1, DerToRawRejectsMalformed) {
    uint8_t raw[64];
    const char* bad[] = {
        "",                                // Empty.
        "3106020101020101",                // Not a SEQUENCE.
        "3007020101020101",                // Length mismatch.
        "300602010102010100",              // Trailing data inside nothing.
        "3006020181020101",                // Negative r.
        "300702020001020101",              // Non-minimal r (00 01).
        "3006020101030101",                // s not an INTEGER.
        "3005020101020100",                // Truncated.
        "30060200020101",                  // Zero-length INTEGER (length wrong too).
        "3081060201010201 01",             // Non-minimal long-form length.
    };
    for (const char* b : bad) {
        std::vector<uint8_t> d = hex(b);
        EXPECT_EQ(ecdsaDerToRaw(view(d), 32, raw), Status::InvalidArgument) << b;
    }
    // Integer larger than the curve size.
    std::vector<uint8_t> big = hex("3026022101" + std::string(64, '1') + "020101");
    EXPECT_EQ(ecdsaDerToRaw(view(big), 32, raw), Status::InvalidArgument);
    // n out of range.
    std::vector<uint8_t> ok1 = hex("3006020101020101");
    EXPECT_EQ(ecdsaDerToRaw(view(ok1), 0, raw), Status::InvalidArgument);
    EXPECT_EQ(ecdsaDerToRaw(view(ok1), 32, raw), Status::Ok);
    EXPECT_EQ(raw[31], 1);
    EXPECT_EQ(raw[0], 0);
}

TEST(Asn1, DigestInfoPrefixes) {
    EXPECT_EQ(toHex(digestInfoPrefix(HashAlg::Sha1)), "3021300906052b0e03021a05000414");
    EXPECT_EQ(toHex(digestInfoPrefix(HashAlg::Sha256)), "3031300d060960864801650304020105000420");
    EXPECT_EQ(toHex(digestInfoPrefix(HashAlg::Sha384)), "3041300d060960864801650304020205000430");
    EXPECT_EQ(toHex(digestInfoPrefix(HashAlg::Sha512)), "3051300d060960864801650304020305000440");
    // The outer SEQUENCE length covers the prefix remainder plus the hash.
    for (HashAlg a : {HashAlg::Sha1, HashAlg::Sha256, HashAlg::Sha384, HashAlg::Sha512}) {
        ByteView p = digestInfoPrefix(a);
        EXPECT_EQ(p[1] + 2u, p.size() + hashSize(a));
    }
}

TEST(Pkcs1, Type1Pad) {
    std::vector<uint8_t> payload = hex("aabbcc");
    std::vector<uint8_t> out(16);
    ASSERT_EQ(pkcs1Type1Pad(view(payload), out.data(), out.size()), Status::Ok);
    EXPECT_EQ(toHex(out), "0001ffffffffffffffffffff00aabbcc");
    std::vector<uint8_t> tooBig(6);
    EXPECT_EQ(pkcs1Type1Pad(view(tooBig), out.data(), out.size()), Status::InvalidArgument);
    std::vector<uint8_t> fits(5);
    EXPECT_EQ(pkcs1Type1Pad(view(fits), out.data(), out.size()), Status::Ok);
}

TEST(Pkcs1, Type2Unpad) {
    std::vector<uint8_t> block = hex("0002 0102030405060708 00 cafe");
    ByteView msg;
    ASSERT_EQ(pkcs1Type2Unpad(view(block), msg), Status::Ok);
    EXPECT_EQ(toHex(msg), "cafe");
    // Empty message is valid.
    std::vector<uint8_t> empty = hex("0002 0102030405060708 00");
    ASSERT_EQ(pkcs1Type2Unpad(view(empty), msg), Status::Ok);
    EXPECT_TRUE(msg.empty());
    // First zero wins (message may contain zeros).
    std::vector<uint8_t> zeros = hex("0002 0102030405060708 00 00 01");
    ASSERT_EQ(pkcs1Type2Unpad(view(zeros), msg), Status::Ok);
    EXPECT_EQ(toHex(msg), "0001");
}

TEST(Pkcs1, Type2UnpadRejects) {
    const char* bad[] = {
        "0102 0102030405060708 00 cafe",  // Leading byte not 00.
        "0001 0102030405060708 00 cafe",  // Block type 1.
        "0002 01020304050607 00 cafecafe",  // Only 7 bytes of padding.
        "0002 0102030405060708 0909 cafe",  // No separator.
        "0002 00 0102030405060708 cafe",   // Separator immediately.
        "0002 0102",                       // Too short.
    };
    for (const char* b : bad) {
        std::vector<uint8_t> d = hex(b);
        ByteView msg;
        EXPECT_EQ(pkcs1Type2Unpad(view(d), msg), Status::InvalidArgument) << b;
        EXPECT_TRUE(msg.empty());
    }
}
