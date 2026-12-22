// SPDX-License-Identifier: MIT
/**
 * @file test_crypto_hmac.cpp
 * @brief HMAC against RFC 4231 (SHA-2) and RFC 2202 (SHA-1); HKDF against
 *        RFC 5869 appendix A.
 */
#include <gtest/gtest.h>

#include "ahsm/crypto/hmac.h"
#include "fakes.h"

using namespace ahsm;
using ahsm::test::hex;
using ahsm::test::toHex;
using ahsm::test::view;

namespace {

std::string mac(HashAlg a, const std::vector<uint8_t>& key, const std::string& data) {
    uint8_t out[64];
    hmac(a, view(key), ByteView(reinterpret_cast<const uint8_t*>(data.data()), data.size()), out);
    return toHex(out, hashSize(a));
}

std::vector<uint8_t> bytes(const std::string& s) { return std::vector<uint8_t>(s.begin(), s.end()); }

const std::string kLongKeyMsg = "Test Using Larger Than Block-Size Key - Hash Key First";

}  // namespace

TEST(Hmac, Rfc4231Case1) {
    std::vector<uint8_t> key(20, 0x0b);
    EXPECT_EQ(mac(HashAlg::Sha256, key, "Hi There"), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    EXPECT_EQ(mac(HashAlg::Sha384, key, "Hi There"),
              "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6");
    EXPECT_EQ(mac(HashAlg::Sha512, key, "Hi There"),
              "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
              "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854");
}

TEST(Hmac, Rfc4231Case2) {
    std::vector<uint8_t> key = bytes("Jefe");
    const std::string d = "what do ya want for nothing?";
    EXPECT_EQ(mac(HashAlg::Sha256, key, d), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    EXPECT_EQ(mac(HashAlg::Sha384, key, d),
              "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649");
    EXPECT_EQ(mac(HashAlg::Sha512, key, d),
              "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554"
              "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737");
}

TEST(Hmac, Rfc4231Case6KeyLongerThanBlock) {
    std::vector<uint8_t> key(131, 0xaa);
    EXPECT_EQ(mac(HashAlg::Sha256, key, kLongKeyMsg), "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    EXPECT_EQ(mac(HashAlg::Sha384, key, kLongKeyMsg),
              "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952");
    EXPECT_EQ(mac(HashAlg::Sha512, key, kLongKeyMsg),
              "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352"
              "6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598");
}

TEST(Hmac, Rfc2202Sha1) {
    EXPECT_EQ(mac(HashAlg::Sha1, std::vector<uint8_t>(20, 0x0b), "Hi There"),
              "b617318655057264e28bc0b6fb378c8ef146be00");
    EXPECT_EQ(mac(HashAlg::Sha1, bytes("Jefe"), "what do ya want for nothing?"),
              "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
    EXPECT_EQ(mac(HashAlg::Sha1, std::vector<uint8_t>(80, 0xaa), kLongKeyMsg),
              "aa4ae5e15272d00e95705637ce8a3b55ed402112");
}

TEST(Hmac, IncrementalMatchesOneShot) {
    std::vector<uint8_t> key = bytes("Jefe");
    Hmac h(HashAlg::Sha256, view(key));
    h.update(ByteView::fromString("what do ya "));
    h.update(ByteView::fromString("want for nothing?"));
    uint8_t out[32];
    h.finish(out);
    EXPECT_EQ(toHex(out, 32), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    uint8_t out2[32];
    hmacSha256(view(key), ByteView::fromString("what do ya want for nothing?"), out2);
    EXPECT_EQ(toHex(out2, 32), toHex(out, 32));
}

TEST(Hkdf, Rfc5869Case1) {
    std::vector<uint8_t> ikm(22, 0x0b);
    std::vector<uint8_t> salt = hex("000102030405060708090a0b0c");
    std::vector<uint8_t> info = hex("f0f1f2f3f4f5f6f7f8f9");
    uint8_t okm[42];
    ASSERT_EQ(hkdfSha256(view(salt), view(ikm), view(info), okm, sizeof okm), Status::Ok);
    EXPECT_EQ(toHex(okm, sizeof okm),
              "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
}

TEST(Hkdf, Rfc5869Case3EmptySaltAndInfo) {
    std::vector<uint8_t> ikm(22, 0x0b);
    uint8_t okm[42];
    ASSERT_EQ(hkdfSha256(ByteView(), view(ikm), ByteView(), okm, sizeof okm), Status::Ok);
    EXPECT_EQ(toHex(okm, sizeof okm),
              "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8");
}

TEST(Hkdf, LengthLimits) {
    std::vector<uint8_t> big(255 * 32 + 1);
    EXPECT_EQ(hkdfSha256(ByteView(), ByteView::fromString("k"), ByteView(), big.data(), big.size()),
              Status::InvalidArgument);
    EXPECT_EQ(hkdfSha256(ByteView(), ByteView::fromString("k"), ByteView(), big.data(), big.size() - 1), Status::Ok);
    EXPECT_EQ(hkdfSha256(ByteView(), ByteView::fromString("k"), ByteView(), big.data(), 0), Status::Ok);
    // A prefix of a longer output equals the shorter output.
    uint8_t a[10], b[40];
    hkdfSha256(ByteView(), ByteView::fromString("k"), ByteView::fromString("i"), a, sizeof a);
    hkdfSha256(ByteView(), ByteView::fromString("k"), ByteView::fromString("i"), b, sizeof b);
    EXPECT_EQ(toHex(a, 10), toHex(b, 10));
}
