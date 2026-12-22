// SPDX-License-Identifier: MIT
/**
 * @file test_crypto_hash.cpp
 * @brief SHA-1/256/384/512 against FIPS 180-4 example vectors (NIST CSRC
 *        "Examples with intermediate values") plus incremental hashing.
 */
#include <gtest/gtest.h>

#include <string>

#include "ahsm/crypto/hash.h"
#include "fakes.h"

using namespace ahsm;
using ahsm::test::toHex;

namespace {

std::string digest(HashAlg a, const std::string& msg) {
    uint8_t out[64];
    hashOnce(a, ByteView(reinterpret_cast<const uint8_t*>(msg.data()), msg.size()), out);
    return toHex(out, hashSize(a));
}

const char kAbc[] = "abc";
const char k448[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
const char k896[] =
    "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";

}  // namespace

TEST(Hash, Sizes) {
    EXPECT_EQ(hashSize(HashAlg::Sha1), 20u);
    EXPECT_EQ(hashSize(HashAlg::Sha256), 32u);
    EXPECT_EQ(hashSize(HashAlg::Sha384), 48u);
    EXPECT_EQ(hashSize(HashAlg::Sha512), 64u);
    EXPECT_EQ(hashBlockSize(HashAlg::Sha1), 64u);
    EXPECT_EQ(hashBlockSize(HashAlg::Sha256), 64u);
    EXPECT_EQ(hashBlockSize(HashAlg::Sha384), 128u);
    EXPECT_EQ(hashBlockSize(HashAlg::Sha512), 128u);
}

TEST(Hash, Sha1Vectors) {
    EXPECT_EQ(digest(HashAlg::Sha1, kAbc), "a9993e364706816aba3e25717850c26c9cd0d89d");
    EXPECT_EQ(digest(HashAlg::Sha1, k448), "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
    EXPECT_EQ(digest(HashAlg::Sha1, ""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
}

TEST(Hash, Sha256Vectors) {
    EXPECT_EQ(digest(HashAlg::Sha256, kAbc), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    EXPECT_EQ(digest(HashAlg::Sha256, k448), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    EXPECT_EQ(digest(HashAlg::Sha256, ""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

TEST(Hash, Sha384Vectors) {
    EXPECT_EQ(digest(HashAlg::Sha384, kAbc),
              "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
    EXPECT_EQ(digest(HashAlg::Sha384, k896),
              "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039");
    EXPECT_EQ(digest(HashAlg::Sha384, ""),
              "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b");
}

TEST(Hash, Sha512Vectors) {
    EXPECT_EQ(digest(HashAlg::Sha512, kAbc),
              "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
              "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
    EXPECT_EQ(digest(HashAlg::Sha512, k896),
              "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
              "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909");
    EXPECT_EQ(digest(HashAlg::Sha512, ""),
              "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
              "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e");
}

TEST(Hash, MillionAIncremental) {
    // One million 'a' fed in irregular chunks crosses every buffer boundary.
    std::string chunk(997, 'a');
    Sha1 s1;
    Sha256 s256;
    size_t total = 0;
    while (total < 1000000) {
        size_t n = std::min<size_t>(chunk.size(), 1000000 - total);
        ByteView v(reinterpret_cast<const uint8_t*>(chunk.data()), n);
        s1.update(v);
        s256.update(v);
        total += n;
    }
    uint8_t d1[20], d256[32];
    s1.finish(d1);
    s256.finish(d256);
    EXPECT_EQ(toHex(d1, 20), "34aa973cd4c4daa4f61eeb2bdbad27316534016f");
    EXPECT_EQ(toHex(d256, 32), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}

TEST(Hash, IncrementalEqualsOneShotAtEveryLength) {
    // Lengths around the padding boundaries (55/56/63/64, 111/112/127/128).
    std::vector<uint8_t> msg(300);
    for (size_t i = 0; i < msg.size(); ++i) msg[i] = static_cast<uint8_t>(i * 7 + 3);
    for (HashAlg a : {HashAlg::Sha1, HashAlg::Sha256, HashAlg::Sha384, HashAlg::Sha512}) {
        for (size_t len = 0; len <= msg.size(); ++len) {
            uint8_t one[64], inc[64];
            hashOnce(a, ByteView(msg.data(), len), one);
            Hasher h(a);
            size_t split = len / 3;
            h.update(ByteView(msg.data(), split));
            h.update(ByteView());
            h.update(ByteView(msg.data() + split, len - split));
            h.finish(inc);
            ASSERT_EQ(toHex(one, hashSize(a)), toHex(inc, hashSize(a))) << "len " << len;
        }
    }
}

TEST(Hash, FinishResetsState) {
    Sha256 h;
    h.update(ByteView::fromString("garbage"));
    uint8_t out[32];
    h.finish(out);
    h.update(ByteView::fromString("abc"));
    h.finish(out);
    EXPECT_EQ(toHex(out, 32), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

TEST(Hash, StaticHelpers) {
    uint8_t out[64];
    Sha1::hash(ByteView::fromString("abc"), out);
    EXPECT_EQ(toHex(out, 20), "a9993e364706816aba3e25717850c26c9cd0d89d");
    Sha512::hash384(ByteView::fromString("abc"), out);
    EXPECT_EQ(toHex(out, 48),
              "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
    Sha512::hash(ByteView::fromString("abc"), out);
    EXPECT_EQ(toHex(out, 4), "ddaf35a1");
}
