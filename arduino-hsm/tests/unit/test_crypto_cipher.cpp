// SPDX-License-Identifier: MIT
/**
 * @file test_crypto_cipher.cpp
 * @brief AES (FIPS 197 appendix C, SP 800-38A F.2 CBC) and triple DES
 *        (classic DES worked example, OpenSSL-generated EDE3/EDE2 vectors).
 */
#include <gtest/gtest.h>

#include "ahsm/crypto/cipher.h"
#include "fakes.h"

using namespace ahsm;
using ahsm::test::hex;
using ahsm::test::toHex;
using ahsm::test::view;

namespace {

const char kSp80038aPlain[] =
    "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";
const char kIv[] = "000102030405060708090a0b0c0d0e0f";

void checkCbc(CipherAlg a, const char* key, const char* iv, const char* plain, const char* cipher) {
    std::vector<uint8_t> k = hex(key), v = hex(iv), p = hex(plain), c(p.size());
    ASSERT_EQ(cbc(a, view(k), true, v.data(), p.data(), c.data(), p.size()), Status::Ok);
    EXPECT_EQ(toHex(c), cipher);
    // Decrypt in place (aliasing allowed).
    ASSERT_EQ(cbc(a, view(k), false, v.data(), c.data(), c.data(), c.size()), Status::Ok);
    EXPECT_EQ(toHex(c), plain);
}

}  // namespace

TEST(Aes, Fips197AppendixC) {
    struct {
        const char* key;
        const char* ct;
    } v[] = {
        {"000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"},
        {"000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191"},
        {"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "8ea2b7ca516745bfeafc49904b496089"},
    };
    std::vector<uint8_t> pt = hex("00112233445566778899aabbccddeeff");
    for (const auto& t : v) {
        Aes aes;
        std::vector<uint8_t> k = hex(t.key);
        ASSERT_EQ(aes.setKey(view(k)), Status::Ok);
        uint8_t out[16], back[16];
        aes.encryptBlock(pt.data(), out);
        EXPECT_EQ(toHex(out, 16), t.ct);
        aes.decryptBlock(out, back);
        EXPECT_EQ(toHex(back, 16), toHex(pt));
    }
}

TEST(Aes, RejectsBadKeyLength) {
    Aes aes;
    uint8_t k[33] = {0};
    for (size_t n : {0u, 8u, 15u, 17u, 31u, 33u}) EXPECT_EQ(aes.setKey(ByteView(k, n)), Status::InvalidArgument);
}

TEST(Aes, Sp80038aCbc) {
    checkCbc(CipherAlg::Aes128, "2b7e151628aed2a6abf7158809cf4f3c", kIv, kSp80038aPlain,
             "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"
             "73bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7");
    checkCbc(CipherAlg::Aes192, "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", kIv, kSp80038aPlain,
             "4f021db243bc633d7178183a9fa071e8b4d9ada9ad7dedf4e5e738763f69145a"
             "571b242012fb7ae07fa9baac3df102e008b0e27988598881d920a9e64f5615cd");
    checkCbc(CipherAlg::Aes256, "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", kIv,
             kSp80038aPlain,
             "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d"
             "39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b");
}

TEST(Aes, EcbMatchesBlockCipher) {
    std::vector<uint8_t> k = hex("000102030405060708090a0b0c0d0e0f");
    std::vector<uint8_t> p = hex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
    std::vector<uint8_t> c(p.size());
    ASSERT_EQ(ecb(CipherAlg::Aes128, view(k), true, p.data(), c.data(), c.size()), Status::Ok);
    EXPECT_EQ(toHex(c), "69c4e0d86a7b0430d8cdb78070b4c55a69c4e0d86a7b0430d8cdb78070b4c55a");
    ASSERT_EQ(ecb(CipherAlg::Aes128, view(k), false, c.data(), c.data(), c.size()), Status::Ok);
    EXPECT_EQ(toHex(c), toHex(p));
}

TEST(Cipher, ModeArgumentErrors) {
    std::vector<uint8_t> k16(16), k24(24), buf(32);
    EXPECT_EQ(ecb(CipherAlg::Aes128, view(k16), true, buf.data(), buf.data(), 15), Status::InvalidArgument);
    EXPECT_EQ(ecb(CipherAlg::TripleDes, view(k24), true, buf.data(), buf.data(), 12), Status::InvalidArgument);
    // Key length must match the selected AES variant.
    EXPECT_EQ(ecb(CipherAlg::Aes256, view(k16), true, buf.data(), buf.data(), 16), Status::InvalidArgument);
    EXPECT_EQ(ecb(CipherAlg::Aes128, view(k24), true, buf.data(), buf.data(), 16), Status::InvalidArgument);
    EXPECT_EQ(cbc(CipherAlg::Aes128, view(k16), true, nullptr, buf.data(), buf.data(), 16), Status::InvalidArgument);
    EXPECT_EQ(ecb(CipherAlg::Aes128, view(k16), true, buf.data(), buf.data(), 0), Status::Ok);
}

TEST(Cipher, Sizes) {
    EXPECT_EQ(cipherKeySize(CipherAlg::TripleDes), 24u);
    EXPECT_EQ(cipherKeySize(CipherAlg::Aes128), 16u);
    EXPECT_EQ(cipherKeySize(CipherAlg::Aes192), 24u);
    EXPECT_EQ(cipherKeySize(CipherAlg::Aes256), 32u);
    EXPECT_EQ(cipherBlockSize(CipherAlg::TripleDes), 8u);
    EXPECT_EQ(cipherBlockSize(CipherAlg::Aes192), 16u);
}

TEST(TripleDes, SingleDesWorkedExample) {
    // K1 = K2 = K3 reduces EDE to single DES: the classic worked example
    // (key 133457799BBCDFF1, plaintext 0123456789ABCDEF).
    std::vector<uint8_t> k = hex("133457799BBCDFF1 133457799BBCDFF1 133457799BBCDFF1");
    std::vector<uint8_t> p = hex("0123456789ABCDEF");
    TripleDes des;
    ASSERT_EQ(des.setKey(view(k)), Status::Ok);
    uint8_t c[8], back[8];
    des.encryptBlock(p.data(), c);
    EXPECT_EQ(toHex(c, 8), "85e813540f0ab405");
    des.decryptBlock(c, back);
    EXPECT_EQ(toHex(back, 8), "0123456789abcdef");
}

TEST(TripleDes, ThreeKeyEcbAndCbc) {
    const char* key = "0123456789abcdef23456789abcdef01456789abcdef0123";
    std::vector<uint8_t> k = hex(key), p = hex(kSp80038aPlain), c(p.size());
    ASSERT_EQ(ecb(CipherAlg::TripleDes, view(k), true, p.data(), c.data(), p.size()), Status::Ok);
    EXPECT_EQ(toHex(c),
              "714772f339841d34267fcc4bd2949cc3ee11c22a576a303876183f99c0b6de87"
              "3583992d38124eb5c6fcd81a0054e2df6c4a09ac778ee1400533463c6f961f25");
    checkCbc(CipherAlg::TripleDes, key, "f69f2445df4f9b17", kSp80038aPlain,
             "2079c3d53aa763e193b79e2569ab5262516570481f25b50f73c0bda85c8e0da7"
             "9bd86425fae429fdbd65a7a21b6e5d20925d8b0ef919a428154b96ed90f2bc1e");
}

TEST(TripleDes, TwoKeyVariant) {
    std::vector<uint8_t> k = hex("0123456789abcdef23456789abcdef01"), p = hex(kSp80038aPlain), c(p.size());
    TripleDes des;
    ASSERT_EQ(des.setKey(view(k)), Status::Ok);
    for (size_t i = 0; i < p.size(); i += 8) des.encryptBlock(p.data() + i, c.data() + i);
    EXPECT_EQ(toHex(c),
              "06ede3d82884090aff322c19f0518486730576972a666e58b6c88cf107340d3d"
              "43bee3f3b0f9024c23fa1223c747572c0a540720edd996538fb964de76a507a3");
}

TEST(TripleDes, RejectsBadKeyLength) {
    TripleDes des;
    uint8_t k[32] = {0};
    for (size_t n : {0u, 8u, 15u, 17u, 23u, 32u}) EXPECT_EQ(des.setKey(ByteView(k, n)), Status::InvalidArgument);
}
