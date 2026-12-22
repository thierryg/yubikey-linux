// SPDX-License-Identifier: MIT
/**
 * @file test_openpgp_crypto.cpp
 * @brief OpenPGP applet: key generation, import, signatures, decipher,
 *        authentication, touch policies and fault injection.
 *
 * Every signature is checked with an independent implementation (OpenSSL
 * through the host helpers), every decryption against a host-side
 * encryption / key agreement.
 */
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>

#include <algorithm>
#include <utility>

#include "test_openpgp_fixture.h"

namespace ahsm {
namespace test {
namespace {

// ---- Test-only helpers ------------------------------------------------------------

struct RsaParts {
    Bytes e, p, q, n, dp, dq, qinv;
};

bool bnParam(EVP_PKEY* k, const char* name, Bytes& out) {
    BIGNUM* b = nullptr;
    if (EVP_PKEY_get_bn_param(k, name, &b) != 1) return false;
    out.resize(static_cast<size_t>(BN_num_bytes(b)));
    BN_bn2bin(b, out.data());
    BN_free(b);
    return true;
}

/** Generate an RSA key with OpenSSL and export every component. */
bool makeRsa(unsigned bits, RsaParts& r) {
    EVP_PKEY* k = EVP_RSA_gen(bits);
    if (k == nullptr) return false;
    bool ok = bnParam(k, OSSL_PKEY_PARAM_RSA_E, r.e) && bnParam(k, OSSL_PKEY_PARAM_RSA_FACTOR1, r.p) &&
              bnParam(k, OSSL_PKEY_PARAM_RSA_FACTOR2, r.q) && bnParam(k, OSSL_PKEY_PARAM_RSA_N, r.n) &&
              bnParam(k, OSSL_PKEY_PARAM_RSA_EXPONENT1, r.dp) && bnParam(k, OSSL_PKEY_PARAM_RSA_EXPONENT2, r.dq) &&
              bnParam(k, OSSL_PKEY_PARAM_RSA_COEFFICIENT1, r.qinv);
    EVP_PKEY_free(k);
    return ok;
}

/** BER length encoding for the 7F48 header list. */
Bytes berLength(size_t n) {
    if (n < 0x80) return {static_cast<uint8_t>(n)};
    if (n <= 0xFF) return {0x81, static_cast<uint8_t>(n)};
    return {0x82, static_cast<uint8_t>(n >> 8), static_cast<uint8_t>(n)};
}

/** Build the Extended Header List of a private key import (§4.4.3.12). */
Bytes importTemplate(int slot, const std::vector<std::pair<uint8_t, Bytes>>& parts) {
    Bytes list, vals;
    for (const auto& p : parts) {
        list.push_back(p.first);
        list = cat(list, berLength(p.second.size()));
        vals = cat(vals, p.second);
    }
    return tlv(0x4D, cat(cat(crt(slot), tlv(0x7F48, list)), tlv(0x5F48, vals)));
}

Bytes ecdhTemplate(const Bytes& point) { return tlv(0xA6, tlv(0x7F49, tlv(0x86, point))); }

/** PKCS#1 v1.5 type 2 block (00 02 PS 00 M) built on the host side. */
Bytes pkcs1Type2(size_t modLen, const Bytes& msg) {
    Bytes b(modLen, 0);
    b[1] = 0x02;
    size_t ps = modLen - 3 - msg.size();
    for (size_t i = 0; i < ps; ++i) b[2 + i] = static_cast<uint8_t>(1 + (i * 37) % 254);
    b[2 + ps] = 0x00;
    std::copy(msg.begin(), msg.end(), b.begin() + static_cast<long>(3 + ps));
    return b;
}

Bytes reversed(Bytes v) {
    std::reverse(v.begin(), v.end());
    return v;
}

// ---- RSA (default attributes) ---------------------------------------------------

TEST_F(OpenPgpTest, GenerateRsa2048AndSign) {
    EXPECT_EQ(0x6982, cmd(0x47, 0x80, 0x00, crt(0), 0).sw);
    admin();
    PublicKey pub = generate(0, KeyType::Rsa2048);
    ASSERT_EQ(256u, pub.keyLen);
    EXPECT_EQ("010001", toHex(pub.exponentView()));
    EXPECT_EQ("010102000300", toHex(getData(0x00DE).data));

    Bytes msg = bytesOf("hello openpgp");
    Bytes di = digestInfo(msg);
    EXPECT_EQ(0x6982, cmd(0x2A, 0x9E, 0x9A, di, 0).sw);
    ASSERT_EQ(0x9000, verify(0x81, "123456"));
    RApdu r = cmd(0x2A, 0x9E, 0x9A, di, 0);
    ASSERT_EQ(0x9000, r.sw);
    expectRsaSignature(pub, di, r.data);
    EXPECT_EQ("000001", toHex(getData(0x0093).data));
    // PW1 stays valid for several signatures by default (C4 byte 1 = 01).
    r = cmd(0x2A, 0x9E, 0x9A, di, 0);
    ASSERT_EQ(0x9000, r.sw);
    EXPECT_EQ("7a059303000002", toHex(getData(0x007A).data));
    // Reading the public key again gives the same key.
    PublicKey again = readPublic(0, KeyType::Rsa2048);
    EXPECT_EQ(toHex(pub.keyView()), toHex(again.keyView()));
    // Counter survives a power cycle; PIN status does not.
    boot();
    EXPECT_EQ("000002", toHex(getData(0x0093).data));
    EXPECT_EQ(0x6982, cmd(0x2A, 0x9E, 0x9A, di, 0).sw);
}

TEST_F(OpenPgpTest, Pw1ValidForOneSignatureOnly) {
    admin();
    generate(0, KeyType::Rsa2048);
    ASSERT_EQ(0x9000, putData(0x00C4, {0x00}).sw);
    Bytes di = digestInfo(bytesOf("x"));
    ASSERT_EQ(0x9000, verify(0x81, "123456"));
    EXPECT_EQ(0x9000, cmd(0x2A, 0x9E, 0x9A, di, 0).sw);
    EXPECT_EQ(0x6982, cmd(0x2A, 0x9E, 0x9A, di, 0).sw);
    ASSERT_EQ(0x9000, verify(0x81, "123456"));
    EXPECT_EQ(0x9000, cmd(0x2A, 0x9E, 0x9A, di, 0).sw);
}

TEST_F(OpenPgpTest, SignatureModesAreSeparate) {
    admin();
    generate(0, KeyType::Rsa2048);
    ASSERT_EQ(0x9000, verify(0x82, "123456"));
    EXPECT_EQ(0x6982, cmd(0x2A, 0x9E, 0x9A, digestInfo(bytesOf("x")), 0).sw);
}

TEST_F(OpenPgpTest, OperationsWithoutKey) {
    user();
    EXPECT_EQ(0x6A88, cmd(0x2A, 0x9E, 0x9A, digestInfo(bytesOf("x")), 0).sw);
    EXPECT_EQ(0x6A88, cmd(0x2A, 0x80, 0x86, hex("00 01 02"), 0).sw);
    EXPECT_EQ(0x6A88, cmd(0x88, 0x00, 0x00, hex("01 02"), 0).sw);
    uint16_t sw = 0;
    readPublic(2, KeyType::Rsa2048, &sw);
    EXPECT_EQ(0x6A88, sw);
    EXPECT_EQ("000000", toHex(getData(0x0093).data));
}

TEST_F(OpenPgpTest, RsaSignatureInputLimits) {
    admin();
    generate(0, KeyType::Rsa2048);
    ASSERT_EQ(0x9000, verify(0x81, "123456"));
    EXPECT_EQ(0x9000, cmd(0x2A, 0x9E, 0x9A, Bytes(245, 0x01), 0).sw);
    EXPECT_EQ(0x6700, cmd(0x2A, 0x9E, 0x9A, Bytes(246, 0x01), 0).sw);
    EXPECT_EQ(0x6A80, cmd(0x2A, 0x9E, 0x9A, {}, 0).sw);
    EXPECT_EQ(0x6A86, cmd(0x2A, 0x9E, 0x9B, Bytes(20, 1), 0).sw);
    EXPECT_EQ(0x6A81, cmd(0x2A, 0x86, 0x80, Bytes(16, 1), 0).sw);
}

TEST_F(OpenPgpTest, RsaDecipher) {
    admin();
    PublicKey pub = generate(1, KeyType::Rsa2048);
    Bytes msg = bytesOf("0123456789abcdef0123456789abcdef");
    Bytes ct;
    ASSERT_TRUE(host::rsaPublic(pub, view(pkcs1Type2(256, msg)), ct));
    Bytes data = cat({0x00}, ct);
    EXPECT_EQ(0x6982, cmd(0x2A, 0x80, 0x86, data, 0).sw);
    ASSERT_EQ(0x9000, verify(0x82, "123456"));
    RApdu r = cmd(0x2A, 0x80, 0x86, data, 0);
    ASSERT_EQ(0x9000, r.sw);
    EXPECT_EQ(msg, r.data);
    // Same through command chaining (short APDUs, like GnuPG without
    // extended length).
    Bytes first(data.begin(), data.begin() + 200), second(data.begin() + 200, data.end());
    ASSERT_EQ(0x9000, send(apdu(0x10, 0x2A, 0x80, 0x86, first)).sw);
    r = send(apdu(0x00, 0x2A, 0x80, 0x86, second, 0));
    ASSERT_EQ(0x9000, r.sw);
    EXPECT_EQ(msg, r.data);
    // Errors: bad padding, AES indicator, wrong indicator, too long.
    Bytes badCt;
    Bytes bad = pkcs1Type2(256, msg);
    bad[1] = 0x01;
    ASSERT_TRUE(host::rsaPublic(pub, view(bad), badCt));
    EXPECT_EQ(0x6A80, cmd(0x2A, 0x80, 0x86, cat({0x00}, badCt), 0).sw);
    EXPECT_EQ(0x6A81, cmd(0x2A, 0x80, 0x86, cat({0x02}, Bytes(16, 1)), 0).sw);
    EXPECT_EQ(0x6A80, cmd(0x2A, 0x80, 0x86, cat({0x01}, ct), 0).sw);
    EXPECT_EQ(0x6700, cmd(0x2A, 0x80, 0x86, cat({0x00, 0x00}, ct), 0).sw);
    EXPECT_EQ(0x6A80, cmd(0x2A, 0x80, 0x86, {}, 0).sw);
    // Ciphertext >= modulus.
    EXPECT_NE(0x9000, cmd(0x2A, 0x80, 0x86, cat({0x00}, Bytes(256, 0xFF)), 0).sw);
}

TEST_F(OpenPgpTest, RsaDecipherShortCiphertextIsLeftPadded) {
    admin();
    PublicKey pub = generate(1, KeyType::Rsa2048);
    ASSERT_EQ(0x9000, verify(0x82, "123456"));
    // Find a message whose ciphertext starts with a zero byte.
    for (int i = 0; i < 2000; ++i) {
        Bytes msg = {static_cast<uint8_t>(i), static_cast<uint8_t>(i >> 8), 0x55};
        Bytes ct;
        ASSERT_TRUE(host::rsaPublic(pub, view(pkcs1Type2(256, msg)), ct));
        if (ct[0] != 0) continue;
        RApdu r = cmd(0x2A, 0x80, 0x86, cat({0x00}, Bytes(ct.begin() + 1, ct.end())), 0);
        ASSERT_EQ(0x9000, r.sw);
        EXPECT_EQ(msg, r.data);
        return;
    }
    GTEST_SKIP() << "no ciphertext with a leading zero found";
}

TEST_F(OpenPgpTest, RsaInternalAuthenticate) {
    admin();
    PublicKey pub = generate(2, KeyType::Rsa2048);
    Bytes challenge = digestInfo(bytesOf("ssh session"));
    EXPECT_EQ(0x6982, cmd(0x88, 0x00, 0x00, challenge, 0).sw);
    ASSERT_EQ(0x9000, verify(0x81, "123456"));
    EXPECT_EQ(0x6982, cmd(0x88, 0x00, 0x00, challenge, 0).sw);
    ASSERT_EQ(0x9000, verify(0x82, "123456"));
    RApdu r = cmd(0x88, 0x00, 0x00, challenge, 0);
    ASSERT_EQ(0x9000, r.sw);
    expectRsaSignature(pub, challenge, r.data);
    EXPECT_EQ(0x6A86, cmd(0x88, 0x01, 0x00, challenge, 0).sw);
    EXPECT_EQ("000000", toHex(getData(0x0093).data));  // Not a signature.
}

class OpenPgpRsaSizes : public OpenPgpTest, public ::testing::WithParamInterface<KeyType> {};

TEST_P(OpenPgpRsaSizes, GenerateSignDecipher) {
    const KeyType t = GetParam();
    const int bits = static_cast<int>(keySizeBytes(t) * 8);
    admin();
    setAttributes(0, attr::rsa(bits));
    setAttributes(1, attr::rsa(bits));
    PublicKey sig = generate(0, t);
    PublicKey dec = generate(1, t);
    ASSERT_EQ(keySizeBytes(t), sig.keyLen);
    user();
    Bytes di = digestInfo(bytesOf("big rsa"));
    RApdu r = cmd(0x2A, 0x9E, 0x9A, di, 0);
    ASSERT_EQ(0x9000, r.sw);
    expectRsaSignature(sig, di, r.data);
    Bytes msg(32, 0x42), ct;
    ASSERT_TRUE(host::rsaPublic(dec, view(pkcs1Type2(keySizeBytes(t), msg)), ct));
    r = cmd(0x2A, 0x80, 0x86, cat({0x00}, ct), 0);
    ASSERT_EQ(0x9000, r.sw);
    EXPECT_EQ(msg, r.data);
}

INSTANTIATE_TEST_SUITE_P(Rsa, OpenPgpRsaSizes, ::testing::Values(KeyType::Rsa3072, KeyType::Rsa4096),
                         [](const ::testing::TestParamInfo<KeyType>& i) { return std::string(keyTypeName(i.param)); });

// ---- ECC ----------------------------------------------------------------------------

class OpenPgpSignCurves : public OpenPgpTest, public ::testing::WithParamInterface<KeyType> {};

TEST_P(OpenPgpSignCurves, GenerateSignAndAuthenticate) {
    const KeyType t = GetParam();
    admin();
    setAttributes(0, attr::forSlot(t, 0));
    setAttributes(2, attr::forSlot(t, 2));
    EXPECT_EQ(toHex(attr::forSlot(t, 0)), toHex(getData(0x00C1).data));
    PublicKey sig = generate(0, t);
    PublicKey aut = generate(2, t);
    if (t == KeyType::Ed25519) {
        ASSERT_EQ(32u, sig.keyLen);
    } else {
        ASSERT_EQ(1 + 2 * keySizeBytes(t), sig.keyLen);
        EXPECT_EQ(0x04, sig.key[0]);
    }
    user();
    Bytes msg = bytesOf("message to sign");
    Bytes digest(64);
    Sha512::hash(view(msg), digest.data());
    if (keySizeBytes(t) <= 32) digest.resize(32);
    if (keySizeBytes(t) == 48) digest.resize(48);

    RApdu r = cmd(0x2A, 0x9E, 0x9A, digest, 0);
    ASSERT_EQ(0x9000, r.sw);
    if (t == KeyType::Ed25519) {
        EXPECT_TRUE(host::verifyEd25519(sig, view(digest), view(r.data)));
    } else {
        expectEcdsa(sig, digest, r.data);
    }
    r = cmd(0x88, 0x00, 0x00, digest, 0);
    ASSERT_EQ(0x9000, r.sw);
    if (t == KeyType::Ed25519) {
        EXPECT_TRUE(host::verifyEd25519(aut, view(digest), view(r.data)));
        EXPECT_FALSE(host::verifyEd25519(sig, view(digest), view(r.data)));
    } else {
        expectEcdsa(aut, digest, r.data);
    }
    EXPECT_EQ("000001", toHex(getData(0x0093).data));
}

INSTANTIATE_TEST_SUITE_P(Curves, OpenPgpSignCurves,
                         ::testing::Values(KeyType::EcP256, KeyType::EcP384, KeyType::EcP521, KeyType::EcSecp256k1,
                                           KeyType::EcBrainpoolP256r1, KeyType::EcBrainpoolP384r1,
                                           KeyType::EcBrainpoolP512r1, KeyType::Ed25519),
                         [](const ::testing::TestParamInfo<KeyType>& i) { return std::string(keyTypeName(i.param)); });

class OpenPgpEcdhCurves : public OpenPgpTest, public ::testing::WithParamInterface<KeyType> {};

TEST_P(OpenPgpEcdhCurves, GenerateAndDecipher) {
    const KeyType t = GetParam();
    admin();
    setAttributes(1, attr::forSlot(t, 1));
    PublicKey card = generate(1, t);
    Bytes hostPriv, hostPub, expected;
    ASSERT_TRUE(host::makeEcKeyPair(t, hostPriv, hostPub));
    ASSERT_TRUE(host::ecdhRaw(t, view(hostPriv), card.keyView(), expected));
    ASSERT_EQ(0x9000, verify(0x82, "123456"));
    RApdu r = cmd(0x2A, 0x80, 0x86, ecdhTemplate(hostPub), 0);
    ASSERT_EQ(0x9000, r.sw);
    EXPECT_EQ(toHex(expected), toHex(r.data));
    if (t == KeyType::X25519) {
        // GnuPG-style 0x40 prefixed native point is accepted as well.
        r = cmd(0x2A, 0x80, 0x86, ecdhTemplate(cat({0x40}, hostPub)), 0);
        ASSERT_EQ(0x9000, r.sw);
        EXPECT_EQ(toHex(expected), toHex(r.data));
        EXPECT_EQ(0x6A80, cmd(0x2A, 0x80, 0x86, ecdhTemplate(Bytes(31, 9)), 0).sw);
    } else {
        Bytes wrong = hostPub;
        wrong[0] = 0x05;
        EXPECT_EQ(0x6A80, cmd(0x2A, 0x80, 0x86, ecdhTemplate(wrong), 0).sw);
        EXPECT_EQ(0x6A80, cmd(0x2A, 0x80, 0x86, ecdhTemplate(Bytes(hostPub.begin(), hostPub.end() - 1)), 0).sw);
        // A point that is not on the curve.
        Bytes off = hostPub;
        off[off.size() - 1] ^= 0x01;
        EXPECT_EQ(0x6A80, cmd(0x2A, 0x80, 0x86, ecdhTemplate(off), 0).sw);
    }
    // Template errors.
    EXPECT_EQ(0x6A80, cmd(0x2A, 0x80, 0x86, tlv(0xA7, tlv(0x7F49, tlv(0x86, hostPub))), 0).sw);
    EXPECT_EQ(0x6A80, cmd(0x2A, 0x80, 0x86, tlv(0xA6, tlv(0x7F49, tlv(0x87, hostPub))), 0).sw);
    EXPECT_EQ(0x6A80, cmd(0x2A, 0x80, 0x86, cat(ecdhTemplate(hostPub), {0x00}), 0).sw);
    EXPECT_EQ(0x6A81, cmd(0x2A, 0x80, 0x86, cat({0x02}, Bytes(16, 1)), 0).sw);
}

INSTANTIATE_TEST_SUITE_P(Curves, OpenPgpEcdhCurves,
                         ::testing::Values(KeyType::EcP256, KeyType::EcP384, KeyType::EcP521, KeyType::EcSecp256k1,
                                           KeyType::EcBrainpoolP256r1, KeyType::X25519),
                         [](const ::testing::TestParamInfo<KeyType>& i) { return std::string(keyTypeName(i.param)); });

TEST_F(OpenPgpTest, EcdsaDigestTooLong) {
    admin();
    setAttributes(0, attr::ecdsa(KeyType::EcP256));
    generate(0, KeyType::EcP256);
    ASSERT_EQ(0x9000, verify(0x81, "123456"));
    EXPECT_EQ(0x6700, cmd(0x2A, 0x9E, 0x9A, Bytes(65, 1), 0).sw);
    EXPECT_EQ(0x6A80, cmd(0x2A, 0x9E, 0x9A, {}, 0).sw);
}

// ---- Attribute changes ------------------------------------------------------------

TEST_F(OpenPgpTest, AttributeChangeDeletesExistingKey) {
    admin();
    generate(0, KeyType::Rsa2048);
    ASSERT_EQ(0x9000, putData(0x00C7, Bytes(20, 9)).sw);
    // Writing the same attributes keeps the key.
    setAttributes(0, attr::rsa(2048));
    EXPECT_TRUE(env.se.exists(oid::kOpenPgpSig));
    EXPECT_EQ(Bytes(20, 9), getData(0x00C7).data);
    setAttributes(0, attr::eddsa());
    EXPECT_FALSE(env.se.exists(oid::kOpenPgpSig));
    EXPECT_EQ(Bytes(20, 0), getData(0x00C7).data);
    EXPECT_EQ("010002000300", toHex(getData(0x00DE).data));
    uint16_t sw = 0;
    readPublic(0, KeyType::Ed25519, &sw);
    EXPECT_EQ(0x6A88, sw);
    boot();
    EXPECT_EQ(toHex(attr::eddsa()), toHex(getData(0x00C1).data));
}

TEST_F(OpenPgpTest, AttributeChangeErrors) {
    EXPECT_EQ(0x6982, putData(0x00C1, attr::eddsa()).sw);
    admin();
    EXPECT_EQ(0x6A80, putData(0x00C2, attr::eddsa()).sw);
    EXPECT_EQ(0x6A80, putData(0x00C1, attr::ecdh(KeyType::X25519)).sw);
    EXPECT_EQ(0x6A80, putData(0x00C1, attr::rsa(1024)).sw);
    EXPECT_EQ(0x6A80, putData(0x00C3, hex("16 2B 65 70")).sw);  // Ed448: not offered.
    EXPECT_EQ(0x6A80, putData(0x00C1, {}).sw);
    // GnuPG may write ECC attributes with the trailing FF import flag.
    EXPECT_EQ(0x9000, putData(0x00C1, cat(attr::ecdsa(KeyType::EcP256), {0xFF})).sw);
    generate(0, KeyType::EcP256);
    env.se.failNext(1);
    EXPECT_EQ(0x6581, putData(0x00C1, attr::eddsa()).sw);
    EXPECT_EQ(toHex(cat(attr::ecdsa(KeyType::EcP256), {0xFF})), toHex(getData(0x00C1).data));
}

// ---- Key generation edge cases --------------------------------------------------

TEST_F(OpenPgpTest, GenerateErrors) {
    admin();
    EXPECT_EQ(0x6A86, cmd(0x47, 0x82, 0x00, crt(0), 0).sw);
    EXPECT_EQ(0x6A86, cmd(0x47, 0x80, 0x01, crt(0), 0).sw);
    EXPECT_EQ(0x6A80, cmd(0x47, 0x80, 0x00, hex("B7 00"), 0).sw);
    EXPECT_EQ(0x6A80, cmd(0x47, 0x80, 0x00, hex("B6 00 00"), 0).sw);
    EXPECT_EQ(0x6A80, cmd(0x47, 0x80, 0x00, {}, 0).sw);
    // Key reference inside the CRT.
    EXPECT_EQ(0x9000, cmd(0x47, 0x80, 0x00, hex("B8 03 84 01 02"), 0).sw);
    EXPECT_EQ(0x6A80, cmd(0x47, 0x80, 0x00, hex("B8 03 84 01 03"), 0).sw);
    env.se.failNext(1);
    EXPECT_EQ(0x6581, cmd(0x47, 0x80, 0x00, crt(2), 0).sw);
    env.storage.failPutAfter(1);
    EXPECT_EQ(0x6581, cmd(0x47, 0x80, 0x00, crt(2), 0).sw);
    EXPECT_EQ(0x00, applet->state().keyStatus[2]);
}

TEST_F(OpenPgpTest, GenerationResetsSignatureCounterAndFingerprint) {
    admin();
    setAttributes(0, attr::eddsa());
    generate(0, KeyType::Ed25519);
    ASSERT_EQ(0x9000, putData(0x00C7, Bytes(20, 1)).sw);
    ASSERT_EQ(0x9000, putData(0x00CE, Bytes(4, 1)).sw);
    ASSERT_EQ(0x9000, verify(0x81, "123456"));
    for (int i = 0; i < 3; ++i) ASSERT_EQ(0x9000, cmd(0x2A, 0x9E, 0x9A, Bytes(32, 1), 0).sw);
    EXPECT_EQ("000003", toHex(getData(0x0093).data));
    generate(0, KeyType::Ed25519);
    EXPECT_EQ("000000", toHex(getData(0x0093).data));
    EXPECT_EQ(Bytes(20, 0), getData(0x00C7).data);
    EXPECT_EQ(Bytes(4, 0), getData(0x00CE).data);
    // Generating the DEC key does not touch the counter.
    ASSERT_EQ(0x9000, cmd(0x2A, 0x9E, 0x9A, Bytes(32, 1), 0).sw);
    generate(1, KeyType::Rsa2048);
    EXPECT_EQ("000001", toHex(getData(0x0093).data));
}

// ---- Key import -------------------------------------------------------------------

TEST_F(OpenPgpTest, ImportRsa2048StandardFormat) {
    RsaParts k;
    ASSERT_TRUE(makeRsa(2048, k));
    Bytes data = importTemplate(0, {{0x91, k.e}, {0x92, k.p}, {0x93, k.q}});
    EXPECT_EQ(0x6982, cmd(0xDB, 0x3F, 0xFF, data).sw);
    admin();
    ASSERT_EQ(0x9000, cmd(0xDB, 0x3F, 0xFF, data).sw);
    EXPECT_EQ("010202000300", toHex(getData(0x00DE).data));
    PublicKey pub = readPublic(0, KeyType::Rsa2048);
    EXPECT_EQ(toHex(k.n), toHex(pub.keyView()));
    EXPECT_EQ(toHex(k.e), toHex(pub.exponentView()));
    ASSERT_EQ(0x9000, verify(0x81, "123456"));
    Bytes di = digestInfo(bytesOf("imported"));
    RApdu r = cmd(0x2A, 0x9E, 0x9A, di, 0);
    ASSERT_EQ(0x9000, r.sw);
    expectRsaSignature(pub, di, r.data);
}

TEST_F(OpenPgpTest, ImportRsaCrtFormatWithModulusViaChaining) {
    RsaParts k;
    ASSERT_TRUE(makeRsa(2048, k));
    admin();
    Bytes data = importTemplate(1, {{0x91, k.e},
                                    {0x92, k.p},
                                    {0x93, k.q},
                                    {0x94, k.qinv},
                                    {0x95, k.dp},
                                    {0x96, k.dq},
                                    {0x97, k.n}});
    // Short APDUs with command chaining.
    size_t off = 0;
    RApdu r;
    while (off < data.size()) {
        size_t n = std::min<size_t>(255, data.size() - off);
        bool last = off + n == data.size();
        r = send(apdu(last ? 0x00 : 0x10, 0xDB, 0x3F, 0xFF, Bytes(data.begin() + static_cast<long>(off),
                                                                    data.begin() + static_cast<long>(off + n))));
        off += n;
        if (!last) {
            ASSERT_EQ(0x9000, r.sw);
        }
    }
    ASSERT_EQ(0x9000, r.sw);
    PublicKey pub = readPublic(1, KeyType::Rsa2048);
    EXPECT_EQ(toHex(k.n), toHex(pub.keyView()));
    ASSERT_EQ(0x9000, verify(0x82, "123456"));
    Bytes msg(24, 0x24), ct;
    ASSERT_TRUE(host::rsaPublic(pub, view(pkcs1Type2(256, msg)), ct));
    r = cmd(0x2A, 0x80, 0x86, cat({0x00}, ct), 0);
    ASSERT_EQ(0x9000, r.sw);
    EXPECT_EQ(msg, r.data);
}

TEST_F(OpenPgpTest, ImportRsaErrors) {
    RsaParts k;
    ASSERT_TRUE(makeRsa(2048, k));
    admin();
    // Missing q, oversized prime, oversized exponent, wrong key size.
    EXPECT_EQ(0x6A80, cmd(0xDB, 0x3F, 0xFF, importTemplate(0, {{0x91, k.e}, {0x92, k.p}})).sw);
    EXPECT_EQ(0x6A80,
              cmd(0xDB, 0x3F, 0xFF, importTemplate(0, {{0x91, k.e}, {0x92, cat({1}, k.p)}, {0x93, k.q}})).sw);
    EXPECT_EQ(0x6A80,
              cmd(0xDB, 0x3F, 0xFF, importTemplate(0, {{0x91, hex("01 00 00 00 01")}, {0x92, k.p}, {0x93, k.q}})).sw);
    setAttributes(0, attr::rsa(3072));
    EXPECT_EQ(0x6A80, cmd(0xDB, 0x3F, 0xFF, importTemplate(0, {{0x91, k.e}, {0x92, k.p}, {0x93, k.q}})).sw);
    EXPECT_FALSE(env.se.exists(oid::kOpenPgpSig));
    // Leading zeros (MPI style) are tolerated.
    setAttributes(0, attr::rsa(2048));
    EXPECT_EQ(0x9000, cmd(0xDB, 0x3F, 0xFF,
                          importTemplate(0, {{0x91, cat({0, 0}, k.e)}, {0x92, k.p}, {0x93, k.q}})).sw);
    // Malformed template, wrong P1P2, SE failure.
    EXPECT_EQ(0x6A80, cmd(0xDB, 0x3F, 0xFF, hex("4D 02 B6 00")).sw);
    EXPECT_EQ(0x6A86, cmd(0xDB, 0x3F, 0xFE, importTemplate(0, {{0x91, k.e}})).sw);
    env.se.failNext(1);
    EXPECT_EQ(0x6581, cmd(0xDB, 0x3F, 0xFF, importTemplate(2, {{0x91, k.e}, {0x92, k.p}, {0x93, k.q}})).sw);
    EXPECT_EQ(0x00, applet->state().keyStatus[2]);
}

TEST_F(OpenPgpTest, ImportViaEvenPutData4D) {
    Bytes priv, pub;
    ASSERT_TRUE(host::makeEcKeyPair(KeyType::EcP256, priv, pub));
    admin();
    setAttributes(2, attr::ecdsa(KeyType::EcP256));
    ASSERT_EQ(0x9000, putData(0x004D, importTemplate(2, {{0x92, priv}})).sw);
    EXPECT_EQ(toHex(pub), toHex(readPublic(2, KeyType::EcP256).keyView()));
}

class OpenPgpImportCurves : public OpenPgpTest, public ::testing::WithParamInterface<KeyType> {};

TEST_P(OpenPgpImportCurves, ImportAndUse) {
    const KeyType t = GetParam();
    const int slot = t == KeyType::X25519 ? 1 : 0;
    Bytes priv, pub;
    ASSERT_TRUE(host::makeEcKeyPair(t, priv, pub));
    admin();
    setAttributes(slot, attr::forSlot(t, slot));
    Bytes scalar = priv;
    if (t == KeyType::X25519) scalar = reversed(priv);  // GnuPG MPI order.
    // Weierstrass imports also carry the public key (99), like GnuPG with FF.
    std::vector<std::pair<uint8_t, Bytes>> parts = {{0x92, scalar}};
    if (t != KeyType::X25519 && t != KeyType::Ed25519) parts.push_back({0x99, pub});
    ASSERT_EQ(0x9000, cmd(0xDB, 0x3F, 0xFF, importTemplate(slot, parts)).sw);
    PublicKey card = readPublic(slot, t);
    EXPECT_EQ(toHex(pub), toHex(card.keyView()));
    EXPECT_EQ(slot == 0 ? "010202000300" : "010002020300", toHex(getData(0x00DE).data));
    user();
    if (t == KeyType::X25519) {
        Bytes peerPriv, peerPub, expected;
        ASSERT_TRUE(host::makeEcKeyPair(t, peerPriv, peerPub));
        ASSERT_TRUE(host::ecdhRaw(t, view(peerPriv), view(pub), expected));
        RApdu r = cmd(0x2A, 0x80, 0x86, ecdhTemplate(peerPub), 0);
        ASSERT_EQ(0x9000, r.sw);
        EXPECT_EQ(toHex(expected), toHex(r.data));
    } else {
        Bytes digest(32, 0x5A);
        RApdu r = cmd(0x2A, 0x9E, 0x9A, digest, 0);
        ASSERT_EQ(0x9000, r.sw);
        if (t == KeyType::Ed25519) {
            EXPECT_TRUE(host::verifyEd25519(card, view(digest), view(r.data)));
        } else {
            expectEcdsa(card, digest, r.data);
        }
    }
}

INSTANTIATE_TEST_SUITE_P(Curves, OpenPgpImportCurves,
                         ::testing::Values(KeyType::EcP256, KeyType::EcP384, KeyType::EcP521,
                                           KeyType::EcBrainpoolP256r1, KeyType::EcSecp256k1, KeyType::Ed25519,
                                           KeyType::X25519),
                         [](const ::testing::TestParamInfo<KeyType>& i) { return std::string(keyTypeName(i.param)); });

TEST_F(OpenPgpTest, ImportEccErrors) {
    admin();
    setAttributes(0, attr::ecdsa(KeyType::EcP256));
    EXPECT_EQ(0x6A80, cmd(0xDB, 0x3F, 0xFF, importTemplate(0, {{0x92, Bytes(33, 1)}})).sw);
    EXPECT_EQ(0x6A80, cmd(0xDB, 0x3F, 0xFF, importTemplate(0, {{0x92, Bytes(32, 0)}})).sw);
    EXPECT_EQ(0x6A80, cmd(0xDB, 0x3F, 0xFF, importTemplate(0, {{0x99, Bytes(65, 4)}})).sw);
    // Scalar >= group order is refused by the SE.
    EXPECT_EQ(0x6A80, cmd(0xDB, 0x3F, 0xFF, importTemplate(0, {{0x92, Bytes(32, 0xFF)}})).sw);
    // A short scalar (leading zeros stripped) is left-padded.
    EXPECT_EQ(0x9000, cmd(0xDB, 0x3F, 0xFF, importTemplate(0, {{0x92, Bytes(31, 0x11)}})).sw);
}

// ---- User interaction flags ---------------------------------------------------------

TEST_F(OpenPgpTest, TouchRequiredForSignature) {
    admin();
    setAttributes(0, attr::eddsa());
    generate(0, KeyType::Ed25519);
    ASSERT_EQ(0x9000, putData(0x00D6, hex("01 20")).sw);
    ASSERT_EQ(0x9000, verify(0x81, "123456"));
    const int before = env.presence.calls;
    env.presence.answers.push_back(Presence::Timeout);
    EXPECT_EQ(0x6985, cmd(0x2A, 0x9E, 0x9A, Bytes(32, 1), 0).sw);
    EXPECT_EQ("000000", toHex(getData(0x0093).data));  // Nothing signed.
    env.presence.answers.push_back(Presence::Cancelled);
    EXPECT_EQ(0x6985, cmd(0x2A, 0x9E, 0x9A, Bytes(32, 1), 0).sw);
    EXPECT_EQ(0x9000, cmd(0x2A, 0x9E, 0x9A, Bytes(32, 1), 0).sw);
    EXPECT_EQ(before + 3, env.presence.calls);
    EXPECT_EQ(kTouchTimeoutMs, env.presence.lastTimeoutMs);
    EXPECT_EQ("000001", toHex(getData(0x0093).data));
    // The LED showed the waiting state.
    bool sawWaiting = false;
    for (Indicator i : env.indicator.history) sawWaiting |= i == Indicator::WaitingTouch;
    EXPECT_TRUE(sawWaiting);
}

TEST_F(OpenPgpTest, TouchPolicyPerKey) {
    admin();
    generate(1, KeyType::Rsa2048);
    PublicKey aut = generate(2, KeyType::Rsa2048);
    ASSERT_EQ(0x9000, putData(0x00D7, hex("02 20")).sw);  // DEC fixed.
    user();
    // AUT has no touch policy.
    int calls = env.presence.calls;
    Bytes di = digestInfo(bytesOf("a"));
    RApdu r = cmd(0x88, 0x00, 0x00, di, 0);
    ASSERT_EQ(0x9000, r.sw);
    expectRsaSignature(aut, di, r.data);
    EXPECT_EQ(calls, env.presence.calls);
    // DEC requires a touch.
    env.presence.answers.push_back(Presence::Timeout);
    EXPECT_EQ(0x6985, cmd(0x2A, 0x80, 0x86, cat({0x00}, Bytes(256, 1)), 0).sw);
    EXPECT_EQ(calls + 1, env.presence.calls);
}

TEST_F(OpenPgpTest, CachedTouchPolicy) {
    admin();
    setAttributes(2, attr::eddsa());
    generate(2, KeyType::Ed25519);
    ASSERT_EQ(0x9000, putData(0x00D8, hex("03 20")).sw);
    user();
    const int calls = env.presence.calls;
    EXPECT_EQ(0x9000, cmd(0x88, 0x00, 0x00, Bytes(32, 1), 0).sw);
    env.clock.advance(5000);
    EXPECT_EQ(0x9000, cmd(0x88, 0x00, 0x00, Bytes(32, 1), 0).sw);
    EXPECT_EQ(calls + 1, env.presence.calls);
    env.clock.advance(openpgp::kUifCacheMs);
    EXPECT_EQ(0x9000, cmd(0x88, 0x00, 0x00, Bytes(32, 1), 0).sw);
    EXPECT_EQ(calls + 2, env.presence.calls);
}

// ---- Fault injection --------------------------------------------------------------

TEST_F(OpenPgpTest, SecureElementFailureDuringSignature) {
    admin();
    generate(0, KeyType::Rsa2048);
    ASSERT_EQ(0x9000, verify(0x81, "123456"));
    env.se.failNext(1);
    RApdu r = cmd(0x2A, 0x9E, 0x9A, digestInfo(bytesOf("x")), 0);
    EXPECT_NE(0x9000, r.sw);
    EXPECT_TRUE(r.data.empty());
    EXPECT_EQ(0x9000, cmd(0x2A, 0x9E, 0x9A, digestInfo(bytesOf("x")), 0).sw);
}

TEST_F(OpenPgpTest, SignatureCounterPersistFailureBlocksSignature) {
    admin();
    generate(0, KeyType::Rsa2048);
    ASSERT_EQ(0x9000, verify(0x81, "123456"));
    env.storage.failPutAfter(1);
    RApdu r = cmd(0x2A, 0x9E, 0x9A, digestInfo(bytesOf("x")), 0);
    EXPECT_EQ(0x6581, r.sw);
    EXPECT_TRUE(r.data.empty());
    EXPECT_EQ("000000", toHex(getData(0x0093).data));
}

TEST_F(OpenPgpTest, TerminateAndActivateRemovesKeys) {
    admin();
    generate(0, KeyType::Rsa2048);
    setAttributes(1, attr::ecdh(KeyType::X25519));
    generate(1, KeyType::X25519);
    ASSERT_EQ(0x9000, cmd(0xE6, 0, 0).sw);
    EXPECT_EQ(0x6285, cmd(0x47, 0x81, 0x00, crt(0), 0).sw);
    ASSERT_EQ(0x9000, cmd(0x44, 0, 0).sw);
    EXPECT_FALSE(env.se.exists(oid::kOpenPgpSig));
    EXPECT_FALSE(env.se.exists(oid::kOpenPgpDec));
    EXPECT_EQ("010800002000", toHex(getData(0x00C2).data));
}

TEST_F(OpenPgpTest, ActivateFailureKeepsTerminatedState) {
    admin();
    ASSERT_EQ(0x9000, cmd(0xE6, 0, 0).sw);
    env.se.failNext(1);
    EXPECT_EQ(0x6581, cmd(0x44, 0, 0).sw);
    EXPECT_EQ(0x6285, getData(0x004F).sw);
    EXPECT_EQ(0x9000, cmd(0x44, 0, 0).sw);
    EXPECT_EQ(0x9000, getData(0x004F).sw);
}

}  // namespace
}  // namespace test
}  // namespace ahsm
