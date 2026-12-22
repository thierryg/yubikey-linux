// SPDX-License-Identifier: MIT
/**
 * @file test_soft_se.cpp
 * @brief SoftSecureElement: every key type, signatures checked with the
 *        independent OpenSSL helpers, ECDH agreement, raw RSA, imports,
 *        counters, fault injection, determinism and persistence.
 */
#include <gtest/gtest.h>

#include <openssl/bn.h>

#include <cstdio>

#include "ahsm/crypto/asn1.h"
#include "ahsm/crypto/hash.h"
#include "ahsm/crypto/hmac.h"
#include "fakes.h"

using namespace ahsm;
using ahsm::host::SoftSecureElement;
using ahsm::test::hex;
using ahsm::test::toHex;
using ahsm::test::view;

namespace {

const ObjectId kId = oid::kBase + 0x7000;
const ObjectId kId2 = oid::kBase + 0x7001;

SoftSecureElement::Options seeded(uint64_t seed) {
    SoftSecureElement::Options o;
    o.seed = seed;
    return o;
}

const KeyType kWeierstrass[] = {KeyType::EcP256,          KeyType::EcP384,          KeyType::EcP521,
                                KeyType::EcSecp256k1,     KeyType::EcBrainpoolP256r1, KeyType::EcBrainpoolP384r1,
                                KeyType::EcBrainpoolP512r1};

std::vector<uint8_t> digestFor(KeyType t) {
    std::vector<uint8_t> d(t == KeyType::EcP256 || keySizeBytes(t) == 32 ? 32 : 64);
    hashOnce(d.size() == 32 ? HashAlg::Sha256 : HashAlg::Sha512, ByteView::fromString("message"), d.data());
    return d;
}

}  // namespace

TEST(SoftSe, SupportsEverythingByDefault) {
    SoftSecureElement se;
    for (KeyType t : kWeierstrass) EXPECT_TRUE(se.supports(t)) << keyTypeName(t);
    for (KeyType t : {KeyType::Ed25519, KeyType::X25519, KeyType::Rsa1024, KeyType::Rsa2048, KeyType::Rsa3072,
                      KeyType::Rsa4096, KeyType::HmacKey})
        EXPECT_TRUE(se.supports(t)) << keyTypeName(t);
    EXPECT_FALSE(se.supports(KeyType::None));
}

TEST(SoftSe, OptionsRestrictSupport) {
    SoftSecureElement::Options o;
    o.rsa4096 = false;
    o.ed25519 = false;
    o.brainpool = false;
    SoftSecureElement se(o);
    EXPECT_FALSE(se.supports(KeyType::Rsa4096));
    EXPECT_TRUE(se.supports(KeyType::Rsa2048));
    EXPECT_FALSE(se.supports(KeyType::Ed25519));
    EXPECT_FALSE(se.supports(KeyType::EcBrainpoolP256r1));
    EXPECT_EQ(se.generate(kId, KeyType::Ed25519), Status::NotSupported);
}

TEST(SoftSe, EcdsaAllCurvesDerAndRaw) {
    SoftSecureElement se(seeded(1));
    for (KeyType t : kWeierstrass) {
        SCOPED_TRACE(keyTypeName(t));
        ASSERT_EQ(se.generate(kId, t), Status::Ok);
        EXPECT_EQ(se.typeOf(kId), t);
        PublicKey pub;
        ASSERT_EQ(se.publicKey(kId, pub), Status::Ok);
        EXPECT_EQ(pub.type, t);
        EXPECT_EQ(pub.keyLen, 1 + 2 * keySizeBytes(t));
        EXPECT_EQ(pub.key[0], 0x04);
        std::vector<uint8_t> dg = digestFor(t);

        uint8_t sig[160];
        size_t len = sizeof sig;
        ASSERT_EQ(se.ecdsaSign(kId, view(dg), SigFormat::Der, sig, len), Status::Ok);
        EXPECT_TRUE(host::verifyEcdsa(pub, view(dg), ByteView(sig, len)));
        dg[0] ^= 1;
        EXPECT_FALSE(host::verifyEcdsa(pub, view(dg), ByteView(sig, len)));
        dg[0] ^= 1;

        size_t rawLen = sizeof sig;
        ASSERT_EQ(se.ecdsaSign(kId, view(dg), SigFormat::Raw, sig, rawLen), Status::Ok);
        ASSERT_EQ(rawLen, 2 * keySizeBytes(t));
        uint8_t der[160];
        size_t derLen = sizeof der;
        ASSERT_EQ(ecdsaRawToDer(ByteView(sig, rawLen), der, derLen), Status::Ok);
        EXPECT_TRUE(host::verifyEcdsa(pub, view(dg), ByteView(der, derLen)));
    }
}

TEST(SoftSe, EcdsaErrors) {
    SoftSecureElement se(seeded(2));
    uint8_t sig[160];
    size_t len = sizeof sig;
    std::vector<uint8_t> dg(32, 1);
    EXPECT_EQ(se.ecdsaSign(kId, view(dg), SigFormat::Der, sig, len), Status::NotFound);
    se.generate(kId, KeyType::Ed25519);
    EXPECT_EQ(se.ecdsaSign(kId, view(dg), SigFormat::Der, sig, len), Status::InvalidArgument);
    se.generate(kId, KeyType::EcP256);
    len = 10;
    EXPECT_EQ(se.ecdsaSign(kId, view(dg), SigFormat::Der, sig, len), Status::BufferTooSmall);
    len = 63;
    EXPECT_EQ(se.ecdsaSign(kId, view(dg), SigFormat::Raw, sig, len), Status::BufferTooSmall);
    len = sizeof sig;
    EXPECT_EQ(se.ecdsaSign(kId, ByteView(), SigFormat::Der, sig, len), Status::InvalidArgument);
}

TEST(SoftSe, Ed25519SignVerify) {
    SoftSecureElement se(seeded(3));
    ASSERT_EQ(se.generate(kId, KeyType::Ed25519), Status::Ok);
    PublicKey pub;
    ASSERT_EQ(se.publicKey(kId, pub), Status::Ok);
    EXPECT_EQ(pub.keyLen, 32u);
    uint8_t sig[64];
    ASSERT_EQ(se.ed25519Sign(kId, ByteView::fromString("hello"), sig), Status::Ok);
    EXPECT_TRUE(host::verifyEd25519(pub, ByteView::fromString("hello"), ByteView(sig, 64)));
    EXPECT_FALSE(host::verifyEd25519(pub, ByteView::fromString("hellO"), ByteView(sig, 64)));
    ASSERT_EQ(se.ed25519Sign(kId, ByteView(), sig), Status::Ok);
    EXPECT_TRUE(host::verifyEd25519(pub, ByteView(), ByteView(sig, 64)));
    se.generate(kId2, KeyType::EcP256);
    EXPECT_EQ(se.ed25519Sign(kId2, ByteView::fromString("x"), sig), Status::InvalidArgument);
}

TEST(SoftSe, Ed25519Rfc8032Test1) {
    // RFC 8032 section 7.1, TEST 1 (empty message).
    SoftSecureElement se;
    std::vector<uint8_t> sk = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    PrivateKeyMaterial m;
    m.type = KeyType::Ed25519;
    m.scalar = view(sk);
    ASSERT_EQ(se.importPrivate(kId, m), Status::Ok);
    PublicKey pub;
    se.publicKey(kId, pub);
    EXPECT_EQ(toHex(pub.keyView()), "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    uint8_t sig[64];
    ASSERT_EQ(se.ed25519Sign(kId, ByteView(), sig), Status::Ok);
    EXPECT_EQ(toHex(sig, 64),
              "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
              "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
}

TEST(SoftSe, EcdhBothSidesAgree) {
    SoftSecureElement se(seeded(4));
    for (KeyType t : kWeierstrass) {
        SCOPED_TRACE(keyTypeName(t));
        ASSERT_EQ(se.generate(kId, t), Status::Ok);
        PublicKey pub;
        se.publicKey(kId, pub);
        std::vector<uint8_t> hostPriv, hostPub, hostSecret;
        ASSERT_TRUE(host::makeEcKeyPair(t, hostPriv, hostPub));
        EXPECT_EQ(hostPriv.size(), keySizeBytes(t));
        uint8_t secret[66];
        size_t len = sizeof secret;
        ASSERT_EQ(se.ecdh(kId, view(hostPub), secret, len), Status::Ok);
        EXPECT_EQ(len, keySizeBytes(t));
        ASSERT_TRUE(host::ecdhRaw(t, view(hostPriv), pub.keyView(), hostSecret));
        EXPECT_EQ(toHex(secret, len), toHex(hostSecret));
    }
}

TEST(SoftSe, X25519Agreement) {
    SoftSecureElement se(seeded(5));
    ASSERT_EQ(se.generate(kId, KeyType::X25519), Status::Ok);
    PublicKey pub;
    se.publicKey(kId, pub);
    EXPECT_EQ(pub.keyLen, 32u);
    std::vector<uint8_t> hp, hq, hs;
    ASSERT_TRUE(host::makeEcKeyPair(KeyType::X25519, hp, hq));
    uint8_t secret[32];
    size_t len = sizeof secret;
    ASSERT_EQ(se.ecdh(kId, view(hq), secret, len), Status::Ok);
    ASSERT_TRUE(host::ecdhRaw(KeyType::X25519, view(hp), pub.keyView(), hs));
    EXPECT_EQ(toHex(secret, 32), toHex(hs));
}

TEST(SoftSe, X25519Rfc7748Vector) {
    // RFC 7748 section 6.1.
    SoftSecureElement se;
    std::vector<uint8_t> a = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    std::vector<uint8_t> bPub = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    PrivateKeyMaterial m;
    m.type = KeyType::X25519;
    m.scalar = view(a);
    ASSERT_EQ(se.importPrivate(kId, m), Status::Ok);
    PublicKey pub;
    se.publicKey(kId, pub);
    EXPECT_EQ(toHex(pub.keyView()), "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    uint8_t s[32];
    size_t len = sizeof s;
    ASSERT_EQ(se.ecdh(kId, view(bPub), s, len), Status::Ok);
    EXPECT_EQ(toHex(s, 32), "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
}

TEST(SoftSe, EcdhRejectsBadPeer) {
    SoftSecureElement se(seeded(6));
    se.generate(kId, KeyType::EcP256);
    uint8_t s[66];
    size_t len = sizeof s;
    std::vector<uint8_t> offCurve(65, 0x01);
    offCurve[0] = 0x04;
    EXPECT_EQ(se.ecdh(kId, view(offCurve), s, len), Status::InvalidArgument);
    std::vector<uint8_t> shortPt(33, 0x02);
    EXPECT_EQ(se.ecdh(kId, view(shortPt), s, len), Status::InvalidArgument);
    // P-384 point on a P-256 key.
    std::vector<uint8_t> p, q;
    host::makeEcKeyPair(KeyType::EcP384, p, q);
    EXPECT_EQ(se.ecdh(kId, view(q), s, len), Status::InvalidArgument);
    host::makeEcKeyPair(KeyType::EcP256, p, q);
    len = 8;
    EXPECT_EQ(se.ecdh(kId, view(q), s, len), Status::BufferTooSmall);
    se.generate(kId2, KeyType::Ed25519);
    len = sizeof s;
    EXPECT_EQ(se.ecdh(kId2, view(q), s, len), Status::InvalidArgument);
}

TEST(SoftSe, RsaRawRoundTripAllSizes) {
    SoftSecureElement se;
    for (KeyType t : {KeyType::Rsa1024, KeyType::Rsa2048, KeyType::Rsa3072, KeyType::Rsa4096}) {
        SCOPED_TRACE(keyTypeName(t));
        ASSERT_EQ(se.generate(kId, t), Status::Ok);
        PublicKey pub;
        ASSERT_EQ(se.publicKey(kId, pub), Status::Ok);
        const size_t k = keySizeBytes(t);
        EXPECT_EQ(pub.keyLen, k);
        EXPECT_EQ(toHex(pub.exponentView()), "010001");
        // PKCS#1 v1.5 signature built with the core helpers, checked by OpenSSL.
        std::vector<uint8_t> payload(digestInfoPrefix(HashAlg::Sha256).begin(),
                                     digestInfoPrefix(HashAlg::Sha256).end());
        uint8_t h[32];
        hashOnce(HashAlg::Sha256, ByteView::fromString("doc"), h);
        payload.insert(payload.end(), h, h + 32);
        std::vector<uint8_t> em(k), sig(k), back;
        ASSERT_EQ(pkcs1Type1Pad(view(payload), em.data(), k), Status::Ok);
        size_t len = sig.size();
        ASSERT_EQ(se.rsaPrivate(kId, view(em), sig.data(), len), Status::Ok);
        EXPECT_EQ(len, k);
        ASSERT_TRUE(host::rsaPublic(pub, ByteView(sig.data(), len), back));
        EXPECT_EQ(toHex(back), toHex(em));
    }
}

TEST(SoftSe, RsaPrivateErrors) {
    SoftSecureElement se;
    se.generate(kId, KeyType::Rsa1024);
    std::vector<uint8_t> in(128, 0xFF), out(128);  // in >= n.
    size_t len = out.size();
    EXPECT_EQ(se.rsaPrivate(kId, view(in), out.data(), len), Status::InvalidArgument);
    std::vector<uint8_t> shortIn(127, 1);
    EXPECT_EQ(se.rsaPrivate(kId, view(shortIn), out.data(), len), Status::InvalidArgument);
    in.assign(128, 0);
    in[127] = 2;
    len = 64;
    EXPECT_EQ(se.rsaPrivate(kId, view(in), out.data(), len), Status::BufferTooSmall);
    se.generate(kId2, KeyType::EcP256);
    len = out.size();
    EXPECT_EQ(se.rsaPrivate(kId2, view(in), out.data(), len), Status::InvalidArgument);
}

namespace {

std::vector<uint8_t> bnHex(BIGNUM* b, size_t n = 0) {
    std::vector<uint8_t> v(n ? n : static_cast<size_t>(BN_num_bytes(b)));
    BN_bn2binpad(b, v.data(), static_cast<int>(v.size()));
    return v;
}

/** Generate p, q (512-bit primes) and the CRT parts with plain BIGNUM code. */
struct RsaParts {
    std::vector<uint8_t> e, p, q, dp, dq, qinv;
};
RsaParts makeParts() {
    RsaParts r;
    BN_CTX* ctx = BN_CTX_new();
    BIGNUM *p = BN_new(), *q = BN_new(), *e = BN_new(), *p1 = BN_new(), *q1 = BN_new(), *phi = BN_new(),
           *d = BN_new(), *dp = BN_new(), *dq = BN_new(), *qi = BN_new();
    BN_set_word(e, 65537);
    do {
        BN_generate_prime_ex(p, 512, 0, nullptr, nullptr, nullptr);
        BN_generate_prime_ex(q, 512, 0, nullptr, nullptr, nullptr);
        BN_sub(p1, p, BN_value_one());
        BN_sub(q1, q, BN_value_one());
        BN_mul(phi, p1, q1, ctx);
        BIGNUM* n = BN_new();
        BN_mul(n, p, q, ctx);
        bool good = BN_num_bits(n) == 1024 && BN_mod_inverse(d, e, phi, ctx) != nullptr;
        BN_free(n);
        if (good) break;
    } while (true);
    BN_mod(dp, d, p1, ctx);
    BN_mod(dq, d, q1, ctx);
    BN_mod_inverse(qi, q, p, ctx);
    r.e = bnHex(e);
    r.p = bnHex(p);
    r.q = bnHex(q);
    r.dp = bnHex(dp);
    r.dq = bnHex(dq);
    r.qinv = bnHex(qi);
    for (BIGNUM* b : {p, q, e, p1, q1, phi, d, dp, dq, qi}) BN_clear_free(b);
    BN_CTX_free(ctx);
    return r;
}

void checkRsaWorks(SoftSecureElement& se, ObjectId id) {
    PublicKey pub;
    ASSERT_EQ(se.publicKey(id, pub), Status::Ok);
    std::vector<uint8_t> in(pub.keyLen, 0x00), out(pub.keyLen), back;
    in[1] = 0x42;
    in[pub.keyLen - 1] = 0x99;
    size_t len = out.size();
    ASSERT_EQ(se.rsaPrivate(id, view(in), out.data(), len), Status::Ok);
    ASSERT_TRUE(host::rsaPublic(pub, ByteView(out.data(), len), back));
    EXPECT_EQ(toHex(back), toHex(in));
}

}  // namespace

TEST(SoftSe, RsaImportFromEpq) {
    RsaParts r = makeParts();
    SoftSecureElement se;
    PrivateKeyMaterial m;
    m.type = KeyType::Rsa1024;
    m.e = view(r.e);
    m.p = view(r.p);
    m.q = view(r.q);
    ASSERT_EQ(se.importPrivate(kId, m), Status::Ok);
    checkRsaWorks(se, kId);
}

TEST(SoftSe, RsaImportPivStyleWithoutE) {
    RsaParts r = makeParts();
    SoftSecureElement se;
    PrivateKeyMaterial m;
    m.type = KeyType::Rsa1024;
    m.p = view(r.p);
    m.q = view(r.q);
    m.dp = view(r.dp);
    m.dq = view(r.dq);
    m.qinv = view(r.qinv);
    ASSERT_EQ(se.importPrivate(kId, m), Status::Ok);
    checkRsaWorks(se, kId);
    PublicKey pub;
    se.publicKey(kId, pub);
    EXPECT_EQ(toHex(pub.exponentView()), "010001");
    // Inconsistent CRT parts are rejected.
    std::vector<uint8_t> badDp = r.dp;
    badDp.back() ^= 1;
    m.dp = view(badDp);
    EXPECT_EQ(se.importPrivate(kId2, m), Status::InvalidArgument);
    EXPECT_FALSE(se.exists(kId2));
}

TEST(SoftSe, RsaImportErrors) {
    RsaParts r = makeParts();
    SoftSecureElement se;
    PrivateKeyMaterial m;
    m.type = KeyType::Rsa2048;  // Size mismatch.
    m.e = view(r.e);
    m.p = view(r.p);
    m.q = view(r.q);
    EXPECT_EQ(se.importPrivate(kId, m), Status::InvalidArgument);
    m.type = KeyType::Rsa1024;
    m.q = ByteView();
    EXPECT_EQ(se.importPrivate(kId, m), Status::InvalidArgument);
}

TEST(SoftSe, EcImportKnownVector) {
    // RFC 6979 A.2.5 P-256 key: x and the resulting public point Ux, Uy.
    SoftSecureElement se;
    std::vector<uint8_t> x = hex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
    PrivateKeyMaterial m;
    m.type = KeyType::EcP256;
    m.scalar = view(x);
    ASSERT_EQ(se.importPrivate(kId, m), Status::Ok);
    PublicKey pub;
    ASSERT_EQ(se.publicKey(kId, pub), Status::Ok);
    EXPECT_EQ(toHex(pub.keyView()),
              "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
              "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299");
    // Scalar out of range: zero, and >= n.
    std::vector<uint8_t> zero(32, 0), big(32, 0xFF), tooLong(33, 1);
    m.scalar = view(zero);
    EXPECT_EQ(se.importPrivate(kId2, m), Status::InvalidArgument);
    m.scalar = view(big);
    EXPECT_EQ(se.importPrivate(kId2, m), Status::InvalidArgument);
    m.scalar = view(tooLong);
    EXPECT_EQ(se.importPrivate(kId2, m), Status::InvalidArgument);
    std::vector<uint8_t> shortEd(31, 1);
    m.type = KeyType::Ed25519;
    m.scalar = view(shortEd);
    EXPECT_EQ(se.importPrivate(kId2, m), Status::InvalidArgument);
}

TEST(SoftSe, HmacSecrets) {
    SoftSecureElement se(seeded(7));
    std::vector<uint8_t> key(20, 0x0b);
    ASSERT_EQ(se.importSecret(kId, view(key)), Status::Ok);
    EXPECT_EQ(se.typeOf(kId), KeyType::HmacKey);
    uint8_t mac[32];
    ASSERT_EQ(se.hmacSha256(kId, ByteView::fromString("Hi There"), mac), Status::Ok);
    EXPECT_EQ(toHex(mac, 32), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    ASSERT_EQ(se.hmacSha256(kId, ByteView(), mac), Status::Ok);
    uint8_t core[32];
    hmacSha256(view(key), ByteView(), core);
    EXPECT_EQ(toHex(mac, 32), toHex(core, 32));
    PublicKey pub;
    EXPECT_EQ(se.publicKey(kId, pub), Status::InvalidArgument);
    ASSERT_EQ(se.generate(kId2, KeyType::HmacKey), Status::Ok);
    EXPECT_EQ(se.hmacSha256(kId2, ByteView::fromString("x"), mac), Status::Ok);
    EXPECT_EQ(se.importSecret(kId2, ByteView()), Status::InvalidArgument);
    se.generate(kId2, KeyType::EcP256);
    EXPECT_EQ(se.hmacSha256(kId2, ByteView::fromString("x"), mac), Status::InvalidArgument);
    EXPECT_EQ(se.hmacSha256(oid::kBase, ByteView::fromString("x"), mac), Status::NotFound);
}

TEST(SoftSe, Counters) {
    SoftSecureElement se;
    uint32_t v = 0;
    ASSERT_EQ(se.counterIncrement(oid::kFidoCounter, v), Status::Ok);
    EXPECT_EQ(v, 1u);
    ASSERT_EQ(se.counterIncrement(oid::kFidoCounter, v), Status::Ok);
    EXPECT_EQ(v, 2u);
    EXPECT_TRUE(se.exists(oid::kFidoCounter));
    EXPECT_EQ(se.typeOf(oid::kFidoCounter), KeyType::None);
    se.generate(kId, KeyType::EcP256);
    EXPECT_EQ(se.counterIncrement(kId, v), Status::InvalidArgument);
    ASSERT_EQ(se.erase(oid::kFidoCounter), Status::Ok);
    se.counterIncrement(oid::kFidoCounter, v);
    EXPECT_EQ(v, 1u);
}

TEST(SoftSe, ObjectLifecycle) {
    SoftSecureElement se;
    EXPECT_EQ(se.begin(), Status::Ok);
    EXPECT_FALSE(se.exists(kId));
    EXPECT_EQ(se.typeOf(kId), KeyType::None);
    EXPECT_EQ(se.erase(kId), Status::NotFound);
    PublicKey pub;
    EXPECT_EQ(se.publicKey(kId, pub), Status::NotFound);
    se.generate(kId, KeyType::EcP256);
    se.generate(kId, KeyType::EcP384);  // Replace.
    EXPECT_EQ(se.typeOf(kId), KeyType::EcP384);
    EXPECT_EQ(se.objectCount(), 1u);
    EXPECT_EQ(se.generate(kId2, KeyType::None), Status::NotSupported);
    se.generate(kId2, KeyType::HmacKey);
    ASSERT_EQ(se.wipeAll(), Status::Ok);
    EXPECT_EQ(se.objectCount(), 0u);
}

TEST(SoftSe, MaxObjects) {
    SoftSecureElement::Options o;
    o.maxObjects = 2;
    o.seed = 9;
    SoftSecureElement se(o);
    EXPECT_EQ(se.generate(1, KeyType::HmacKey), Status::Ok);
    EXPECT_EQ(se.generate(2, KeyType::EcP256), Status::Ok);
    EXPECT_EQ(se.generate(3, KeyType::EcP256), Status::NoSpace);
    EXPECT_EQ(se.importSecret(3, ByteView::fromString("k")), Status::NoSpace);
    uint32_t v;
    EXPECT_EQ(se.counterIncrement(3, v), Status::NoSpace);
    EXPECT_EQ(se.generate(2, KeyType::EcP384), Status::Ok);  // Replace is fine.
}

TEST(SoftSe, UniqueIdAndRandom) {
    SoftSecureElement se;
    uint8_t id[32];
    size_t len = sizeof id;
    ASSERT_EQ(se.uniqueId(id, len), Status::Ok);
    EXPECT_EQ(len, 18u);
    EXPECT_EQ(id[0], 0x04);
    len = 4;
    EXPECT_EQ(se.uniqueId(id, len), Status::BufferTooSmall);
    uint8_t a[64] = {0}, b[64] = {0};
    ASSERT_EQ(se.random(a, sizeof a), Status::Ok);
    ASSERT_EQ(se.random(b, sizeof b), Status::Ok);
    EXPECT_NE(toHex(a, 64), toHex(b, 64));
    EXPECT_EQ(se.random(a, 0), Status::Ok);
}

TEST(SoftSe, DeterministicSeed) {
    SoftSecureElement a(seeded(42)), b(seeded(42)), c(seeded(43));
    uint8_t ra[48], rb[48], rc[48];
    a.random(ra, sizeof ra);
    b.random(rb, sizeof rb);
    c.random(rc, sizeof rc);
    EXPECT_EQ(toHex(ra, 48), toHex(rb, 48));
    EXPECT_NE(toHex(ra, 48), toHex(rc, 48));
    for (KeyType t : {KeyType::EcP256, KeyType::EcP521, KeyType::EcSecp256k1, KeyType::Ed25519, KeyType::X25519}) {
        a.generate(kId, t);
        b.generate(kId, t);
        PublicKey pa, pb;
        a.publicKey(kId, pa);
        b.publicKey(kId, pb);
        EXPECT_EQ(toHex(pa.keyView()), toHex(pb.keyView())) << keyTypeName(t);
    }
    a.generate(kId2, KeyType::HmacKey);
    b.generate(kId2, KeyType::HmacKey);
    uint8_t ma[32], mb[32];
    a.hmacSha256(kId2, ByteView::fromString("m"), ma);
    b.hmacSha256(kId2, ByteView::fromString("m"), mb);
    EXPECT_EQ(toHex(ma, 32), toHex(mb, 32));
}

TEST(SoftSe, FaultInjection) {
    SoftSecureElement se(seeded(10));
    se.generate(kId, KeyType::EcP256);
    se.generate(kId2, KeyType::HmacKey);
    uint8_t buf[160];
    size_t len = sizeof buf;
    std::vector<uint8_t> dg(32, 7);
    PublicKey pub;
    uint32_t v;
    se.failNext(1);
    EXPECT_TRUE(se.supports(KeyType::EcP256));  // supports() never faults...
    EXPECT_EQ(se.begin(), Status::IoError);     // ...so the fault is still pending here.
    se.failNext(1);
    EXPECT_EQ(se.random(buf, 8), Status::IoError);
    se.failNext(1);
    EXPECT_EQ(se.uniqueId(buf, len), Status::IoError);
    se.failNext(1);
    EXPECT_FALSE(se.exists(kId));
    se.failNext(1);
    EXPECT_EQ(se.typeOf(kId), KeyType::None);
    se.failNext(1);
    EXPECT_EQ(se.publicKey(kId, pub), Status::IoError);
    se.failNext(1);
    EXPECT_EQ(se.ecdsaSign(kId, view(dg), SigFormat::Der, buf, len), Status::IoError);
    se.failNext(1);
    EXPECT_EQ(se.hmacSha256(kId2, view(dg), buf), Status::IoError);
    se.failNext(1);
    EXPECT_EQ(se.counterIncrement(oid::kFidoCounter, v), Status::IoError);
    EXPECT_FALSE(se.exists(oid::kFidoCounter));
    se.failNext(1);
    EXPECT_EQ(se.generate(kId, KeyType::EcP384), Status::IoError);
    EXPECT_EQ(se.typeOf(kId), KeyType::EcP256);  // Unchanged.
    se.failNext(1);
    EXPECT_EQ(se.erase(kId), Status::IoError);
    se.failNext(1);
    EXPECT_EQ(se.wipeAll(), Status::IoError);
    EXPECT_EQ(se.objectCount(), 2u);
    // Two faults consume two operations, then everything works again.
    se.failNext(2);
    EXPECT_EQ(se.random(buf, 1), Status::IoError);
    EXPECT_EQ(se.random(buf, 1), Status::IoError);
    EXPECT_EQ(se.random(buf, 1), Status::Ok);
    se.failNext(1);
    EXPECT_EQ(se.ed25519Sign(kId, view(dg), buf), Status::IoError);
    se.failNext(1);
    len = sizeof buf;
    EXPECT_EQ(se.ecdh(kId, view(dg), buf, len), Status::IoError);
    se.failNext(1);
    EXPECT_EQ(se.rsaPrivate(kId, view(dg), buf, len), Status::IoError);
    se.failNext(1);
    EXPECT_EQ(se.importSecret(kId, view(dg)), Status::IoError);
    se.failNext(1);
    PrivateKeyMaterial m;
    m.type = KeyType::HmacKey;
    m.scalar = view(dg);
    EXPECT_EQ(se.importPrivate(kId, m), Status::IoError);
    EXPECT_EQ(se.typeOf(kId), KeyType::EcP256);
}

TEST(SoftSe, SaveAndLoad) {
    const std::string path = ::testing::TempDir() + "ahsm_soft_se_test.bin";
    SoftSecureElement a(seeded(11));
    a.generate(1, KeyType::EcP256);
    a.generate(2, KeyType::Ed25519);
    a.generate(3, KeyType::Rsa1024);
    a.generate(4, KeyType::HmacKey);
    a.generate(5, KeyType::X25519);
    a.generate(6, KeyType::EcBrainpoolP384r1);
    uint32_t v;
    a.counterIncrement(7, v);
    a.counterIncrement(7, v);
    ASSERT_EQ(a.saveTo(path), Status::Ok);

    SoftSecureElement b(seeded(11));
    ASSERT_EQ(b.loadFrom(path), Status::Ok);
    EXPECT_EQ(b.objectCount(), 7u);
    for (ObjectId id : {1u, 2u, 3u, 5u, 6u}) {
        PublicKey pa, pb;
        ASSERT_EQ(a.publicKey(id, pa), Status::Ok);
        ASSERT_EQ(b.publicKey(id, pb), Status::Ok) << id;
        EXPECT_EQ(pa.type, pb.type);
        EXPECT_EQ(toHex(pa.keyView()), toHex(pb.keyView()));
    }
    uint8_t ma[32], mb[32];
    a.hmacSha256(4, ByteView::fromString("x"), ma);
    b.hmacSha256(4, ByteView::fromString("x"), mb);
    EXPECT_EQ(toHex(ma, 32), toHex(mb, 32));
    b.counterIncrement(7, v);
    EXPECT_EQ(v, 3u);
    // The DRBG continues where it stopped.
    uint8_t ra[16], rb[16];
    a.random(ra, sizeof ra);
    b.random(rb, sizeof rb);
    EXPECT_EQ(toHex(ra, 16), toHex(rb, 16));

    EXPECT_EQ(b.loadFrom(path + ".missing"), Status::NotFound);
    FILE* f = fopen(path.c_str(), "wb");
    fputs("garbage", f);
    fclose(f);
    EXPECT_EQ(b.loadFrom(path), Status::Corrupted);
    EXPECT_EQ(b.objectCount(), 7u);  // Failed load keeps the current table.
    std::remove(path.c_str());
}
