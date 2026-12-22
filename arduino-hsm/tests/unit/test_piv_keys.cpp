// SPDX-License-Identifier: MIT
// PIV applet: GENERATE, GENERAL AUTHENTICATE with slot keys (sign, decrypt,
// ECDH), IMPORT KEY, GET METADATA, MOVE / DELETE KEY.
#include <openssl/core_names.h>
#include <openssl/rsa.h>

#include "ahsm/crypto/asn1.h"
#include "ahsm/crypto/hash.h"
#include "test_piv_helpers.h"

namespace ahsm {
namespace test {
namespace {

Bytes sha256(const Bytes& m) {
    Bytes h(32);
    Sha256::hash(view(m), h.data());
    return h;
}

Bytes sha384(const Bytes& m) {
    Bytes h(48);
    Sha512::hash384(view(m), h.data());
    return h;
}

/** EMSA-PKCS1-v1_5 encoding of SHA-256(m) for a modulus of @p k bytes. */
Bytes pkcs1Sha256(const Bytes& m, size_t k) {
    Bytes payload(digestInfoPrefix(HashAlg::Sha256).begin(), digestInfoPrefix(HashAlg::Sha256).end());
    Bytes h = sha256(m);
    payload.insert(payload.end(), h.begin(), h.end());
    Bytes em(k);
    EXPECT_EQ(Status::Ok, pkcs1Type1Pad(view(payload), em.data(), k));
    return em;
}

struct AlgCase {
    uint8_t alg;
    KeyType type;
};

class PivKeyTest : public PivTest {
protected:
    void SetUp() override {
        PivTest::SetUp();
        ASSERT_EQ(0x9000, authenticate());
        ASSERT_EQ(0x9000, verifyPin("123456"));
    }

    /** Generate in @p slot and check that the key signs / agrees correctly. */
    void exerciseKey(uint8_t slot, uint8_t alg, KeyType type, const Bytes& fields) {
        PublicKey pub = toPublicKey(type, fields);
        const Bytes msg = {'a', 'r', 'd', 'u', 'i', 'n', 'o', '-', 'h', 's', 'm'};
        uint16_t sw = 0;
        if (isRsa(type)) {
            EXPECT_EQ(keySizeBytes(type), pub.keyLen);
            EXPECT_EQ(hex("010001"), Bytes(pub.exponent, pub.exponent + pub.exponentLen));
            Bytes em = pkcs1Sha256(msg, keySizeBytes(type));
            Bytes sig = useKey(slot, alg, em, false, &sw);
            ASSERT_EQ(0x9000, sw);
            ASSERT_EQ(keySizeBytes(type), sig.size());
            std::vector<uint8_t> back;
            ASSERT_TRUE(host::rsaPublic(pub, view(sig), back));
            EXPECT_EQ(em, back);
        } else if (type == KeyType::Ed25519) {
            ASSERT_EQ(32u, pub.keyLen);
            Bytes sig = useKey(slot, alg, msg, false, &sw);
            ASSERT_EQ(0x9000, sw);
            EXPECT_TRUE(host::verifyEd25519(pub, view(msg), view(sig)));
        } else if (type == KeyType::X25519) {
            ASSERT_EQ(32u, pub.keyLen);
            std::vector<uint8_t> priv, peer, expected;
            ASSERT_TRUE(host::makeEcKeyPair(type, priv, peer));
            Bytes secret = useKey(slot, alg, peer, true, &sw);
            ASSERT_EQ(0x9000, sw);
            ASSERT_TRUE(host::ecdhRaw(type, view(priv), pub.keyView(), expected));
            EXPECT_EQ(expected, secret);
        } else {
            ASSERT_EQ(1 + 2 * keySizeBytes(type), pub.keyLen);
            Bytes digest = type == KeyType::EcP256 ? sha256(msg) : sha384(msg);
            Bytes sig = useKey(slot, alg, digest, false, &sw);
            ASSERT_EQ(0x9000, sw);
            EXPECT_TRUE(host::verifyEcdsa(pub, view(digest), view(sig)));
            // ECDH with the same slot (YubiKey allows both uses of EC keys).
            std::vector<uint8_t> priv, peer, expected;
            ASSERT_TRUE(host::makeEcKeyPair(type, priv, peer));
            Bytes secret = useKey(slot, alg, peer, true, &sw);
            ASSERT_EQ(0x9000, sw);
            ASSERT_TRUE(host::ecdhRaw(type, view(priv), pub.keyView(), expected));
            EXPECT_EQ(expected, secret);
            EXPECT_EQ(keySizeBytes(type), secret.size());
        }
    }
};

const AlgCase kFastAlgs[] = {{0x11, KeyType::EcP256}, {0x14, KeyType::EcP384}, {0xE0, KeyType::Ed25519},
                             {0xE1, KeyType::X25519}, {0x06, KeyType::Rsa1024}, {0x07, KeyType::Rsa2048}};

TEST_F(PivKeyTest, GenerateAndUseEveryFastAlgorithm) {
    for (const AlgCase& c : kFastAlgs) {
        SCOPED_TRACE(keyTypeName(c.type));
        uint16_t sw = 0;
        Bytes fields = generate(0x9A, c.alg, 0, 0, &sw);
        ASSERT_EQ(0x9000, sw);
        exerciseKey(0x9A, c.alg, c.type, fields);
        // Metadata reflects the key.
        RApdu m = metadata(0x9A);
        ASSERT_EQ(0x9000, m.sw);
        EXPECT_EQ(Bytes{c.alg}, findTlv(m.data, 0x01));
        EXPECT_EQ(hex("0201"), findTlv(m.data, 0x02));  // 9A default: PIN once, no touch.
        EXPECT_EQ(hex("01"), findTlv(m.data, 0x03));    // Generated.
        EXPECT_EQ(fields, findTlv(m.data, 0x04));
    }
}

TEST_F(PivKeyTest, GenerateLargeRsa) {
    for (const AlgCase& c : {AlgCase{0x05, KeyType::Rsa3072}, AlgCase{0x16, KeyType::Rsa4096}}) {
        SCOPED_TRACE(keyTypeName(c.type));
        uint16_t sw = 0;
        Bytes fields = generate(0x9D, c.alg, 0, 0, &sw);
        ASSERT_EQ(0x9000, sw);
        exerciseKey(0x9D, c.alg, c.type, fields);
    }
}

TEST_F(PivKeyTest, RsaDecryption) {
    uint16_t sw = 0;
    PublicKey pub = toPublicKey(KeyType::Rsa2048, generate(0x9D, 0x07, 0, 0, &sw));
    ASSERT_EQ(0x9000, sw);
    // Host encrypts with PKCS#1 v1.5 type 2; the card does the raw operation.
    Bytes block(256, 0x5A);
    block[0] = 0x00;
    block[1] = 0x02;
    block[200] = 0x00;
    std::vector<uint8_t> ct;
    ASSERT_TRUE(host::rsaPublic(pub, view(block), ct));
    Bytes pt = useKey(0x9D, 0x07, ct, false, &sw);
    ASSERT_EQ(0x9000, sw);
    EXPECT_EQ(block, pt);
    ByteView msg;
    ASSERT_EQ(Status::Ok, pkcs1Type2Unpad(view(pt), msg));
    EXPECT_EQ(55u, msg.size());
}

TEST_F(PivKeyTest, GenerateInEverySlot) {
    for (uint8_t slot : std::vector<uint8_t>{0x9A, 0x9C, 0x9D, 0x9E, 0x82, 0x8F, 0x95}) {
        SCOPED_TRACE(int(slot));
        uint16_t sw = 0;
        generate(slot, 0x11, 1, 1, &sw);  // PIN never, touch never.
        EXPECT_EQ(0x9000, sw);
        useKey(slot, 0x11, Bytes(32, 3), false, &sw);
        EXPECT_EQ(0x9000, sw);
    }
    uint16_t sw = 0;
    generate(0x9B, 0x11, 0, 0, &sw);
    EXPECT_EQ(0x6A86, sw);
    generate(0x81, 0x11, 0, 0, &sw);
    EXPECT_EQ(0x6A86, sw);
    generate(0x96, 0x11, 0, 0, &sw);
    EXPECT_EQ(0x6A86, sw);
}

TEST_F(PivKeyTest, GenerateRequiresManagementKey) {
    ASSERT_EQ(0x9000, select().sw);
    uint16_t sw = 0;
    generate(0x9A, 0x11, 0, 0, &sw);
    EXPECT_EQ(0x6982, sw);
    EXPECT_EQ(0x6A88, metadata(0x9A).sw);
}

TEST_F(PivKeyTest, GenerateMalformed) {
    EXPECT_EQ(0x6A80, send(0x47, 0x00, 0x9A, tlv(0xAC, tlv(0x80, hex("99")))).sw);  // Unknown alg.
    EXPECT_EQ(0x6A80, send(0x47, 0x00, 0x9A, tlv(0xAC, tlv(0x81, hex("11")))).sw);  // No 80.
    EXPECT_EQ(0x6A80, send(0x47, 0x00, 0x9A, tlv(0xAD, tlv(0x80, hex("11")))).sw);
    EXPECT_EQ(0x6A80, send(0x47, 0x00, 0x9A, tlv(0xAC, tlv(0x80, hex("1111")))).sw);
    EXPECT_EQ(0x6A80, send(0x47, 0x00, 0x9A, hex("AC0380")).sw);
    EXPECT_EQ(0x6A86, send(0x47, 0x01, 0x9A, tlv(0xAC, tlv(0x80, hex("11")))).sw);
    uint16_t sw = 0;
    generate(0x9A, 0x11, 4, 0, &sw);  // MATCH_ONCE: no biometrics.
    EXPECT_EQ(0x6A80, sw);
    generate(0x9A, 0x11, 0, 4, &sw);
    EXPECT_EQ(0x6A80, sw);
}

TEST_F(PivKeyTest, UnsupportedAlgorithmIsRejected) {
    host::SoftSecureElement::Options o = TestEnv::makeOptions();
    o.ed25519 = false;
    o.x25519 = false;
    o.rsa4096 = false;
    host::SoftSecureElement se(o);
    se.begin();
    RamStorage storage;
    SealedStorage sealed(storage, se);
    ASSERT_EQ(Status::Ok, sealed.begin());
    PivApplet p(se, sealed, *touch, identity);
    ASSERT_EQ(Status::Ok, p.begin());
    ApduDispatcher dd;
    dd.add(&p);
    RApdu sel = transmit(dd, apdu(0x00, 0xA4, 0x04, 0x00, pivAid()));
    ASSERT_EQ(0x9000, sel.sw);
    Bytes ac = findTlv(findTlv(sel.data, 0x61), 0xAC);
    const Bytes ed = hex("80 01 E0");
    EXPECT_EQ(ac.end(), std::search(ac.begin(), ac.end(), ed.begin(), ed.end()));
    // Authenticate on the second dispatcher.
    d = ApduDispatcher();
    d.add(&p);
    ASSERT_EQ(0x9000, select().sw);
    ASSERT_EQ(0x9000, authenticate());
    uint16_t sw = 0;
    generate(0x9A, 0xE0, 0, 0, &sw);
    EXPECT_EQ(0x6A80, sw);
    generate(0x9A, 0x16, 0, 0, &sw);
    EXPECT_EQ(0x6A80, sw);
    EXPECT_EQ(0x6A86, send(0xFE, 0xE1, 0x9A, tlv(0x08, Bytes(32, 1))).sw);
}

TEST_F(PivKeyTest, SignErrors) {
    uint16_t sw = 0;
    useKey(0x9A, 0x11, Bytes(32, 1), false, &sw);
    EXPECT_EQ(0x6A80, sw);  // No key in the slot.
    generate(0x9A, 0x11, 0, 0, &sw);
    ASSERT_EQ(0x9000, sw);
    useKey(0x9A, 0x14, Bytes(48, 1), false, &sw);
    EXPECT_EQ(0x6A86, sw);  // Algorithm mismatch.
    useKey(0x9A, 0x11, Bytes(65, 1), false, &sw);
    EXPECT_EQ(0x6A80, sw);  // Digest too long.
    useKey(0x9A, 0x11, Bytes(), false, &sw);
    EXPECT_EQ(0x6A80, sw);
    useKey(0x9A, 0x11, Bytes(64, 4), true, &sw);
    EXPECT_EQ(0x6A80, sw);  // ECDH point without 04 prefix / wrong length.
    // Missing the 82 placeholder.
    EXPECT_EQ(0x6A80, send(0x87, 0x11, 0x9A, tlv(0x7C, tlv(0x81, Bytes(32, 1)))).sw);
    // Both 81 and 85.
    EXPECT_EQ(0x6A80,
              send(0x87, 0x11, 0x9A, tlv(0x7C, cat(tlv(0x82), cat(tlv(0x81, Bytes(32, 1)), tlv(0x85, Bytes(65, 4))))))
                  .sw);
    EXPECT_EQ(0x6A86, send(0x87, 0x11, 0x80, tlv(0x7C, cat(tlv(0x82), tlv(0x81, Bytes(32, 1))))).sw);

    generate(0x9C, 0x07, 1, 0, &sw);
    ASSERT_EQ(0x9000, sw);
    useKey(0x9C, 0x07, Bytes(255, 1), false, &sw);
    EXPECT_EQ(0x6A80, sw);  // RSA input must be the modulus length.
    Bytes tooBig(256, 0xFF);
    useKey(0x9C, 0x07, tooBig, false, &sw);
    EXPECT_EQ(0x6A80, sw);  // Input >= modulus.

    generate(0x9D, 0xE1, 1, 0, &sw);
    useKey(0x9D, 0xE1, Bytes(32, 9), false, &sw);
    EXPECT_EQ(0x6A80, sw);  // X25519 cannot sign.
    generate(0x9E, 0xE0, 1, 0, &sw);
    useKey(0x9E, 0xE0, Bytes(32, 9), true, &sw);
    EXPECT_EQ(0x6A80, sw);  // Ed25519 cannot agree.
}

TEST_F(PivKeyTest, ShortDigestIsAcceptedForEcdsa) {
    uint16_t sw = 0;
    PublicKey pub = toPublicKey(KeyType::EcP384, generate(0x9A, 0x14, 0, 0, &sw));
    Bytes digest = sha256({1, 2, 3});
    Bytes sig = useKey(0x9A, 0x14, digest, false, &sw);
    ASSERT_EQ(0x9000, sw);
    EXPECT_TRUE(host::verifyEcdsa(pub, view(digest), view(sig)));
}

TEST_F(PivKeyTest, LargeEd25519MessageViaChaining) {
    uint16_t sw = 0;
    PublicKey pub = toPublicKey(KeyType::Ed25519, generate(0x9C, 0xE0, 1, 0, &sw));
    Bytes msg(1500);
    for (size_t i = 0; i < msg.size(); ++i) msg[i] = static_cast<uint8_t>(i);
    RApdu r = sendChained(0x87, 0xE0, 0x9C, tlv(0x7C, cat(tlv(0x82), tlv(0x81, msg))));
    ASSERT_EQ(0x9000, r.sw);
    Bytes sig = findTlv(findTlv(r.data, 0x7C), 0x82);
    EXPECT_TRUE(host::verifyEd25519(pub, view(msg), view(sig)));
}

// ---- Import --------------------------------------------------------------------------

Bytes bnBytes(const EVP_PKEY* k, const char* name, size_t len) {
    BIGNUM* bn = nullptr;
    EXPECT_EQ(1, EVP_PKEY_get_bn_param(k, name, &bn));
    Bytes out(len);
    EXPECT_EQ(static_cast<int>(len), BN_bn2binpad(bn, out.data(), static_cast<int>(len)));
    BN_clear_free(bn);
    return out;
}

TEST_F(PivKeyTest, ImportRsa2048) {
    EvpKey k;
    k.pkey = EVP_RSA_gen(2048);
    ASSERT_NE(nullptr, k.pkey);
    Bytes data = tlv(0x01, bnBytes(k.pkey, OSSL_PKEY_PARAM_RSA_FACTOR1, 128));
    data = cat(data, tlv(0x02, bnBytes(k.pkey, OSSL_PKEY_PARAM_RSA_FACTOR2, 128)));
    data = cat(data, tlv(0x03, bnBytes(k.pkey, OSSL_PKEY_PARAM_RSA_EXPONENT1, 128)));
    data = cat(data, tlv(0x04, bnBytes(k.pkey, OSSL_PKEY_PARAM_RSA_EXPONENT2, 128)));
    data = cat(data, tlv(0x05, bnBytes(k.pkey, OSSL_PKEY_PARAM_RSA_COEFFICIENT1, 128)));
    data = cat(data, cat(tlv(0xAA, hex("01")), tlv(0xAB, hex("01"))));
    ASSERT_EQ(0x9000, sendChained(0xFE, 0x07, 0x9A, data).sw);

    RApdu m = metadata(0x9A);
    ASSERT_EQ(0x9000, m.sw);
    EXPECT_EQ(hex("07"), findTlv(m.data, 0x01));
    EXPECT_EQ(hex("0101"), findTlv(m.data, 0x02));
    EXPECT_EQ(hex("02"), findTlv(m.data, 0x03));  // Imported.
    Bytes fields = findTlv(m.data, 0x04);
    EXPECT_EQ(bnBytes(k.pkey, OSSL_PKEY_PARAM_RSA_N, 256), findTlv(fields, 0x81));
    exerciseKey(0x9A, 0x07, KeyType::Rsa2048, fields);
}

TEST_F(PivKeyTest, ImportEcAnd25519) {
    struct Case {
        uint8_t alg;
        KeyType type;
        uint8_t tag;
    } cases[] = {{0x11, KeyType::EcP256, 0x06},
                 {0x14, KeyType::EcP384, 0x06},
                 {0xE0, KeyType::Ed25519, 0x07},
                 {0xE1, KeyType::X25519, 0x08}};
    for (const Case& c : cases) {
        SCOPED_TRACE(keyTypeName(c.type));
        std::vector<uint8_t> priv, pub;
        ASSERT_TRUE(host::makeEcKeyPair(c.type, priv, pub));
        ASSERT_EQ(0x9000, send(0xFE, c.alg, 0x9E, tlv(c.tag, priv)).sw);
        RApdu m = metadata(0x9E);
        ASSERT_EQ(0x9000, m.sw);
        EXPECT_EQ(Bytes{c.alg}, findTlv(m.data, 0x01));
        EXPECT_EQ(hex("0101"), findTlv(m.data, 0x02));  // 9E default: PIN never.
        EXPECT_EQ(hex("02"), findTlv(m.data, 0x03));
        Bytes fields = findTlv(m.data, 0x04);
        EXPECT_EQ(pub, findTlv(fields, 0x86));
        exerciseKey(0x9E, c.alg, c.type, fields);
    }
}

TEST_F(PivKeyTest, ImportMalformed) {
    std::vector<uint8_t> priv, pub;
    ASSERT_TRUE(host::makeEcKeyPair(KeyType::EcP256, priv, pub));
    EXPECT_EQ(0x6A80, send(0xFE, 0x11, 0x9A, tlv(0x06, Bytes(priv.begin(), priv.end() - 1))).sw);  // Short.
    EXPECT_EQ(0x6A80, send(0xFE, 0x11, 0x9A, tlv(0x07, priv)).sw);                                 // Wrong tag.
    EXPECT_EQ(0x6A80, send(0xFE, 0x11, 0x9A, cat(tlv(0x06, priv), tlv(0x06, priv))).sw);          // Duplicate.
    EXPECT_EQ(0x6A80, send(0xFE, 0x11, 0x9A, cat(tlv(0x06, priv), tlv(0x99, hex("00")))).sw);
    EXPECT_EQ(0x6A80, send(0xFE, 0x11, 0x9A, cat(tlv(0x06, priv), tlv(0xAA, hex("09")))).sw);      // Policy.
    EXPECT_EQ(0x6A86, send(0xFE, 0x99, 0x9A, tlv(0x06, priv)).sw);
    EXPECT_EQ(0x6A86, send(0xFE, 0x11, 0x9B, tlv(0x06, priv)).sw);
    EXPECT_EQ(0x6A80, send(0xFE, 0x07, 0x9A, tlv(0x01, Bytes(128, 1))).sw);  // RSA parts missing.
    EXPECT_EQ(0x6A80, send(0xFE, 0x11, 0x9A, tlv(0x06, Bytes(32, 0))).sw);    // Scalar zero.
    EXPECT_EQ(0x6A88, metadata(0x9A).sw);
    ASSERT_EQ(0x9000, select().sw);
    EXPECT_EQ(0x6982, send(0xFE, 0x11, 0x9A, tlv(0x06, priv)).sw);
}

TEST_F(PivKeyTest, ImportRsaWithWrongSizeIsRejected) {
    EvpKey k;
    k.pkey = EVP_RSA_gen(1024);
    ASSERT_NE(nullptr, k.pkey);
    Bytes data;
    const char* names[] = {OSSL_PKEY_PARAM_RSA_FACTOR1, OSSL_PKEY_PARAM_RSA_FACTOR2, OSSL_PKEY_PARAM_RSA_EXPONENT1,
                           OSSL_PKEY_PARAM_RSA_EXPONENT2, OSSL_PKEY_PARAM_RSA_COEFFICIENT1};
    for (int i = 0; i < 5; ++i) data = cat(data, tlv(static_cast<uint32_t>(i + 1), bnBytes(k.pkey, names[i], 64)));
    // A 1024-bit key announced as RSA2048.
    EXPECT_EQ(0x6A80, send(0xFE, 0x07, 0x9A, data).sw);
    EXPECT_EQ(0x6A88, metadata(0x9A).sw);
    EXPECT_EQ(0x9000, send(0xFE, 0x06, 0x9A, data).sw);
}

TEST_F(PivKeyTest, KeysAndPoliciesPersist) {
    uint16_t sw = 0;
    Bytes fields = generate(0x9C, 0x11, 2, 3, &sw);
    ASSERT_EQ(0x9000, sw);
    reboot();
    RApdu m = metadata(0x9C);
    ASSERT_EQ(0x9000, m.sw);
    EXPECT_EQ(hex("0203"), findTlv(m.data, 0x02));
    EXPECT_EQ(fields, findTlv(m.data, 0x04));
}

TEST_F(PivKeyTest, MoveAndDeleteKey) {
    uint16_t sw = 0;
    Bytes fields = generate(0x9A, 0x11, 1, 0, &sw);
    ASSERT_EQ(0x9000, sw);
    ASSERT_EQ(0x9000, send(0xF6, 0x85, 0x9A).sw);  // Move 9A -> 85.
    EXPECT_EQ(0x6A88, metadata(0x9A).sw);
    RApdu m = metadata(0x85);
    ASSERT_EQ(0x9000, m.sw);
    EXPECT_EQ(fields, findTlv(m.data, 0x04));
    exerciseKey(0x85, 0x11, KeyType::EcP256, fields);

    // A new key in 9A must not clobber the moved one.
    Bytes fields2 = generate(0x9A, 0x11, 1, 0, &sw);
    ASSERT_EQ(0x9000, sw);
    EXPECT_NE(fields, fields2);
    EXPECT_EQ(fields, findTlv(metadata(0x85).data, 0x04));
    exerciseKey(0x9A, 0x11, KeyType::EcP256, fields2);
    reboot();
    ASSERT_EQ(0x9000, authenticate());
    EXPECT_EQ(fields, findTlv(metadata(0x85).data, 0x04));

    // Overwrite 85 with 9A.
    ASSERT_EQ(0x9000, send(0xF6, 0x85, 0x9A).sw);
    EXPECT_EQ(fields2, findTlv(metadata(0x85).data, 0x04));

    // Delete.
    ASSERT_EQ(0x9000, send(0xF6, 0xFF, 0x85).sw);
    EXPECT_EQ(0x6A88, metadata(0x85).sw);
    EXPECT_EQ(0x6A80, send(0xF6, 0xFF, 0x85).sw);  // Already empty.
    EXPECT_EQ(0x6A86, send(0xF6, 0xFF, 0xF9).sw);  // Attestation key is protected.
    EXPECT_EQ(0x6A86, send(0xF6, 0xF9, 0x9A).sw);
    EXPECT_EQ(0x6A86, send(0xF6, 0x9B, 0x9A).sw);
    ASSERT_EQ(0x9000, select().sw);
    EXPECT_EQ(0x6982, send(0xF6, 0xFF, 0x9A).sw);
}

TEST_F(PivKeyTest, SecureElementFailures) {
    uint16_t sw = 0;
    env.se.failNext(1);
    generate(0x9A, 0x11, 1, 0, &sw);
    EXPECT_NE(0x9000, sw);
    EXPECT_EQ(0x6A88, metadata(0x9A).sw);

    generate(0x9A, 0x11, 1, 0, &sw);
    ASSERT_EQ(0x9000, sw);
    env.se.failNext(1);
    useKey(0x9A, 0x11, Bytes(32, 1), false, &sw);
    EXPECT_EQ(0x6581, sw);
    useKey(0x9A, 0x11, Bytes(32, 1), false, &sw);
    EXPECT_EQ(0x9000, sw);

    env.se.failNext(1);
    EXPECT_NE(0x9000, metadata(0x9A).sw);
}

TEST_F(PivKeyTest, StorageFailureOnGenerate) {
    uint16_t sw = 0;
    env.storage.failPutAfter(1);
    generate(0x9A, 0x11, 1, 0, &sw);
    EXPECT_NE(0x9000, sw);
    env.storage.failPutAfter(0);
    reboot();
    EXPECT_EQ(0x6A88, metadata(0x9A).sw);
}

}  // namespace
}  // namespace test
}  // namespace ahsm
