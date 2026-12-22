// SPDX-License-Identifier: MIT
// Credential ID wrapping, key derivation, resident records and the
// attestation certificate builder.
#include <gtest/gtest.h>

#include "ahsm/fido/attestation.h"
#include "ahsm/fido/cose.h"
#include "ahsm/fido/credential.h"
#include "fakes.h"
#include "test_fido_util.h"

namespace ahsm {
namespace fido {
namespace {

using test::Bytes;
using test::sha256;
using test::view;

class CredentialTest : public ::testing::Test {
protected:
    CredentialTest() : store(env.se, env.sealed) {}
    void SetUp() override { ASSERT_EQ(store.begin(), Status::Ok); }

    Bytes wrap(const CredentialInfo& info, const Bytes& rpHash) {
        Bytes id(credid::kMaxSize);
        size_t len = 0;
        EXPECT_EQ(store.wrap(info, view(rpHash), id.data(), len), Status::Ok);
        id.resize(len);
        return id;
    }

    test::TestEnv env;
    CredentialStore store;
    Bytes rp = sha256(std::string("example.com"));
};

TEST_F(CredentialTest, WrapUnwrapRoundTripAndSizes) {
    struct {
        size_t blob;
        size_t idLen;
    } cases[] = {{0, 81}, {11, 81}, {12, 97}, {27, 97}, {28, 113}, {32, 113}};
    for (const auto& c : cases) {
        CredentialInfo info;
        Bytes blob(c.blob, 0x5C);
        ASSERT_EQ(store.createNonResident(CredAlg::EdDsa, credprotect::kUvRequired, view(blob), info), Status::Ok);
        Bytes id = wrap(info, rp);
        EXPECT_EQ(id.size(), c.idLen) << c.blob;
        EXPECT_EQ(id[0], credid::kVersion);
        CredentialInfo out;
        ASSERT_EQ(store.unwrap(view(id), view(rp), out), Status::Ok);
        EXPECT_EQ(out.alg, CredAlg::EdDsa);
        EXPECT_EQ(out.credProtect, credprotect::kUvRequired);
        EXPECT_EQ(Bytes(out.seed, out.seed + 32), Bytes(info.seed, info.seed + 32));
        EXPECT_EQ(Bytes(out.blob, out.blob + out.blobLen), blob);
        EXPECT_FALSE(out.resident());
    }
    CredentialInfo info;
    Bytes tooBig(33, 1);
    EXPECT_EQ(store.createNonResident(CredAlg::Es256, 1, view(tooBig), info), Status::InvalidArgument);
}

TEST_F(CredentialTest, UnwrapRejectsForeignAndTamperedIds) {
    CredentialInfo info;
    ASSERT_EQ(store.createNonResident(CredAlg::Es256, 1, ByteView(), info), Status::Ok);
    Bytes id = wrap(info, rp);
    CredentialInfo out;
    Bytes otherRp = sha256(std::string("example.org"));
    EXPECT_EQ(store.unwrap(view(id), view(otherRp), out), Status::NotFound);
    for (size_t i = 0; i < id.size(); ++i) {
        Bytes t = id;
        t[i] ^= 0x80;
        EXPECT_EQ(store.unwrap(view(t), view(rp), out), Status::NotFound) << i;
    }
    EXPECT_EQ(store.unwrap(view(Bytes(id.begin(), id.end() - 1)), view(rp), out), Status::NotFound);
    EXPECT_EQ(store.unwrap(view(Bytes(80, 1)), view(rp), out), Status::NotFound);
    EXPECT_EQ(store.unwrap(view(Bytes(114, 1)), view(rp), out), Status::NotFound);
    Bytes odd = id;
    odd.push_back(0);  // 82 bytes: ciphertext not a block multiple.
    EXPECT_EQ(store.unwrap(view(odd), view(rp), out), Status::NotFound);
    EXPECT_EQ(store.unwrap(view(id), ByteView(rp.data(), 31), out), Status::InvalidArgument);
}

TEST_F(CredentialTest, EachWrapUsesAFreshNonce) {
    CredentialInfo info;
    ASSERT_EQ(store.createNonResident(CredAlg::Es256, 1, ByteView(), info), Status::Ok);
    EXPECT_NE(wrap(info, rp), wrap(info, rp));
}

TEST_F(CredentialTest, IdsSurviveRebootButNotReset) {
    CredentialInfo info;
    ASSERT_EQ(store.createNonResident(CredAlg::Es256, 1, ByteView(), info), Status::Ok);
    Bytes id = wrap(info, rp);
    CredentialStore again(env.se, env.sealed);
    ASSERT_EQ(again.begin(), Status::Ok);
    CredentialInfo out;
    EXPECT_EQ(again.unwrap(view(id), view(rp), out), Status::Ok);
    ASSERT_EQ(again.reset(), Status::Ok);
    EXPECT_EQ(again.unwrap(view(id), view(rp), out), Status::NotFound);
}

TEST_F(CredentialTest, CorruptedStateRecord) {
    ASSERT_EQ(env.sealed.put("fido/state", ByteView::fromString("garbage")), Status::Ok);
    CredentialStore s(env.se, env.sealed);
    EXPECT_EQ(s.begin(), Status::Corrupted);
    CredentialInfo info;
    uint8_t id[credid::kMaxSize];
    size_t len = 0;
    EXPECT_EQ(s.wrap(info, view(rp), id, len), Status::InvalidState);
}

TEST_F(CredentialTest, NonResidentKeysAreDeterministicAndTransient) {
    for (CredAlg alg : {CredAlg::Es256, CredAlg::EdDsa}) {
        CredentialInfo info;
        ASSERT_EQ(store.createNonResident(alg, 1, ByteView(), info), Status::Ok);
        PublicKey a, b;
        ASSERT_EQ(store.publicKey(info, a), Status::Ok);
        ASSERT_EQ(store.publicKey(info, b), Status::Ok);
        EXPECT_EQ(Bytes(a.key, a.key + a.keyLen), Bytes(b.key, b.key + b.keyLen));
        EXPECT_EQ(a.type, keyTypeOf(alg));
        EXPECT_FALSE(env.se.exists(oid::kTransient));

        Bytes msg = {1, 2, 3, 4, 5};
        uint8_t sig[80];
        size_t sigLen = sizeof sig;
        ASSERT_EQ(store.sign(info, view(msg), sig, sigLen), Status::Ok);
        EXPECT_FALSE(env.se.exists(oid::kTransient));
        EXPECT_TRUE(test::verifySignature(a, msg, Bytes(sig, sig + sigLen)));
        EXPECT_EQ(coseAlgorithm(alg), alg == CredAlg::Es256 ? -7 : -8);
    }
    // Signing failure still erases the transient key.
    CredentialInfo info;
    ASSERT_EQ(store.createNonResident(CredAlg::Es256, 1, ByteView(), info), Status::Ok);
    uint8_t sig[8];
    size_t sigLen = sizeof sig;
    EXPECT_NE(store.sign(info, ByteView(), sig, sigLen), Status::Ok);
    EXPECT_FALSE(env.se.exists(oid::kTransient));
}

TEST_F(CredentialTest, HmacSecretAndLargeBlobKeysAreDomainSeparated) {
    CredentialInfo info;
    ASSERT_EQ(store.createNonResident(CredAlg::Es256, 1, ByteView(), info), Status::Ok);
    uint8_t a[32], b[32], c[32];
    store.credRandom(info, false, a);
    store.credRandom(info, true, b);
    CredentialStore::largeBlobKey(info.seed, c);
    EXPECT_NE(Bytes(a, a + 32), Bytes(b, b + 32));
    EXPECT_NE(Bytes(a, a + 32), Bytes(c, c + 32));
    EXPECT_NE(Bytes(a, a + 32), Bytes(info.seed, info.seed + 32));
}

TEST_F(CredentialTest, ResidentRecords) {
    char key[16];
    CredentialStore::recordKey(0x1F, key);
    EXPECT_STREQ(key, "fido/rk/1f");
    EXPECT_EQ(store.residentCount(), 0);
    uint8_t slot = 0xFF;
    ASSERT_EQ(store.freeSlot(slot), Status::Ok);
    EXPECT_EQ(slot, 0);

    ResidentRecord rec;
    rec.slot = 3;
    rec.alg = CredAlg::EdDsa;
    rec.credProtect = 2;
    rec.ext = ResidentRecord::kExtLargeBlobKey;
    rec.created = 0x01020304;
    memset(rec.rpIdHash, 0x11, 32);
    memset(rec.secret, 0x22, 32);
    rec.rpId.assign(ByteView::fromString("example.com"));
    rec.userId.assign(ByteView::fromString("uid"));
    rec.userName.assign(ByteView::fromString("bob"));
    rec.displayName.assign(ByteView::fromString("Bob"));
    rec.credId.assign(ByteView(Bytes(81, 7).data(), 81));
    rec.blob.assign(ByteView::fromString("blob"));
    ASSERT_EQ(store.storeResident(rec), Status::Ok);
    EXPECT_TRUE(store.residentUsed(3));
    EXPECT_EQ(store.residentCount(), 1);

    ResidentRecord out;
    ASSERT_EQ(store.loadResident(3, out), Status::Ok);
    EXPECT_EQ(out.alg, CredAlg::EdDsa);
    EXPECT_EQ(out.credProtect, 2);
    EXPECT_EQ(out.ext, ResidentRecord::kExtLargeBlobKey);
    EXPECT_EQ(out.created, 0x01020304u);
    EXPECT_EQ(out.rpId.view(), ByteView::fromString("example.com"));
    EXPECT_EQ(out.userId.view(), ByteView::fromString("uid"));
    EXPECT_EQ(out.displayName.view(), ByteView::fromString("Bob"));
    EXPECT_EQ(out.blob.view(), ByteView::fromString("blob"));
    EXPECT_EQ(out.secret[31], 0x22);
    uint8_t found = 0;
    EXPECT_TRUE(store.findResidentByUser(ByteView(rec.rpIdHash, 32), ByteView::fromString("uid"), found, out));
    EXPECT_EQ(found, 3);
    EXPECT_FALSE(store.findResidentByUser(ByteView(rec.rpIdHash, 32), ByteView::fromString("x"), found, out));

    EXPECT_EQ(store.loadResident(4, out), Status::NotFound);
    EXPECT_EQ(store.loadResident(kMaxResidentCredentials, out), Status::InvalidArgument);
    EXPECT_EQ(store.deleteResident(3), Status::Ok);
    EXPECT_FALSE(store.residentUsed(3));
    EXPECT_EQ(store.deleteResident(3), Status::NotFound);

    // A record that does not parse is reported, not trusted.
    ASSERT_EQ(env.sealed.put("fido/rk/05", ByteView::fromString("\x01\x05short")), Status::Ok);
    EXPECT_EQ(store.loadResident(5, out), Status::Corrupted);
}

TEST_F(CredentialTest, ResidentKeysLiveInTheSecureElement) {
    ASSERT_EQ(store.generateResidentKey(2, CredAlg::Es256), Status::Ok);
    EXPECT_TRUE(env.se.exists(CredentialStore::residentObject(2)));
    EXPECT_EQ(env.se.typeOf(CredentialStore::residentObject(2)), KeyType::EcP256);
    CredentialInfo info;
    info.flags = credid::kResident;
    info.slot = 2;
    PublicKey pub;
    ASSERT_EQ(store.publicKey(info, pub), Status::Ok);
    Bytes msg = {9, 9, 9};
    uint8_t sig[80];
    size_t sigLen = sizeof sig;
    ASSERT_EQ(store.sign(info, view(msg), sig, sigLen), Status::Ok);
    EXPECT_TRUE(test::verifySignature(pub, msg, Bytes(sig, sig + sigLen)));
    EXPECT_EQ(store.generateResidentKey(kMaxResidentCredentials, CredAlg::Es256), Status::InvalidArgument);
    ASSERT_EQ(store.reset(), Status::Ok);
    EXPECT_FALSE(env.se.exists(CredentialStore::residentObject(2)));
}

TEST_F(CredentialTest, CoseEncoding) {
    PublicKey ec;
    ec.type = KeyType::EcP256;
    ec.key[0] = 4;
    for (int i = 1; i < 65; ++i) ec.key[i] = static_cast<uint8_t>(i);
    ec.keyLen = 65;
    uint8_t buf[128];
    ByteWriter bw(buf, sizeof buf);
    CborWriter w(bw);
    ASSERT_EQ(writeCoseKey(w, ec, cose::kEs256), Status::Ok);
    CborItem item;
    ASSERT_EQ(cborDecode(bw.view(), item), Status::Ok);
    EXPECT_TRUE(cborIsCanonical(item));
    uint8_t point[65];
    ASSERT_EQ(parseCoseP256(item, point), Status::Ok);
    EXPECT_EQ(memcmp(point, ec.key, 65), 0);

    PublicKey bad;
    bad.type = KeyType::Rsa2048;
    bw.clear();
    EXPECT_EQ(writeCoseKey(w, bad, -257), Status::InvalidArgument);
    uint8_t tiny[10];
    ByteWriter tw(tiny, sizeof tiny);
    CborWriter t(tw);
    EXPECT_EQ(writeCoseKey(t, ec, cose::kEs256), Status::BufferTooSmall);

    Bytes okp = test::encode(test::CV::object({{test::CV::i(1), test::CV::i(1)},
                                                {test::CV::i(-1), test::CV::i(6)},
                                                {test::CV::i(-2), test::CV::by(Bytes(32, 1))}}));
    ASSERT_EQ(cborDecode(view(okp), item), Status::Ok);
    EXPECT_EQ(parseCoseP256(item, point), Status::InvalidArgument);
}

TEST_F(CredentialTest, AttestationCertificateBuffers) {
    ASSERT_EQ(env.se.generate(oid::kFidoAttestation, KeyType::EcP256), Status::Ok);
    uint8_t serial[16] = {0x41};
    uint8_t cert[Attestation::kMaxCertificate];
    size_t len = 100;
    EXPECT_EQ(buildSelfSignedCertificate(env.se, oid::kFidoAttestation, ByteView(serial), cert, len),
              Status::BufferTooSmall);
    len = sizeof cert;
    ASSERT_EQ(buildSelfSignedCertificate(env.se, oid::kFidoAttestation, ByteView(serial), cert, len), Status::Ok);
    EXPECT_EQ(cert[0], 0x30);
    EXPECT_LT(len, sizeof cert);
    ASSERT_EQ(env.se.generate(oid::kTransient, KeyType::Ed25519), Status::Ok);
    len = sizeof cert;
    EXPECT_EQ(buildSelfSignedCertificate(env.se, oid::kTransient, ByteView(serial), cert, len),
              Status::InvalidArgument);

    Attestation att(env.se, env.storage);
    env.se.failNext(1);
    EXPECT_NE(att.begin(), Status::Ok);
    ASSERT_EQ(att.begin(), Status::Ok);
    EXPECT_FALSE(att.certificate().empty());
    ASSERT_EQ(att.erase(), Status::Ok);
    EXPECT_TRUE(att.certificate().empty());
    EXPECT_FALSE(env.se.exists(oid::kFidoAttestation));
}

}  // namespace
}  // namespace fido
}  // namespace ahsm
