// SPDX-License-Identifier: MIT
// U2F raw messages (FIDO U2F Raw Message Formats v1.2) and the self-signed
// attestation certificate, checked with OpenSSL.
#include <gtest/gtest.h>
#include <openssl/x509.h>

#include "ahsm/fido/u2f.h"
#include "fakes.h"
#include "test_fido_util.h"

namespace ahsm {
namespace fido {
namespace {

using test::Bytes;
using test::concat;
using test::sha256;
using test::view;

struct Registration {
    uint16_t sw = 0;
    Bytes userKey;
    Bytes keyHandle;
    Bytes cert;
    Bytes signature;
};

/** Parse a DER certificate with OpenSSL; extracts its EC public key. */
bool parseCertificate(const Bytes& der, PublicKey& pub, bool& selfSigned) {
    const unsigned char* p = der.data();
    X509* x = d2i_X509(nullptr, &p, static_cast<long>(der.size()));
    if (x == nullptr || p != der.data() + der.size()) return false;
    EVP_PKEY* key = X509_get_pubkey(x);
    unsigned char* spki = nullptr;
    int n = i2d_PUBKEY(key, &spki);
    bool ok = n > 65;
    if (ok) {
        pub.type = KeyType::EcP256;
        memcpy(pub.key, spki + n - 65, 65);  // Uncompressed point ends the SPKI.
        pub.keyLen = 65;
    }
    selfSigned = X509_verify(x, key) == 1;
    OPENSSL_free(spki);
    EVP_PKEY_free(key);
    X509_free(x);
    return ok;
}

/** Length of the DER element starting at @p p. */
size_t derLength(const uint8_t* p, size_t avail) {
    if (avail < 2) return 0;
    size_t len = p[1];
    size_t hdr = 2;
    if (len & 0x80) {
        size_t nb = len & 0x7F;
        len = 0;
        for (size_t i = 0; i < nb; ++i) len = (len << 8) | p[2 + i];
        hdr += nb;
    }
    return hdr + len;
}

class U2fTest : public test::FidoFixture {
protected:
    Bytes app = sha256(std::string("example.com"));
    Bytes challenge = sha256(std::string("challenge"));

    static Bytes apdu(uint8_t ins, uint8_t p1, const Bytes& data) {
        Bytes a = {0x00, ins, p1, 0x00, 0x00, static_cast<uint8_t>(data.size() >> 8),
                   static_cast<uint8_t>(data.size())};
        a.insert(a.end(), data.begin(), data.end());
        a.push_back(0x00);
        a.push_back(0x00);
        return a;
    }
    static uint16_t sw(const Bytes& r) { return static_cast<uint16_t>(r[r.size() - 2] << 8 | r[r.size() - 1]); }

    Registration registerKey(const Bytes& application) {
        Registration reg;
        Bytes r = u2f(apdu(0x01, 0x00, concat(challenge, application)));
        reg.sw = sw(r);
        if (reg.sw != 0x9000) return reg;
        EXPECT_EQ(r[0], 0x05);
        reg.userKey.assign(r.begin() + 1, r.begin() + 66);
        size_t khLen = r[66];
        reg.keyHandle.assign(r.begin() + 67, r.begin() + 67 + static_cast<long>(khLen));
        size_t certOff = 67 + khLen;
        size_t certLen = derLength(&r[certOff], r.size() - certOff);
        reg.cert.assign(r.begin() + static_cast<long>(certOff), r.begin() + static_cast<long>(certOff + certLen));
        reg.signature.assign(r.begin() + static_cast<long>(certOff + certLen), r.end() - 2);
        return reg;
    }

    Bytes authenticate(uint8_t p1, const Bytes& application, const Bytes& kh) {
        Bytes data = concat(challenge, application);
        data.push_back(static_cast<uint8_t>(kh.size()));
        data = concat(data, kh);
        return u2f(apdu(0x02, p1, data));
    }

    static PublicKey userPublic(const Registration& reg) {
        PublicKey pub;
        pub.type = KeyType::EcP256;
        memcpy(pub.key, reg.userKey.data(), 65);
        pub.keyLen = 65;
        return pub;
    }
};

TEST_F(U2fTest, Version) {
    Bytes r = u2f({0x00, 0x03, 0x00, 0x00});
    EXPECT_EQ(std::string(r.begin(), r.end() - 2), "U2F_V2");
    EXPECT_EQ(sw(r), 0x9000);
    r = u2f({0x00, 0x03, 0x00, 0x00, 0x01, 0xAA});
    EXPECT_EQ(sw(r), 0x6700);
}

TEST_F(U2fTest, RegisterProducesValidAttestation) {
    Registration reg = registerKey(app);
    ASSERT_EQ(reg.sw, 0x9000);
    EXPECT_EQ(reg.userKey[0], 0x04);
    EXPECT_GE(reg.keyHandle.size(), credid::kMinSize);
    EXPECT_LE(reg.keyHandle.size(), credid::kMaxSize);

    PublicKey attKey;
    bool selfSigned = false;
    ASSERT_TRUE(parseCertificate(reg.cert, attKey, selfSigned));
    EXPECT_TRUE(selfSigned);
    EXPECT_EQ(view(reg.cert), fido->attestation().certificate());

    Bytes signedData = {0x00};
    signedData = concat(signedData, app);
    signedData = concat(signedData, challenge);
    signedData = concat(signedData, reg.keyHandle);
    signedData = concat(signedData, reg.userKey);
    EXPECT_TRUE(host::verifyEcdsa(attKey, view(sha256(signedData)), view(reg.signature)));
    EXPECT_EQ(env.presence.calls, 1);
    EXPECT_EQ(env.presence.lastTimeoutMs, kU2fTouchTimeoutMs);
}

TEST_F(U2fTest, AttestationCertificateHasFidoExtensions) {
    ByteView cert = fido->attestation().certificate();
    const unsigned char* p = cert.data();
    X509* x = d2i_X509(nullptr, &p, static_cast<long>(cert.size()));
    ASSERT_NE(x, nullptr);
    EXPECT_EQ(X509_get_version(x), 2);  // v3
    char cn[128];
    X509_NAME_get_text_by_NID(X509_get_subject_name(x), NID_commonName, cn, sizeof cn);
    EXPECT_STREQ(cn, "arduino-hsm U2F attestation");
    X509_NAME_get_text_by_NID(X509_get_subject_name(x), NID_organizationalUnitName, cn, sizeof cn);
    EXPECT_STREQ(cn, "Authenticator Attestation");
    // AAGUID extension (1.3.6.1.4.1.45724.1.1.4).
    ASN1_OBJECT* oid = OBJ_txt2obj("1.3.6.1.4.1.45724.1.1.4", 1);
    int idx = X509_get_ext_by_OBJ(x, oid, -1);
    ASSERT_GE(idx, 0);
    ASN1_OCTET_STRING* data = X509_EXTENSION_get_data(X509_get_ext(x, idx));
    ASSERT_EQ(ASN1_STRING_length(data), 18);
    EXPECT_EQ(memcmp(ASN1_STRING_get0_data(data) + 2, kAaguid, 16), 0);
    ASN1_OBJECT_free(oid);
    EXPECT_EQ(X509_check_ca(x), 0);
    X509_free(x);
}

TEST_F(U2fTest, AttestationSurvivesRebootAndIsRegeneratedWhenKeyLost) {
    Bytes before(fido->attestation().certificate().begin(), fido->attestation().certificate().end());
    boot();
    Bytes after(fido->attestation().certificate().begin(), fido->attestation().certificate().end());
    EXPECT_EQ(before, after);
    env.se.erase(oid::kFidoAttestation);
    boot();
    Bytes regenerated(fido->attestation().certificate().begin(), fido->attestation().certificate().end());
    EXPECT_NE(before, regenerated);
    PublicKey k;
    bool selfSigned = false;
    ASSERT_TRUE(parseCertificate(regenerated, k, selfSigned));
    EXPECT_TRUE(selfSigned);
}

TEST_F(U2fTest, AuthenticateEnforceUserPresence) {
    Registration reg = registerKey(app);
    ASSERT_EQ(reg.sw, 0x9000);
    uint32_t last = 0;
    for (int i = 0; i < 3; ++i) {
        Bytes r = authenticate(0x03, app, reg.keyHandle);
        ASSERT_EQ(sw(r), 0x9000);
        EXPECT_EQ(r[0], 0x01);  // UP
        uint32_t counter = loadBe32(&r[1]);
        EXPECT_GT(counter, last);
        last = counter;
        Bytes sig(r.begin() + 5, r.end() - 2);
        Bytes signedData = app;
        signedData.push_back(0x01);
        signedData = concat(signedData, Bytes(r.begin() + 1, r.begin() + 5));
        signedData = concat(signedData, challenge);
        EXPECT_TRUE(host::verifyEcdsa(userPublic(reg), view(sha256(signedData)), view(sig)));
    }
}

TEST_F(U2fTest, AuthenticateDontEnforceUserPresence) {
    Registration reg = registerKey(app);
    int calls = env.presence.calls;
    Bytes r = authenticate(0x08, app, reg.keyHandle);
    ASSERT_EQ(sw(r), 0x9000);
    EXPECT_EQ(r[0], 0x00);
    EXPECT_EQ(env.presence.calls, calls);  // No touch requested.
    Bytes signedData = app;
    signedData.push_back(0x00);
    signedData = concat(signedData, Bytes(r.begin() + 1, r.begin() + 5));
    signedData = concat(signedData, challenge);
    EXPECT_TRUE(host::verifyEcdsa(userPublic(reg), view(sha256(signedData)), view(Bytes(r.begin() + 5, r.end() - 2))));
}

TEST_F(U2fTest, CheckOnly) {
    Registration reg = registerKey(app);
    int calls = env.presence.calls;
    EXPECT_EQ(sw(authenticate(0x07, app, reg.keyHandle)), 0x6985);  // Known key handle.
    EXPECT_EQ(sw(authenticate(0x07, sha256(std::string("other.org")), reg.keyHandle)), 0x6A80);
    EXPECT_EQ(env.presence.calls, calls);
}

TEST_F(U2fTest, WrongApplicationOrTamperedKeyHandle) {
    Registration reg = registerKey(app);
    EXPECT_EQ(sw(authenticate(0x03, sha256(std::string("evil.example")), reg.keyHandle)), 0x6A80);
    for (size_t pos : {size_t(0), size_t(5), size_t(40), reg.keyHandle.size() - 1}) {
        Bytes kh = reg.keyHandle;
        kh[pos] ^= 0x01;
        EXPECT_EQ(sw(authenticate(0x03, app, kh)), 0x6A80) << pos;
    }
    Bytes shortKh(reg.keyHandle.begin(), reg.keyHandle.begin() + 40);
    EXPECT_EQ(sw(authenticate(0x03, app, shortKh)), 0x6A80);
    EXPECT_EQ(sw(authenticate(0x03, app, Bytes(200, 0x01))), 0x6A80);
}

TEST_F(U2fTest, TouchTimeoutGivesConditionsNotSatisfied) {
    env.presence.answers.push_back(Presence::Timeout);
    EXPECT_EQ(registerKey(app).sw, 0x6985);
    Registration reg = registerKey(app);
    ASSERT_EQ(reg.sw, 0x9000);
    env.presence.answers.push_back(Presence::Timeout);
    EXPECT_EQ(sw(authenticate(0x03, app, reg.keyHandle)), 0x6985);
    env.presence.answers.push_back(Presence::Cancelled);
    EXPECT_EQ(sw(authenticate(0x03, app, reg.keyHandle)), 0x6985);
}

TEST_F(U2fTest, MalformedRequests) {
    EXPECT_EQ(sw(u2f(apdu(0x01, 0x00, Bytes(63, 0)))), 0x6700);
    EXPECT_EQ(sw(u2f(apdu(0x01, 0x00, Bytes(65, 0)))), 0x6700);
    EXPECT_EQ(sw(u2f(apdu(0x02, 0x03, Bytes(64, 0)))), 0x6700);
    Bytes data = concat(challenge, app);
    data.push_back(10);  // Claims 10 bytes of key handle, none follow.
    EXPECT_EQ(sw(u2f(apdu(0x02, 0x03, data))), 0x6700);
    EXPECT_EQ(sw(u2f(apdu(0x02, 0x05, Bytes(65, 0)))), 0x6A86);
    EXPECT_EQ(sw(u2f({0x80, 0x03, 0x00, 0x00})), 0x6E00);
    EXPECT_EQ(sw(u2f({0x00, 0x7F, 0x00, 0x00})), 0x6D00);
    EXPECT_EQ(sw(u2f({0x00, 0x01, 0x00})), 0x6700);  // Truncated header.
    EXPECT_EQ(sw(u2f({0x00, 0x01, 0x00, 0x00, 0x05, 0x01})), 0x6700);
}

TEST_F(U2fTest, SecureElementFailure) {
    env.se.failNext(1);
    Registration reg = registerKey(app);
    EXPECT_EQ(reg.sw, 0x6F00);
    reg = registerKey(app);
    ASSERT_EQ(reg.sw, 0x9000);
    env.se.failNext(1);
    EXPECT_EQ(sw(authenticate(0x03, app, reg.keyHandle)), 0x6F00);
}

TEST_F(U2fTest, KeyHandleWorksWithCtap2GetAssertion) {
    Registration reg = registerKey(app);
    ASSERT_EQ(reg.sw, 0x9000);
    GaOptions o = gaFor({reg.keyHandle}, "example.com");
    test::CtapResponse r = ctap(cmd::kGetAssertion, gaParams(o));
    test::AuthData a;
    checkAssertion(r, userPublic(reg), o.cdh, &a);
    EXPECT_EQ(a.rpIdHash, app);
    EXPECT_EQ(r.body.get(1)->get("id")->bytes, reg.keyHandle);
}

TEST_F(U2fTest, Ctap2CredentialWorksWithU2f) {
    McOptions o;
    Made m = makeCredential(o);
    ASSERT_EQ(m.status, 0);
    Bytes r = authenticate(0x03, app, m.credId);
    ASSERT_EQ(sw(r), 0x9000);
    Bytes signedData = app;
    signedData.push_back(r[0]);
    signedData = concat(signedData, Bytes(r.begin() + 1, r.begin() + 5));
    signedData = concat(signedData, challenge);
    EXPECT_TRUE(host::verifyEcdsa(m.pub, view(sha256(signedData)), view(Bytes(r.begin() + 5, r.end() - 2))));
    // The global counter is shared: U2F counter > makeCredential counter.
    EXPECT_GT(loadBe32(&r[1]), m.auth.counter);
}

TEST_F(U2fTest, EdDsaAndUvRequiredCredentialsAreRejected) {
    McOptions ed;
    ed.algs = {-8};
    Made m = makeCredential(ed);
    ASSERT_EQ(m.status, 0);
    EXPECT_EQ(sw(authenticate(0x03, app, m.credId)), 0x6A80);

    McOptions cp;
    cp.extensions = {{test::CV::t("credProtect"), test::CV::i(3)}};
    m = makeCredential(cp);
    ASSERT_EQ(m.status, 0);
    EXPECT_EQ(sw(authenticate(0x07, app, m.credId)), 0x6A80);
}

TEST_F(U2fTest, KeyHandlesInvalidatedByReset) {
    Registration reg = registerKey(app);
    ASSERT_EQ(reg.sw, 0x9000);
    ASSERT_EQ(ctap(cmd::kReset).status, 0);
    EXPECT_EQ(sw(authenticate(0x07, app, reg.keyHandle)), 0x6A80);
}

}  // namespace
}  // namespace fido
}  // namespace ahsm
