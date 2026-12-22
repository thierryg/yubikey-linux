// SPDX-License-Identifier: MIT
// PIV applet: attestation key (slot F9), its self-signed certificate and
// ATTEST (INS F9) certificates, checked with OpenSSL.
#include <openssl/asn1.h>
#include <openssl/objects.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "ahsm/piv/piv_x509.h"
#include "test_piv_helpers.h"

namespace ahsm {
namespace test {
namespace {

struct X509Ptr {
    X509* x = nullptr;
    explicit X509Ptr(const Bytes& der) {
        const unsigned char* p = der.data();
        x = d2i_X509(nullptr, &p, static_cast<long>(der.size()));
        if (x != nullptr && p != der.data() + der.size()) {  // Trailing bytes.
            X509_free(x);
            x = nullptr;
        }
    }
    ~X509Ptr() { X509_free(x); }
};

std::string commonName(X509_NAME* name) {
    char buf[128] = {0};
    X509_NAME_get_text_by_NID(name, NID_commonName, buf, sizeof buf);
    return buf;
}

/** Raw extnValue content of the extension with @p oid (dotted). */
Bytes extension(X509* x, const char* oid) {
    ASN1_OBJECT* obj = OBJ_txt2obj(oid, 1);
    int idx = X509_get_ext_by_OBJ(x, obj, -1);
    ASN1_OBJECT_free(obj);
    if (idx < 0) return Bytes();
    ASN1_OCTET_STRING* v = X509_EXTENSION_get_data(X509_get_ext(x, idx));
    return Bytes(ASN1_STRING_get0_data(v), ASN1_STRING_get0_data(v) + ASN1_STRING_length(v));
}

class PivAttestTest : public PivTest {
protected:
    Bytes attestationCa() {
        RApdu r = getObject(0x5FFF01);
        EXPECT_EQ(0x9000, r.sw);
        return findTlv(findTlv(r.data, 0x53), 0x70);
    }
    /** SubjectPublicKeyInfo DER of a public key, encoded by OpenSSL from the 7F49 fields. */
    static Bytes spkiOf(X509* x) {
        unsigned char* der = nullptr;
        int n = i2d_PUBKEY(X509_get0_pubkey(x), &der);
        Bytes out(der, der + (n > 0 ? n : 0));
        OPENSSL_free(der);
        return out;
    }
};

TEST_F(PivAttestTest, AttestationCaIsSelfSigned) {
    X509Ptr ca(attestationCa());
    ASSERT_NE(nullptr, ca.x);
    EXPECT_EQ(1, X509_verify(ca.x, X509_get0_pubkey(ca.x)));
    EXPECT_EQ(2, X509_get_version(ca.x));  // v3
    EXPECT_EQ("arduino-hsm PIV Attestation CA 12345678", commonName(X509_get_subject_name(ca.x)));
    EXPECT_EQ(0, X509_NAME_cmp(X509_get_subject_name(ca.x), X509_get_issuer_name(ca.x)));
    EXPECT_EQ(1, X509_check_ca(ca.x));
    // F9 metadata: P-256, generated, same public key as the certificate.
    RApdu m = metadata(0xF9);
    ASSERT_EQ(0x9000, m.sw);
    EXPECT_EQ(hex("11"), findTlv(m.data, 0x01));
    Bytes point = findTlv(findTlv(m.data, 0x04), 0x86);
    Bytes spki = spkiOf(ca.x);
    EXPECT_TRUE(std::equal(point.begin(), point.end(), spki.end() - static_cast<long>(point.size())));
}

TEST_F(PivAttestTest, AttestationCaStableAcrossReboot) {
    Bytes before = attestationCa();
    reboot();
    EXPECT_EQ(before, attestationCa());
}

TEST_F(PivAttestTest, AttestEveryGeneratedKeyType) {
    ASSERT_EQ(0x9000, authenticate());
    X509Ptr ca(attestationCa());
    ASSERT_NE(nullptr, ca.x);
    const uint8_t algs[] = {0x11, 0x14, 0xE0, 0xE1, 0x07};
    for (uint8_t alg : algs) {
        SCOPED_TRACE(int(alg));
        uint16_t sw = 0;
        Bytes fields = generate(0x9C, alg, 3, 3, &sw);
        ASSERT_EQ(0x9000, sw);
        RApdu r = send(0xF9, 0x9C, 0x00);
        ASSERT_EQ(0x9000, r.sw);
        X509Ptr leaf(r.data);
        ASSERT_NE(nullptr, leaf.x) << toHex(r.data);
        EXPECT_EQ(1, X509_verify(leaf.x, X509_get0_pubkey(ca.x)));
        EXPECT_EQ(0, X509_NAME_cmp(X509_get_issuer_name(leaf.x), X509_get_subject_name(ca.x)));
        EXPECT_EQ("arduino-hsm PIV Attestation 9c", commonName(X509_get_subject_name(leaf.x)));
        EXPECT_EQ(0, ASN1_TIME_compare(X509_get0_notBefore(leaf.x), X509_get0_notBefore(ca.x)));
        EXPECT_EQ(0, ASN1_TIME_compare(X509_get0_notAfter(leaf.x), X509_get0_notAfter(ca.x)));

        // The certified key is the slot key.
        PublicKey pub = toPublicKey(piv::keyTypeFromAlg(alg), fields);
        uint8_t spki[1024];
        ByteWriter w(spki, sizeof spki);
        ASSERT_EQ(Status::Ok, piv::writeSubjectPublicKeyInfo(w, pub));
        EXPECT_EQ(Bytes(spki, spki + w.size()), spkiOf(leaf.x));

        // Yubico extensions.
        EXPECT_EQ(Bytes(kPivReportedVersion, kPivReportedVersion + 3), extension(leaf.x, "1.3.6.1.4.1.41482.3.3"));
        EXPECT_EQ(hex("020400BC614E"), extension(leaf.x, "1.3.6.1.4.1.41482.3.7"));
        EXPECT_EQ(hex("0303"), extension(leaf.x, "1.3.6.1.4.1.41482.3.8"));
        EXPECT_EQ(hex("00"), extension(leaf.x, "1.3.6.1.4.1.41482.3.9"));

        // Serial: positive, 16 bytes, random.
        const ASN1_INTEGER* serial = X509_get0_serialNumber(leaf.x);
        EXPECT_EQ(16, ASN1_STRING_length(serial));
        RApdu again = send(0xF9, 0x9C, 0x00);
        EXPECT_NE(r.data, again.data);
    }
}

TEST_F(PivAttestTest, AttestRetiredSlotWithDefaultPolicies) {
    ASSERT_EQ(0x9000, authenticate());
    uint16_t sw = 0;
    generate(0x95, 0x11, 0, 0, &sw);
    ASSERT_EQ(0x9000, sw);
    RApdu r = send(0xF9, 0x95, 0x00);
    ASSERT_EQ(0x9000, r.sw);
    X509Ptr leaf(r.data);
    ASSERT_NE(nullptr, leaf.x);
    EXPECT_EQ("arduino-hsm PIV Attestation 95", commonName(X509_get_subject_name(leaf.x)));
    EXPECT_EQ(hex("0201"), extension(leaf.x, "1.3.6.1.4.1.41482.3.8"));
}

TEST_F(PivAttestTest, AttestationNeedsNoPinOrManagementKey) {
    ASSERT_EQ(0x9000, authenticate());
    uint16_t sw = 0;
    generate(0x9A, 0x11, 3, 2, &sw);
    ASSERT_EQ(0x9000, select().sw);
    int before = env.presence.calls;
    EXPECT_EQ(0x9000, send(0xF9, 0x9A, 0x00).sw);
    EXPECT_EQ(before, env.presence.calls);
}

TEST_F(PivAttestTest, ImportedOrMissingKeysCannotBeAttested) {
    ASSERT_EQ(0x9000, authenticate());
    EXPECT_EQ(0x6A80, send(0xF9, 0x9A, 0x00).sw);  // Empty slot.
    std::vector<uint8_t> priv, pub;
    ASSERT_TRUE(host::makeEcKeyPair(KeyType::EcP256, priv, pub));
    ASSERT_EQ(0x9000, send(0xFE, 0x11, 0x9A, tlv(0x06, priv)).sw);
    EXPECT_EQ(0x6A80, send(0xF9, 0x9A, 0x00).sw);
    EXPECT_EQ(0x6A86, send(0xF9, 0xF9, 0x00).sw);
    EXPECT_EQ(0x6A86, send(0xF9, 0x9B, 0x00).sw);
    EXPECT_EQ(0x6A86, send(0xF9, 0x9A, 0x01).sw);
}

TEST_F(PivAttestTest, CustomRsaAttestationKey) {
    // Users may replace F9 (key + certificate), as on the YubiKey.
    ASSERT_EQ(0x9000, authenticate());
    uint16_t sw = 0;
    generate(0xF9, 0x07, 0, 0, &sw);
    ASSERT_EQ(0x9000, sw);
    // The stored 5FFF01 certificate still names the issuer; the signature
    // now comes from the RSA key (sha256WithRSAEncryption).
    EXPECT_EQ(hex("07"), findTlv(metadata(0xF9).data, 0x01));
    generate(0x9A, 0x11, 0, 0, &sw);
    RApdu r = send(0xF9, 0x9A, 0x00);
    ASSERT_EQ(0x9000, r.sw);
    X509Ptr leaf(r.data);
    ASSERT_NE(nullptr, leaf.x);
    EXPECT_EQ(NID_sha256WithRSAEncryption, X509_get_signature_nid(leaf.x));
    // Verify with the F9 RSA public key.
    PublicKey f9 = toPublicKey(KeyType::Rsa2048, findTlv(metadata(0xF9).data, 0x04));
    uint8_t spki[600];
    ByteWriter w(spki, sizeof spki);
    ASSERT_EQ(Status::Ok, piv::writeSubjectPublicKeyInfo(w, f9));
    const unsigned char* p = spki;
    EVP_PKEY* key = d2i_PUBKEY(nullptr, &p, static_cast<long>(w.size()));
    ASSERT_NE(nullptr, key);
    EXPECT_EQ(1, X509_verify(leaf.x, key));
    EVP_PKEY_free(key);
}

TEST_F(PivAttestTest, MissingCaCertificateFallsBackToBuiltInName) {
    ASSERT_EQ(0x9000, authenticate());
    ASSERT_EQ(0x9000, putObject(0x5FFF01, {}));
    uint16_t sw = 0;
    generate(0x9A, 0x11, 0, 0, &sw);
    RApdu r = send(0xF9, 0x9A, 0x00);
    ASSERT_EQ(0x9000, r.sw);
    X509Ptr leaf(r.data);
    ASSERT_NE(nullptr, leaf.x);
    EXPECT_EQ("arduino-hsm PIV Attestation", commonName(X509_get_issuer_name(leaf.x)));
}

TEST_F(PivAttestTest, CertificateParserRejectsGarbage) {
    ByteView subject, validity;
    Bytes junk = hex("30 03 02 01 00");
    EXPECT_NE(Status::Ok, piv::certificateSubjectAndValidity(view(junk), subject, validity));
    Bytes truncated = attestationCa();
    truncated.resize(truncated.size() / 2);
    EXPECT_NE(Status::Ok, piv::certificateSubjectAndValidity(view(truncated), subject, validity));
    Bytes full = attestationCa();
    ASSERT_EQ(Status::Ok, piv::certificateSubjectAndValidity(view(full), subject, validity));
    EXPECT_EQ(0x30, subject[0]);
    EXPECT_EQ(0x30, validity[0]);
}

TEST_F(PivAttestTest, SecureElementFailureDuringAttest) {
    ASSERT_EQ(0x9000, authenticate());
    uint16_t sw = 0;
    generate(0x9A, 0x11, 0, 0, &sw);
    env.se.failNext(1);
    EXPECT_NE(0x9000, send(0xF9, 0x9A, 0x00).sw);
    EXPECT_EQ(0x9000, send(0xF9, 0x9A, 0x00).sw);
}

TEST(PivAttestBoot, FirstBootFailsCleanlyWhenTheSecureElementFails) {
    TestEnv env;
    TouchGate touch(env.presence, env.clock);
    DeviceIdentity id;
    PivApplet p(env.se, env.sealed, touch, id);
    env.se.failNext(100);
    EXPECT_NE(Status::Ok, p.begin());
    env.se.failNext(0);
    EXPECT_EQ(Status::Ok, p.begin());
}

}  // namespace
}  // namespace test
}  // namespace ahsm
