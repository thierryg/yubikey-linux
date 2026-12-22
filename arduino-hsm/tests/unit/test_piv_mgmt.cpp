// SPDX-License-Identifier: MIT
// PIV applet: management key (9B) authentication, SET MGMKEY, metadata.
#include "test_piv_helpers.h"

namespace ahsm {
namespace test {
namespace {

Bytes setKeyData(uint8_t alg, const Bytes& key) { return cat(Bytes{alg}, tlv(0x9B, key)); }

TEST_F(PivTest, DefaultManagementKeyIsAes192) {
    RApdu r = metadata(0x9B);
    ASSERT_EQ(0x9000, r.sw);
    EXPECT_EQ(Bytes{kPivDefaultMgmAlg}, findTlv(r.data, 0x01));
    EXPECT_EQ(hex("01"), findTlv(r.data, 0x05));
    EXPECT_EQ(hex("0101"), findTlv(r.data, 0x02));  // PIN never, touch never.
    EXPECT_EQ(0x0A, kPivDefaultMgmAlg);
    EXPECT_EQ(0x9000, authenticate(0x0A));
    EXPECT_TRUE(applet->mgmtAuthenticated());
}

TEST_F(PivTest, WrongManagementKeyFails) {
    Bytes wrong = defaultMgmKey();
    wrong[0] ^= 1;
    EXPECT_EQ(0x6982, authenticate(0x0A, wrong));
    EXPECT_FALSE(applet->mgmtAuthenticated());
}

TEST_F(PivTest, WrongAlgorithmIsRejected) {
    EXPECT_EQ(0x6A80, send(0x87, 0x03, 0x9B, tlv(0x7C, tlv(0x80))).sw);
    EXPECT_EQ(0x6A80, send(0x87, 0x08, 0x9B, tlv(0x7C, tlv(0x80))).sw);
}

TEST_F(PivTest, WitnessMustBeAnsweredImmediately) {
    RApdu r = send(0x87, 0x0A, 0x9B, tlv(0x7C, tlv(0x80)));
    ASSERT_EQ(0x9000, r.sw);
    Bytes witness = findTlv(findTlv(r.data, 0x7C), 0x80);
    Bytes decrypted = ecbEncrypt(0x0A, defaultMgmKey(), witness, false);
    send(0xFD, 0, 0);  // Any other command drops the pending witness.
    r = send(0x87, 0x0A, 0x9B, tlv(0x7C, cat(tlv(0x80, decrypted), tlv(0x81, Bytes(16, 1)))));
    EXPECT_EQ(0x6982, r.sw);
    EXPECT_FALSE(applet->mgmtAuthenticated());
}

TEST_F(PivTest, WitnessCannotBeReplayed) {
    RApdu r = send(0x87, 0x0A, 0x9B, tlv(0x7C, tlv(0x80)));
    Bytes decrypted = ecbEncrypt(0x0A, defaultMgmKey(), findTlv(findTlv(r.data, 0x7C), 0x80), false);
    Bytes step2 = tlv(0x7C, cat(tlv(0x80, decrypted), tlv(0x81, Bytes(16, 1))));
    ASSERT_EQ(0x9000, send(0x87, 0x0A, 0x9B, step2).sw);
    ASSERT_EQ(0x9000, select().sw);
    EXPECT_EQ(0x6982, send(0x87, 0x0A, 0x9B, step2).sw);
}

TEST_F(PivTest, MutualAuthWithoutHostChallenge) {
    RApdu r = send(0x87, 0x0A, 0x9B, tlv(0x7C, tlv(0x80)));
    Bytes decrypted = ecbEncrypt(0x0A, defaultMgmKey(), findTlv(findTlv(r.data, 0x7C), 0x80), false);
    r = send(0x87, 0x0A, 0x9B, tlv(0x7C, tlv(0x80, decrypted)));
    EXPECT_EQ(0x9000, r.sw);
    EXPECT_TRUE(r.data.empty());
    EXPECT_TRUE(applet->mgmtAuthenticated());
}

TEST_F(PivTest, ExternalAuthenticate) {
    // Single authentication (SP 800-73-4): card challenge, host response.
    RApdu r = send(0x87, 0x0A, 0x9B, tlv(0x7C, tlv(0x81)));
    ASSERT_EQ(0x9000, r.sw);
    Bytes challenge = findTlv(findTlv(r.data, 0x7C), 0x81);
    ASSERT_EQ(16u, challenge.size());
    Bytes response = ecbEncrypt(0x0A, defaultMgmKey(), challenge);
    EXPECT_EQ(0x9000, send(0x87, 0x0A, 0x9B, tlv(0x7C, tlv(0x82, response))).sw);
    EXPECT_TRUE(applet->mgmtAuthenticated());

    r = send(0x87, 0x0A, 0x9B, tlv(0x7C, tlv(0x81)));
    challenge = findTlv(findTlv(r.data, 0x7C), 0x81);
    Bytes bad = ecbEncrypt(0x0A, defaultMgmKey(), challenge);
    bad[3] ^= 0x40;
    EXPECT_EQ(0x6982, send(0x87, 0x0A, 0x9B, tlv(0x7C, tlv(0x82, bad))).sw);
    EXPECT_FALSE(applet->mgmtAuthenticated());
}

TEST_F(PivTest, MalformedAuthentication) {
    EXPECT_EQ(0x6A80, send(0x87, 0x0A, 0x9B, tlv(0x7D, tlv(0x80))).sw);
    EXPECT_EQ(0x6A80, send(0x87, 0x0A, 0x9B, tlv(0x7C, tlv(0x83))).sw);
    EXPECT_EQ(0x6A80, send(0x87, 0x0A, 0x9B, tlv(0x7C)).sw);
    EXPECT_EQ(0x6A80, send(0x87, 0x0A, 0x9B, hex("7C058000")).sw);
    // Wrong-size witness answer.
    send(0x87, 0x0A, 0x9B, tlv(0x7C, tlv(0x80)));
    EXPECT_EQ(0x6982, send(0x87, 0x0A, 0x9B, tlv(0x7C, tlv(0x80, Bytes(8, 0)))).sw);
}

TEST_F(PivTest, SetManagementKeyRequiresAuthentication) {
    EXPECT_EQ(0x6982, send(0xFF, 0xFF, 0xFF, setKeyData(0x08, Bytes(16, 7))).sw);
}

TEST_F(PivTest, SetManagementKeyAllAlgorithms) {
    struct Case {
        uint8_t alg;
        size_t len;
    } cases[] = {{0x03, 24}, {0x08, 16}, {0x0A, 24}, {0x0C, 32}};
    uint8_t currentAlg = 0x0A;
    Bytes currentKey = defaultMgmKey();
    for (const Case& c : cases) {
        SCOPED_TRACE(int(c.alg));
        ASSERT_EQ(0x9000, authenticate(currentAlg, currentKey));
        Bytes key(c.len);
        for (size_t i = 0; i < c.len; ++i) key[i] = static_cast<uint8_t>(0x40 + i * 3 + c.alg);
        ASSERT_EQ(0x9000, send(0xFF, 0xFF, 0xFF, setKeyData(c.alg, key)).sw);
        RApdu m = metadata(0x9B);
        EXPECT_EQ(Bytes{c.alg}, findTlv(m.data, 0x01));
        EXPECT_EQ(hex("00"), findTlv(m.data, 0x05));
        ASSERT_EQ(0x9000, select().sw);
        EXPECT_EQ(0x6A80, send(0x87, currentAlg == c.alg ? 0x0C : currentAlg, 0x9B, tlv(0x7C, tlv(0x80))).sw);
        EXPECT_EQ(0x9000, authenticate(c.alg, key));
        currentAlg = c.alg;
        currentKey = key;
    }
    reboot();
    EXPECT_EQ(0x9000, authenticate(currentAlg, currentKey));
}

TEST_F(PivTest, TripleDesLegacyAlgorithmZero) {
    ASSERT_EQ(0x9000, authenticate());
    ASSERT_EQ(0x9000, send(0xFF, 0xFF, 0xFF, setKeyData(0x03, defaultMgmKey())).sw);
    // P1 = 00 is accepted as 3DES (SP 800-78 legacy identifier).
    RApdu r = send(0x87, 0x00, 0x9B, tlv(0x7C, tlv(0x80)));
    ASSERT_EQ(0x9000, r.sw);
    Bytes witness = findTlv(findTlv(r.data, 0x7C), 0x80);
    ASSERT_EQ(8u, witness.size());
    Bytes decrypted = ecbEncrypt(0x03, defaultMgmKey(), witness, false);
    Bytes challenge = hex("0011223344556677");
    r = send(0x87, 0x00, 0x9B, tlv(0x7C, cat(tlv(0x80, decrypted), tlv(0x81, challenge))));
    ASSERT_EQ(0x9000, r.sw);
    EXPECT_EQ(ecbEncrypt(0x03, defaultMgmKey(), challenge), findTlv(findTlv(r.data, 0x7C), 0x82));
}

TEST_F(PivTest, SetManagementKeyMalformed) {
    ASSERT_EQ(0x9000, authenticate());
    EXPECT_EQ(0x6A80, send(0xFF, 0xFF, 0xFF, setKeyData(0x08, Bytes(24, 7))).sw);  // Length mismatch.
    EXPECT_EQ(0x6A80, send(0xFF, 0xFF, 0xFF, setKeyData(0x11, Bytes(32, 7))).sw);  // Not a cipher.
    EXPECT_EQ(0x6A80, send(0xFF, 0xFF, 0xFF, cat(hex("08"), tlv(0x9A, Bytes(16, 7)))).sw);
    EXPECT_EQ(0x6A80, send(0xFF, 0xFF, 0xFF, hex("08")).sw);
    EXPECT_EQ(0x6A86, send(0xFF, 0x00, 0xFF, setKeyData(0x08, Bytes(16, 7))).sw);
    EXPECT_EQ(0x6A86, send(0xFF, 0xFF, 0x00, setKeyData(0x08, Bytes(16, 7))).sw);
    EXPECT_EQ(0x9000, authenticate());  // Unchanged.
}

TEST_F(PivTest, ManagementKeyTouchPolicy) {
    ASSERT_EQ(0x9000, authenticate());
    Bytes key(16, 0x55);
    ASSERT_EQ(0x9000, send(0xFF, 0xFF, 0xFE, setKeyData(0x08, key)).sw);
    EXPECT_EQ(hex("0102"), findTlv(metadata(0x9B).data, 0x02));
    ASSERT_EQ(0x9000, select().sw);

    int before = env.presence.calls;
    EXPECT_EQ(0x9000, authenticate(0x08, key));
    EXPECT_EQ(before + 1, env.presence.calls);

    env.presence.answers.push_back(Presence::Timeout);
    ASSERT_EQ(0x9000, select().sw);
    EXPECT_EQ(0x6985, authenticate(0x08, key));
    EXPECT_FALSE(applet->mgmtAuthenticated());
}

TEST_F(PivTest, SettingDefaultKeyBackReportsDefault) {
    ASSERT_EQ(0x9000, authenticate());
    ASSERT_EQ(0x9000, send(0xFF, 0xFF, 0xFF, setKeyData(0x0C, Bytes(32, 9))).sw);
    ASSERT_EQ(0x9000, send(0xFF, 0xFF, 0xFF, setKeyData(0x0A, defaultMgmKey())).sw);
    EXPECT_EQ(hex("01"), findTlv(metadata(0x9B).data, 0x05));
}

TEST_F(PivTest, SecureElementFailureDuringAuthentication) {
    env.se.failNext(1);  // The witness random fails.
    EXPECT_NE(0x9000, send(0x87, 0x0A, 0x9B, tlv(0x7C, tlv(0x80))).sw);
    EXPECT_EQ(0x9000, authenticate());
}

}  // namespace
}  // namespace test
}  // namespace ahsm
