// SPDX-License-Identifier: MIT
// PIV applet: PIN / PUK (VERIFY, CHANGE REFERENCE DATA, RESET RETRY COUNTER),
// SET PIN RETRIES, RESET and the PIN/PUK metadata.
#include "test_piv_helpers.h"

namespace ahsm {
namespace test {
namespace {

Bytes changeData(const std::string& a, const std::string& b) { return cat(padPin(a), padPin(b)); }

TEST_F(PivTest, VerifyDefaultPin) {
    EXPECT_FALSE(applet->pinVerified());
    EXPECT_EQ(0x9000, verifyPin("123456"));
    EXPECT_TRUE(applet->pinVerified());
}

TEST_F(PivTest, EmptyVerifyReportsStatus) {
    EXPECT_EQ(0x63C3, send(0x20, 0x00, 0x80).sw);
    ASSERT_EQ(0x9000, verifyPin("123456"));
    EXPECT_EQ(0x9000, send(0x20, 0x00, 0x80).sw);
}

TEST_F(PivTest, VerifyResetSecurityStatus) {
    ASSERT_EQ(0x9000, verifyPin("123456"));
    EXPECT_EQ(0x9000, send(0x20, 0xFF, 0x80).sw);
    EXPECT_FALSE(applet->pinVerified());
    EXPECT_EQ(0x63C3, send(0x20, 0x00, 0x80).sw);
}

TEST_F(PivTest, WrongPinCountsDownAndBlocks) {
    EXPECT_EQ(0x63C2, verifyPin("000000"));
    EXPECT_EQ(0x63C1, verifyPin("000000"));
    EXPECT_EQ(0x9000, verifyPin("123456"));  // Success restores the counter.
    EXPECT_EQ(0x63C2, verifyPin("000000"));
    EXPECT_EQ(0x63C1, verifyPin("000000"));
    EXPECT_EQ(0x63C0, verifyPin("000000"));
    EXPECT_EQ(0x6983, verifyPin("123456"));
    EXPECT_EQ(0x6983, send(0x20, 0x00, 0x80).sw);
    EXPECT_FALSE(applet->pinVerified());
}

TEST_F(PivTest, WrongPinClearsVerifiedState) {
    ASSERT_EQ(0x9000, verifyPin("123456"));
    EXPECT_EQ(0x63C2, verifyPin("654321"));
    EXPECT_FALSE(applet->pinVerified());
}

TEST_F(PivTest, VerifyMalformed) {
    EXPECT_EQ(0x6A80, send(0x20, 0x00, 0x80, hex("313233343536")).sw);  // Not padded.
    EXPECT_EQ(0x6A80, send(0x20, 0x00, 0x80, Bytes(9, 0x31)).sw);
    EXPECT_EQ(0x6A86, send(0x20, 0x01, 0x80, padPin("123456")).sw);
    EXPECT_EQ(0x6A88, send(0x20, 0x00, 0x81, padPin("12345678")).sw);  // PUK cannot be verified.
    EXPECT_EQ(0x6A88, send(0x20, 0x00, 0x96).sw);                       // No biometrics.
    EXPECT_EQ(0x6A86, send(0x20, 0xFF, 0x80, padPin("123456")).sw);
    EXPECT_EQ(0x63C3, send(0x20, 0x00, 0x80).sw);  // No retry consumed.
}

TEST_F(PivTest, PinStateSurvivesReboot) {
    EXPECT_EQ(0x63C2, verifyPin("000000"));
    reboot();
    EXPECT_EQ(0x63C2, send(0x20, 0x00, 0x80).sw);
    EXPECT_FALSE(applet->pinVerified());
}

TEST_F(PivTest, ReselectClearsPinVerification) {
    ASSERT_EQ(0x9000, verifyPin("123456"));
    ASSERT_EQ(0x9000, select().sw);
    EXPECT_FALSE(applet->pinVerified());
}

TEST_F(PivTest, ChangePin) {
    EXPECT_EQ(0x9000, send(0x24, 0x00, 0x80, changeData("123456", "87654321")).sw);
    EXPECT_EQ(0x63C2, verifyPin("123456"));
    EXPECT_EQ(0x9000, verifyPin("87654321"));
    reboot();
    EXPECT_EQ(0x9000, verifyPin("87654321"));
}

TEST_F(PivTest, ChangePinWrongOldConsumesRetry) {
    EXPECT_EQ(0x63C2, send(0x24, 0x00, 0x80, changeData("000000", "654321")).sw);
    EXPECT_EQ(0x9000, verifyPin("123456"));
}

TEST_F(PivTest, ChangePinRejectsInvalidNewPin) {
    EXPECT_EQ(0x6A80, send(0x24, 0x00, 0x80, changeData("123456", "12345")).sw);  // Too short.
    Bytes bad = cat(padPin("123456"), hex("3132FF3334353637"));                   // Padding inside.
    EXPECT_EQ(0x6A80, send(0x24, 0x00, 0x80, bad).sw);
    EXPECT_EQ(0x6A80, send(0x24, 0x00, 0x80, padPin("123456")).sw);  // Wrong length.
    EXPECT_EQ(0x9000, verifyPin("123456"));
}

TEST_F(PivTest, ChangePuk) {
    EXPECT_EQ(0x9000, send(0x24, 0x00, 0x81, changeData("12345678", "abcdefgh")).sw);
    EXPECT_EQ(0x63C2, send(0x24, 0x00, 0x81, changeData("12345678", "11111111")).sw);
    EXPECT_EQ(0x9000, send(0x2C, 0x00, 0x80, changeData("abcdefgh", "222222")).sw);
    EXPECT_EQ(0x9000, verifyPin("222222"));
}

TEST_F(PivTest, UnblockPinWithPuk) {
    for (int i = 0; i < 3; ++i) verifyPin("000000");
    ASSERT_EQ(0x6983, verifyPin("123456"));
    EXPECT_EQ(0x63C2, send(0x2C, 0x00, 0x80, changeData("00000000", "246810")).sw);
    EXPECT_EQ(0x9000, send(0x2C, 0x00, 0x80, changeData("12345678", "246810")).sw);
    EXPECT_EQ(0x9000, verifyPin("246810"));
    EXPECT_EQ(0x6A88, send(0x2C, 0x00, 0x81, changeData("12345678", "246810")).sw);
}

TEST_F(PivTest, BlockedPukRefusesUnblock) {
    for (int i = 0; i < 3; ++i) send(0x2C, 0x00, 0x80, changeData("", ""));
    EXPECT_EQ(0x6983, send(0x2C, 0x00, 0x80, changeData("12345678", "246810")).sw);
    EXPECT_EQ(0x6983, send(0x24, 0x00, 0x81, changeData("12345678", "87654321")).sw);
}

TEST_F(PivTest, PinAndPukMetadata) {
    RApdu r = metadata(0x80);
    ASSERT_EQ(0x9000, r.sw);
    EXPECT_EQ(hex("FF"), findTlv(r.data, 0x01));
    EXPECT_EQ(hex("01"), findTlv(r.data, 0x05));    // Default value.
    EXPECT_EQ(hex("0303"), findTlv(r.data, 0x06));  // Total, remaining.
    verifyPin("000000");
    EXPECT_EQ(hex("0302"), findTlv(metadata(0x80).data, 0x06));
    ASSERT_EQ(0x9000, send(0x24, 0x00, 0x80, changeData("123456", "654321")).sw);
    r = metadata(0x80);
    EXPECT_EQ(hex("00"), findTlv(r.data, 0x05));
    EXPECT_EQ(hex("0303"), findTlv(r.data, 0x06));

    r = metadata(0x81);
    ASSERT_EQ(0x9000, r.sw);
    EXPECT_EQ(hex("01"), findTlv(r.data, 0x05));
    EXPECT_EQ(0x6A88, metadata(0x96).sw);
    EXPECT_EQ(0x6A86, send(0xF7, 0x01, 0x80).sw);
}

TEST_F(PivTest, SetPinRetries) {
    EXPECT_EQ(0x6982, send(0xFA, 5, 6).sw);
    ASSERT_EQ(0x9000, authenticate());
    EXPECT_EQ(0x6982, send(0xFA, 5, 6).sw);  // PIN also required.
    ASSERT_EQ(0x9000, send(0x24, 0x00, 0x80, changeData("123456", "654321")).sw);
    ASSERT_EQ(0x9000, verifyPin("654321"));
    EXPECT_EQ(0x6A86, send(0xFA, 0, 6).sw);
    EXPECT_EQ(0x6A86, send(0xFA, 16, 6).sw);
    ASSERT_EQ(0x9000, send(0xFA, 5, 6).sw);
    // PIN and PUK are back to their defaults with the new counters.
    EXPECT_FALSE(applet->pinVerified());
    RApdu r = metadata(0x80);
    EXPECT_EQ(hex("0505"), findTlv(r.data, 0x06));
    EXPECT_EQ(hex("01"), findTlv(r.data, 0x05));
    EXPECT_EQ(hex("0606"), findTlv(metadata(0x81).data, 0x06));
    EXPECT_EQ(0x63C4, verifyPin("654321"));
    EXPECT_EQ(0x9000, verifyPin("123456"));
}

TEST_F(PivTest, ResetRequiresBlockedPinAndPuk) {
    EXPECT_EQ(0x6985, send(0xFB, 0, 0).sw);
    for (int i = 0; i < 3; ++i) verifyPin("000000");
    EXPECT_EQ(0x6985, send(0xFB, 0, 0).sw);
}

TEST_F(PivTest, YkmanResetFlow) {
    // Personalize: PIN, mgmt key, a key, an object.
    ASSERT_EQ(0x9000, send(0x24, 0x00, 0x80, changeData("123456", "999999")).sw);
    ASSERT_EQ(0x9000, authenticate());
    Bytes newKey(32, 0x33);
    ASSERT_EQ(0x9000, send(0xFF, 0xFF, 0xFF, cat(hex("0C"), tlv(0x9B, newKey))).sw);
    ASSERT_FALSE(generate(0x9A, 0x11).empty());
    ASSERT_EQ(0x9000, putObject(0x5FC105, hex("700100")));
    RApdu f9Before = getObject(0x5FFF01);

    // yubikit PivSession.reset(): block the PIN with empty PINs, block
    // the PUK with RESET RETRY "" "", then RESET.
    uint16_t s;
    while ((s = verifyPin("")) != 0x6983 && s != 0x63C0) {
        ASSERT_EQ(0x63C0, s & 0xFFF0);
    }
    while ((s = send(0x2C, 0x00, 0x80, changeData("", "")).sw) != 0x6983 && s != 0x63C0) {
        ASSERT_EQ(0x63C0, s & 0xFFF0);
    }
    ASSERT_EQ(0x9000, send(0xFB, 0, 0).sw);

    EXPECT_EQ(0x9000, verifyPin("123456"));
    EXPECT_EQ(0x9000, authenticate());  // Default key and algorithm again.
    EXPECT_EQ(hex("01"), findTlv(metadata(0x9B).data, 0x05));
    EXPECT_EQ(0x6A88, metadata(0x9A).sw);
    EXPECT_EQ(0x6A82, getObject(0x5FC105).sw);
    EXPECT_EQ(hex("0303"), findTlv(metadata(0x81).data, 0x06));
    // The attestation key and certificate survive.
    EXPECT_EQ(0x9000, metadata(0xF9).sw);
    EXPECT_EQ(f9Before.data, getObject(0x5FFF01).data);
}

TEST_F(PivTest, ResetChangesChuidGuid) {
    Bytes before = findTlv(findTlv(getObject(0x5FC102).data, 0x53), 0x34);
    for (int i = 0; i < 3; ++i) verifyPin("000000");
    for (int i = 0; i < 3; ++i) send(0x2C, 0x00, 0x80, changeData("00000000", "000000"));
    ASSERT_EQ(0x9000, send(0xFB, 0, 0).sw);
    Bytes after = findTlv(findTlv(getObject(0x5FC102).data, 0x53), 0x34);
    EXPECT_EQ(16u, after.size());
    EXPECT_NE(before, after);
}

TEST_F(PivTest, StorageFailureDuringChangePinKeepsOldPin) {
    env.storage.failPutAfter(3);  // Both verify saves succeed, the set fails.
    EXPECT_NE(0x9000, send(0x24, 0x00, 0x80, changeData("123456", "654321")).sw);
    env.storage.failPutAfter(0);
    EXPECT_EQ(0x9000, verifyPin("123456"));
}

}  // namespace
}  // namespace test
}  // namespace ahsm
