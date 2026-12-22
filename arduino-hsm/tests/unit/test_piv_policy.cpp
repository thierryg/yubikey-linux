// SPDX-License-Identifier: MIT
// PIV applet: per-slot PIN policy (never / once / always) and touch policy
// (never / always / cached 15 s).
#include "test_piv_helpers.h"

namespace ahsm {
namespace test {
namespace {

class PivPolicyTest : public PivTest {
protected:
    void SetUp() override {
        PivTest::SetUp();
        ASSERT_EQ(0x9000, authenticate());
    }
    uint16_t sign(uint8_t slot) {
        uint16_t sw = 0;
        useKey(slot, 0x11, Bytes(32, 0x42), false, &sw);
        return sw;
    }
    void gen(uint8_t slot, uint8_t pin, uint8_t touchPolicy) {
        uint16_t sw = 0;
        generate(slot, 0x11, pin, touchPolicy, &sw);
        ASSERT_EQ(0x9000, sw);
    }
};

TEST_F(PivPolicyTest, DefaultPinPolicyPerSlot) {
    const struct {
        uint8_t slot;
        uint8_t policy;
    } cases[] = {{0x9A, 2}, {0x9C, 3}, {0x9D, 2}, {0x9E, 1}, {0x82, 2}};
    for (const auto& c : cases) {
        SCOPED_TRACE(int(c.slot));
        gen(c.slot, 0, 0);
        Bytes policy = findTlv(metadata(c.slot).data, 0x02);
        EXPECT_EQ((Bytes{c.policy, 0x01}), policy);
    }
}

TEST_F(PivPolicyTest, PinNever) {
    gen(0x9A, 1, 1);
    EXPECT_EQ(0x9000, sign(0x9A));
    EXPECT_EQ(0x9000, sign(0x9A));
}

TEST_F(PivPolicyTest, PinOnce) {
    gen(0x9A, 2, 1);
    EXPECT_EQ(0x6982, sign(0x9A));
    ASSERT_EQ(0x9000, verifyPin("123456"));
    EXPECT_EQ(0x9000, sign(0x9A));
    EXPECT_EQ(0x9000, sign(0x9A));
    // Verification ends with the session.
    ASSERT_EQ(0x9000, select().sw);
    EXPECT_EQ(0x6982, sign(0x9A));
    ASSERT_EQ(0x9000, verifyPin("123456"));
    ASSERT_EQ(0x9000, send(0x20, 0xFF, 0x80).sw);
    EXPECT_EQ(0x6982, sign(0x9A));
}

TEST_F(PivPolicyTest, PinAlways) {
    gen(0x9C, 3, 1);
    EXPECT_EQ(0x6982, sign(0x9C));
    ASSERT_EQ(0x9000, verifyPin("123456"));
    EXPECT_EQ(0x9000, sign(0x9C));
    EXPECT_EQ(0x6982, sign(0x9C));  // A new VERIFY is needed for every use.
    ASSERT_EQ(0x9000, verifyPin("123456"));
    EXPECT_EQ(0x9000, sign(0x9C));
}

TEST_F(PivPolicyTest, PinAlwaysTokenConsumedByOtherKeys) {
    gen(0x9C, 3, 1);
    gen(0x9A, 2, 1);
    ASSERT_EQ(0x9000, verifyPin("123456"));
    EXPECT_EQ(0x9000, sign(0x9A));
    EXPECT_EQ(0x6982, sign(0x9C));
}

TEST_F(PivPolicyTest, TouchAlways) {
    gen(0x9A, 1, 2);
    int before = env.presence.calls;
    EXPECT_EQ(0x9000, sign(0x9A));
    EXPECT_EQ(0x9000, sign(0x9A));
    EXPECT_EQ(before + 2, env.presence.calls);
    env.presence.answers.push_back(Presence::Timeout);
    EXPECT_EQ(0x6985, sign(0x9A));
    env.presence.answers.push_back(Presence::Cancelled);
    EXPECT_EQ(0x6985, sign(0x9A));
}

TEST_F(PivPolicyTest, TouchCachedFor15Seconds) {
    gen(0x9A, 1, 3);
    int before = env.presence.calls;
    EXPECT_EQ(0x9000, sign(0x9A));
    EXPECT_EQ(before + 1, env.presence.calls);
    env.clock.advance(14000);
    EXPECT_EQ(0x9000, sign(0x9A));
    EXPECT_EQ(before + 1, env.presence.calls);  // Cached.
    env.clock.advance(2000);
    env.presence.answers.push_back(Presence::Timeout);
    EXPECT_EQ(0x6985, sign(0x9A));
    EXPECT_EQ(before + 2, env.presence.calls);
}

TEST_F(PivPolicyTest, PinCheckedBeforeTouch) {
    gen(0x9A, 2, 2);
    int before = env.presence.calls;
    EXPECT_EQ(0x6982, sign(0x9A));
    EXPECT_EQ(before, env.presence.calls);  // No touch prompt without PIN.
}

TEST_F(PivPolicyTest, MalformedInputDoesNotPromptTouch) {
    gen(0x9A, 1, 2);
    int before = env.presence.calls;
    uint16_t sw = 0;
    useKey(0x9A, 0x11, Bytes(100, 1), false, &sw);
    EXPECT_EQ(0x6A80, sw);
    EXPECT_EQ(before, env.presence.calls);
}

TEST_F(PivPolicyTest, PoliciesSurviveReboot) {
    gen(0x9A, 3, 2);
    reboot();
    EXPECT_EQ(0x6982, sign(0x9A));
    ASSERT_EQ(0x9000, verifyPin("123456"));
    int before = env.presence.calls;
    EXPECT_EQ(0x9000, sign(0x9A));
    EXPECT_EQ(before + 1, env.presence.calls);
}

TEST_F(PivPolicyTest, ImportedKeyPolicies) {
    std::vector<uint8_t> priv, pub;
    ASSERT_TRUE(host::makeEcKeyPair(KeyType::EcP256, priv, pub));
    ASSERT_EQ(0x9000, send(0xFE, 0x11, 0x9D, cat(tlv(0x06, priv), cat(tlv(0xAA, hex("03")), tlv(0xAB, hex("03"))))).sw);
    EXPECT_EQ(hex("0303"), findTlv(metadata(0x9D).data, 0x02));
    EXPECT_EQ(0x6982, sign(0x9D));
}

}  // namespace
}  // namespace test
}  // namespace ahsm
