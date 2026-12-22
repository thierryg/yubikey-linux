// SPDX-License-Identifier: MIT
/**
 * @file test_storage_pin.cpp
 * @brief PinSlot: set/verify, retry counter, blocking, persistence,
 *        power-loss behaviour (counter persisted before comparison).
 */
#include <gtest/gtest.h>

#include <memory>

#include "ahsm/storage/pin.h"
#include "fakes.h"

using namespace ahsm;
using ahsm::test::TestEnv;

namespace {
ByteView pin(const char* s) { return ByteView::fromString(s); }
}  // namespace

class PinTest : public ::testing::Test {
protected:
    std::unique_ptr<TestEnv> env{new TestEnv()};
    PinSlot slot{env->sealed, env->se, "user", 3};
};

TEST_F(PinTest, FreshSlotIsNotSet) {
    ASSERT_EQ(slot.load(), Status::Ok);
    EXPECT_FALSE(slot.isSet());
    EXPECT_FALSE(slot.blocked());
    EXPECT_EQ(slot.retries(), 3);
    EXPECT_EQ(slot.maxRetries(), 3);
    EXPECT_EQ(slot.verify(pin("1234")), Status::InvalidState);
    EXPECT_EQ(slot.resetRetries(), Status::InvalidState);
    EXPECT_EQ(slot.setFlags(1), Status::InvalidState);
}

TEST_F(PinTest, SetVerifyAndRecordFormat) {
    ASSERT_EQ(slot.set(pin("123456"), 0x01), Status::Ok);
    EXPECT_TRUE(slot.isSet());
    EXPECT_EQ(slot.flags(), 0x01);
    EXPECT_EQ(slot.verify(pin("123456")), Status::Ok);
    EXPECT_EQ(slot.retries(), 3);
    // Stored sealed under "pin/user", 52-byte plaintext.
    uint8_t rec[64];
    size_t len = 0;
    ASSERT_EQ(env->sealed.get("pin/user", rec, sizeof rec, len), Status::Ok);
    EXPECT_EQ(len, 52u);
    EXPECT_EQ(rec[0], 1);
    EXPECT_EQ(rec[1], 3);
    EXPECT_EQ(rec[2], 3);
    EXPECT_EQ(rec[3], 1);
}

TEST_F(PinTest, WrongPinConsumesRetriesThenBlocks) {
    slot.set(pin("123456"));
    EXPECT_EQ(slot.verify(pin("000000")), Status::AuthFailed);
    EXPECT_EQ(slot.retries(), 2);
    EXPECT_EQ(slot.verify(pin("12345")), Status::AuthFailed);  // Prefix is not enough.
    EXPECT_EQ(slot.retries(), 1);
    EXPECT_EQ(slot.verify(pin("1234567")), Status::AuthFailed);
    EXPECT_EQ(slot.retries(), 0);
    EXPECT_TRUE(slot.blocked());
    EXPECT_EQ(slot.verify(pin("123456")), Status::Blocked);  // Even the right PIN.
    ASSERT_EQ(slot.resetRetries(), Status::Ok);
    EXPECT_EQ(slot.verify(pin("123456")), Status::Ok);
}

TEST_F(PinTest, SuccessRestoresCounter) {
    slot.set(pin("123456"));
    slot.verify(pin("bad"));
    slot.verify(pin("bad"));
    EXPECT_EQ(slot.retries(), 1);
    EXPECT_EQ(slot.verify(pin("123456")), Status::Ok);
    EXPECT_EQ(slot.retries(), 3);
}

TEST_F(PinTest, StatePersistsAcrossReload) {
    slot.set(pin("123456"), 0x80);
    slot.verify(pin("bad"));
    PinSlot again(env->sealed, env->se, "user", 3);
    ASSERT_EQ(again.load(), Status::Ok);
    EXPECT_TRUE(again.isSet());
    EXPECT_EQ(again.retries(), 2);
    EXPECT_EQ(again.flags(), 0x80);
    EXPECT_EQ(again.verify(pin("123456")), Status::Ok);
}

TEST_F(PinTest, SamePinDifferentSaltDifferentHash) {
    PinSlot other(env->sealed, env->se, "admin", 3);
    slot.set(pin("12345678"));
    other.set(pin("12345678"));
    uint8_t a[64], b[64];
    size_t la = 0, lb = 0;
    env->sealed.get("pin/user", a, sizeof a, la);
    env->sealed.get("pin/admin", b, sizeof b, lb);
    EXPECT_NE(ahsm::test::toHex(a + 4, 48), ahsm::test::toHex(b + 4, 48));
}

TEST_F(PinTest, PowerLossDuringVerifyKeepsAttemptConsumed) {
    slot.set(pin("123456"));
    // The decrement is written before the comparison: if the write of the
    // decremented counter fails nothing is compared and nothing changes...
    env->storage.failPutAfter(1);
    EXPECT_EQ(slot.verify(pin("123456")), Status::IoError);
    EXPECT_EQ(slot.retries(), 3);
    // ...and if power is cut after the decrement (the restore write fails),
    // the attempt stays consumed on the next boot even for the right PIN.
    env->storage.failPutAfter(2);
    EXPECT_EQ(slot.verify(pin("123456")), Status::IoError);
    PinSlot reboot(env->sealed, env->se, "user", 3);
    ASSERT_EQ(reboot.load(), Status::Ok);
    EXPECT_EQ(reboot.retries(), 2);
}

TEST_F(PinTest, PowerLossCannotGiveFreeAttempts) {
    slot.set(pin("123456"));
    // Attacker cuts power right after each wrong comparison: the counter
    // was already persisted, so every attempt is accounted for.
    for (int i = 0; i < 3; ++i) {
        PinSlot s(env->sealed, env->se, "user", 3);
        ASSERT_EQ(s.load(), Status::Ok);
        EXPECT_EQ(s.verify(pin("guess")), Status::AuthFailed);
    }
    PinSlot s(env->sealed, env->se, "user", 3);
    s.load();
    EXPECT_TRUE(s.blocked());
}

TEST_F(PinTest, FailedSetRollsBack) {
    slot.set(pin("111111"));
    env->storage.failPutAfter(1);
    EXPECT_EQ(slot.set(pin("222222")), Status::IoError);
    EXPECT_EQ(slot.verify(pin("111111")), Status::Ok);
    env->se.failNext(1);
    EXPECT_EQ(slot.set(pin("222222")), Status::IoError);
    EXPECT_EQ(slot.verify(pin("111111")), Status::Ok);
}

TEST_F(PinTest, MaxRetries) {
    EXPECT_EQ(slot.setMaxRetries(0), Status::InvalidArgument);
    EXPECT_EQ(slot.setMaxRetries(16), Status::InvalidArgument);
    ASSERT_EQ(slot.setMaxRetries(5), Status::Ok);  // Before set(): kept for set().
    slot.set(pin("123456"));
    EXPECT_EQ(slot.retries(), 5);
    slot.verify(pin("bad"));
    ASSERT_EQ(slot.setMaxRetries(10), Status::Ok);
    EXPECT_EQ(slot.retries(), 10);
    EXPECT_EQ(slot.maxRetries(), 10);
    PinSlot clamp(env->sealed, env->se, "clamp", 99);
    EXPECT_EQ(clamp.maxRetries(), 15);
}

TEST_F(PinTest, FlagsAndErase) {
    slot.set(pin("123456"));
    ASSERT_EQ(slot.setFlags(0x42), Status::Ok);
    PinSlot again(env->sealed, env->se, "user", 3);
    again.load();
    EXPECT_EQ(again.flags(), 0x42);
    ASSERT_EQ(slot.erase(), Status::Ok);
    EXPECT_FALSE(slot.isSet());
    EXPECT_FALSE(env->sealed.exists("pin/user"));
    EXPECT_EQ(slot.erase(), Status::Ok);  // Idempotent.
}

TEST_F(PinTest, InvalidNames) {
    PinSlot tooLong(env->sealed, env->se, "abcdefghijklmnopq", 3);  // 17 chars.
    EXPECT_EQ(tooLong.load(), Status::InvalidArgument);
    EXPECT_EQ(tooLong.set(pin("1")), Status::InvalidArgument);
    PinSlot empty(env->sealed, env->se, "", 3);
    EXPECT_EQ(empty.load(), Status::InvalidArgument);
    PinSlot max(env->sealed, env->se, "abcdefghijklmnop", 3);  // 16 chars.
    EXPECT_EQ(max.load(), Status::Ok);
    EXPECT_EQ(max.set(pin("1")), Status::Ok);
}

TEST_F(PinTest, CorruptedRecord) {
    env->sealed.put("pin/user", ByteView::fromString("short"));
    EXPECT_EQ(slot.load(), Status::Corrupted);
    env->storage.put("pin/user", ByteView::fromString("not sealed at all, garbage...........!"));
    EXPECT_EQ(slot.load(), Status::Corrupted);
}

TEST_F(PinTest, OverlongPinRejected) {
    std::vector<uint8_t> big(256, '1');
    EXPECT_EQ(slot.set(ByteView(big.data(), big.size())), Status::InvalidArgument);
    slot.set(pin("123456"));
    EXPECT_EQ(slot.verify(ByteView(big.data(), big.size())), Status::AuthFailed);
}
