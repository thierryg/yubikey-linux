// SPDX-License-Identifier: MIT
/**
 * @file test_storage_sealed.cpp
 * @brief SealedStorage: round trip, record format, tamper detection,
 *        key-name binding, wrong master key, secure element failures.
 */
#include <gtest/gtest.h>

#include <memory>

#include "ahsm/crypto/hmac.h"
#include "fakes.h"

using namespace ahsm;
using ahsm::test::TestEnv;
using ahsm::test::toHex;

namespace {

std::vector<uint8_t> rawRecord(IStorage& s, const char* key) {
    std::vector<uint8_t> buf(kMaxStorageValue);
    size_t len = 0;
    EXPECT_EQ(s.get(key, buf.data(), buf.size(), len), Status::Ok);
    buf.resize(len);
    return buf;
}

std::string sealedString(SealedStorage& s, const char* key, Status* st = nullptr) {
    uint8_t buf[SealedStorage::kMaxValue];
    size_t len = 0;
    Status r = s.get(key, buf, sizeof buf, len);
    if (st) *st = r;
    return r == Status::Ok ? std::string(reinterpret_cast<char*>(buf), len) : std::string();
}

}  // namespace

class SealedTest : public ::testing::Test {
protected:
    std::unique_ptr<TestEnv> env{new TestEnv()};
};

TEST_F(SealedTest, BeginCreatesMasterKeyOnce) {
    EXPECT_TRUE(env->se.exists(oid::kDeviceMaster));
    EXPECT_EQ(env->se.typeOf(oid::kDeviceMaster), KeyType::HmacKey);
    size_t before = env->se.objectCount();
    EXPECT_EQ(env->sealed.begin(), Status::Ok);
    EXPECT_EQ(env->se.objectCount(), before);
}

TEST_F(SealedTest, BeginRejectsWrongMasterType) {
    env->se.generate(oid::kDeviceMaster, KeyType::EcP256);
    EXPECT_EQ(env->sealed.begin(), Status::Corrupted);
}

TEST_F(SealedTest, RoundTripAllPaddingLengths) {
    for (size_t n = 0; n <= 40; ++n) {
        std::string v(n, static_cast<char>('a' + n % 26));
        ASSERT_EQ(env->sealed.put("rec", ByteView(reinterpret_cast<const uint8_t*>(v.data()), v.size())), Status::Ok);
        std::vector<uint8_t> raw = rawRecord(env->storage, "rec");
        EXPECT_EQ(raw.size(), 1 + 16 + (n / 16 + 1) * 16 + 16);
        EXPECT_EQ(raw[0], 0x01);
        EXPECT_EQ(sealedString(env->sealed, "rec"), v);
    }
}

TEST_F(SealedTest, MaxValue) {
    std::vector<uint8_t> v(SealedStorage::kMaxValue, 0x42);
    ASSERT_EQ(env->sealed.put("max", ByteView(v.data(), v.size())), Status::Ok);
    std::vector<uint8_t> big(SealedStorage::kMaxValue + 1);
    EXPECT_EQ(env->sealed.put("big", ByteView(big.data(), big.size())), Status::InvalidArgument);
    std::vector<uint8_t> out(SealedStorage::kMaxValue);
    size_t len = 0;
    ASSERT_EQ(env->sealed.get("max", out.data(), out.size(), len), Status::Ok);
    EXPECT_EQ(out, v);
}

TEST_F(SealedTest, CiphertextHidesPlaintextAndUsesFreshNonce) {
    const char* secret = "JBSWY3DPEHPK3PXP-secret-seed";
    env->sealed.put("s", ByteView::fromString(secret));
    std::vector<uint8_t> r1 = rawRecord(env->storage, "s");
    std::string raw(r1.begin(), r1.end());
    EXPECT_EQ(raw.find("secret"), std::string::npos);
    env->sealed.put("s", ByteView::fromString(secret));
    std::vector<uint8_t> r2 = rawRecord(env->storage, "s");
    EXPECT_NE(toHex(r1), toHex(r2));  // New nonce each time.
}

TEST_F(SealedTest, MatchesDocumentedFormat) {
    // Recompute the record independently from the documented construction.
    env->sealed.put("fmt", ByteView::fromString("hello"));
    std::vector<uint8_t> raw = rawRecord(env->storage, "fmt");
    uint8_t macKey[32];
    ASSERT_EQ(deviceDerive(env->se, "sealed/mac", ByteView(), macKey), Status::Ok);
    uint8_t direct[32];
    const char label[] = "ahsm/sealed/mac";
    ASSERT_EQ(env->se.hmacSha256(oid::kDeviceMaster, ByteView::fromString(label), direct), Status::Ok);
    EXPECT_EQ(toHex(macKey, 32), toHex(direct, 32));
    Hmac h(HashAlg::Sha256, ByteView(macKey, 32));
    uint8_t v = 0x01;
    h.update(ByteView(&v, 1));
    h.update(ByteView::fromString("fmt"));
    h.update(ByteView(raw.data() + 1, raw.size() - 1 - 16));
    uint8_t tag[32];
    h.finish(tag);
    EXPECT_EQ(toHex(tag, 16), toHex(raw.data() + raw.size() - 16, 16));
}

TEST_F(SealedTest, TamperAnyByteIsDetected) {
    env->sealed.put("t", ByteView::fromString("tamper me please"));
    std::vector<uint8_t> raw = rawRecord(env->storage, "t");
    for (size_t i = 0; i < raw.size(); ++i) {
        std::vector<uint8_t> bad = raw;
        bad[i] ^= 0x01;
        env->storage.put("t", ByteView(bad.data(), bad.size()));
        Status st;
        sealedString(env->sealed, "t", &st);
        ASSERT_EQ(st, Status::Corrupted) << "byte " << i;
    }
}

TEST_F(SealedTest, TruncatedOrBadVersionRejected) {
    env->sealed.put("t", ByteView::fromString("x"));
    std::vector<uint8_t> raw = rawRecord(env->storage, "t");
    for (size_t n : {size_t(0), size_t(1), size_t(32), size_t(48), raw.size() - 1}) {
        env->storage.put("t", ByteView(raw.data(), n));
        Status st;
        sealedString(env->sealed, "t", &st);
        EXPECT_EQ(st, Status::Corrupted) << n;
    }
}

TEST_F(SealedTest, RecordBoundToKeyName) {
    env->sealed.put("pin/user", ByteView::fromString("value-A"));
    std::vector<uint8_t> raw = rawRecord(env->storage, "pin/user");
    env->storage.put("pin/admin", ByteView(raw.data(), raw.size()));
    Status st;
    sealedString(env->sealed, "pin/admin", &st);
    EXPECT_EQ(st, Status::Corrupted);
    EXPECT_EQ(sealedString(env->sealed, "pin/user"), "value-A");
}

TEST_F(SealedTest, WrongMasterKeyCannotOpen) {
    env->sealed.put("k", ByteView::fromString("secret"));
    std::vector<uint8_t> raw = rawRecord(env->storage, "k");
    // Another device (different master key) with a copy of the flash.
    std::unique_ptr<TestEnv> other(new TestEnv());
    other->se.erase(oid::kDeviceMaster);
    other->se.importSecret(oid::kDeviceMaster, ByteView::fromString("another-device-master-key-000000"));
    other->storage.put("k", ByteView(raw.data(), raw.size()));
    Status st;
    sealedString(other->sealed, "k", &st);
    EXPECT_EQ(st, Status::Corrupted);
}

TEST_F(SealedTest, MissingAndSmallBuffer) {
    Status st;
    sealedString(env->sealed, "nope", &st);
    EXPECT_EQ(st, Status::NotFound);
    env->sealed.put("k", ByteView::fromString("12345"));
    uint8_t out[4];
    size_t len = 0;
    EXPECT_EQ(env->sealed.get("k", out, sizeof out, len), Status::BufferTooSmall);
    EXPECT_EQ(len, 5u);
}

TEST_F(SealedTest, SecureElementFailures) {
    env->se.failNext(1);  // random() for the nonce.
    EXPECT_EQ(env->sealed.put("k", ByteView::fromString("v")), Status::IoError);
    EXPECT_FALSE(env->sealed.exists("k"));
    ASSERT_EQ(env->sealed.put("k", ByteView::fromString("v")), Status::Ok);
    env->se.failNext(1);  // Key derivation during get().
    Status st;
    sealedString(env->sealed, "k", &st);
    EXPECT_EQ(st, Status::IoError);
    EXPECT_EQ(sealedString(env->sealed, "k"), "v");
}

TEST_F(SealedTest, StorageFailurePropagates) {
    env->storage.failPutAfter(1);
    EXPECT_EQ(env->sealed.put("k", ByteView::fromString("v")), Status::IoError);
    EXPECT_FALSE(env->sealed.exists("k"));
}

TEST_F(SealedTest, DeviceDeriveIsDeterministicAndLabelled) {
    uint8_t a[32], b[32], c[32], d[32];
    ASSERT_EQ(deviceDerive(env->se, "fido", ByteView::fromString("ctx"), a), Status::Ok);
    ASSERT_EQ(deviceDerive(env->se, "fido", ByteView::fromString("ctx"), b), Status::Ok);
    ASSERT_EQ(deviceDerive(env->se, "fido", ByteView::fromString("cty"), c), Status::Ok);
    ASSERT_EQ(deviceDerive(env->se, "oath", ByteView::fromString("ctx"), d), Status::Ok);
    EXPECT_EQ(toHex(a, 32), toHex(b, 32));
    EXPECT_NE(toHex(a, 32), toHex(c, 32));
    EXPECT_NE(toHex(a, 32), toHex(d, 32));
    std::vector<uint8_t> huge(600);
    EXPECT_EQ(deviceDerive(env->se, "x", ByteView(huge.data(), huge.size()), a), Status::InvalidArgument);
}
