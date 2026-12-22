// SPDX-License-Identifier: MIT
/**
 * @file test_common_bytes.cpp
 * @brief ByteView, ByteReader, ByteWriter, FixedBuffer, secure helpers, Status.
 */
#include <gtest/gtest.h>

#include "ahsm/common/bytes.h"
#include "ahsm/common/secure.h"
#include "fakes.h"

using namespace ahsm;
using ahsm::test::hex;
using ahsm::test::toHex;
using ahsm::test::view;

TEST(ByteView, BasicsAndSub) {
    std::vector<uint8_t> d = hex("0102030405");
    ByteView v = view(d);
    EXPECT_EQ(v.size(), 5u);
    EXPECT_FALSE(v.empty());
    EXPECT_EQ(toHex(v.sub(1, 2)), "0203");
    EXPECT_EQ(toHex(v.sub(3)), "0405");
    EXPECT_EQ(toHex(v.sub(4, 100)), "05");  // Clamped.
    EXPECT_TRUE(v.sub(5).empty());
    EXPECT_TRUE(v.sub(6).empty());
    EXPECT_TRUE(ByteView().empty());
    EXPECT_EQ(ByteView::fromString("ab").size(), 2u);
    EXPECT_EQ(ByteView::fromString(nullptr).size(), 0u);
}

TEST(ByteView, EqualityAndPrefix) {
    std::vector<uint8_t> a = hex("a000000527"), b = hex("a000000527"), c = hex("a0000005");
    EXPECT_TRUE(view(a) == view(b));
    EXPECT_TRUE(view(a) != view(c));
    EXPECT_TRUE(view(a).startsWith(view(c)));
    EXPECT_FALSE(view(c).startsWith(view(a)));
    EXPECT_TRUE(view(a).startsWith(ByteView()));
    EXPECT_TRUE(ByteView() == ByteView());
}

TEST(ByteReader, ReadsBigEndian) {
    std::vector<uint8_t> d = hex("01 0203 04050607 0809 0a0b");
    ByteReader r(view(d));
    EXPECT_EQ(r.u8(), 0x01);
    EXPECT_EQ(r.u16(), 0x0203);
    EXPECT_EQ(r.u32(), 0x04050607u);
    EXPECT_EQ(r.peek(), 0x08);
    EXPECT_EQ(toHex(r.bytes(2)), "0809");
    EXPECT_EQ(r.remaining(), 2u);
    uint8_t out[2];
    EXPECT_TRUE(r.copy(out, 1));
    EXPECT_EQ(out[0], 0x0a);
    EXPECT_EQ(toHex(r.rest()), "0b");
    EXPECT_TRUE(r.atEnd());
    EXPECT_TRUE(r.ok());
}

TEST(ByteReader, StickyErrorOnOverrun) {
    std::vector<uint8_t> d = hex("0102");
    ByteReader r(view(d));
    EXPECT_EQ(r.u32(), 0u);
    EXPECT_FALSE(r.ok());
    EXPECT_EQ(r.u8(), 0);  // Stays failed even though a byte is left.
    EXPECT_EQ(r.remaining(), 0u);
    EXPECT_TRUE(r.rest().empty());
    EXPECT_EQ(r.peek(), 0);
    ByteReader r2(view(d));
    EXPECT_FALSE(r2.skip(3));
    EXPECT_FALSE(r2.ok());
    ByteReader r3(view(d));
    uint8_t out[4];
    EXPECT_FALSE(r3.copy(out, 3));
    ByteReader r4(view(d));
    // A huge length must not wrap around.
    EXPECT_TRUE(r4.bytes(SIZE_MAX).empty());
    EXPECT_FALSE(r4.ok());
}

TEST(ByteWriter, WritesAndOverflows) {
    uint8_t buf[8];
    ByteWriter w(buf, sizeof buf);
    EXPECT_TRUE(w.u8(0x01));
    EXPECT_TRUE(w.u16(0x0203));
    EXPECT_TRUE(w.u32(0x04050607));
    EXPECT_EQ(w.remaining(), 1u);
    EXPECT_FALSE(w.u16(0xFFFF));
    EXPECT_FALSE(w.ok());
    EXPECT_FALSE(w.u8(0x08));  // Sticky.
    EXPECT_EQ(w.status(), Status::BufferTooSmall);
    EXPECT_EQ(toHex(w.view()), "01020304050607");
    w.clear();
    EXPECT_TRUE(w.ok());
    EXPECT_EQ(w.size(), 0u);
}

TEST(ByteWriter, ReserveTruncatePatchFill) {
    uint8_t buf[16];
    ByteWriter w(buf, sizeof buf);
    uint8_t* p = w.reserve(4);
    ASSERT_NE(p, nullptr);
    memset(p, 0xAA, 4);
    w.truncate(2);
    EXPECT_EQ(w.size(), 2u);
    w.truncate(10);  // Never grows.
    EXPECT_EQ(w.size(), 2u);
    EXPECT_TRUE(w.patch(0, 0x55));
    EXPECT_FALSE(w.patch(2, 0x55));
    EXPECT_TRUE(w.fill(0x00, 2));
    EXPECT_TRUE(w.bytes("\x01\x02", 2));
    EXPECT_EQ(toHex(w.view()), "55aa00000102");
    EXPECT_EQ(w.reserve(100), nullptr);
    EXPECT_EQ(w.status(), Status::BufferTooSmall);
}

TEST(FixedBuffer, AssignAppendResize) {
    FixedBuffer<4> b;
    EXPECT_TRUE(b.empty());
    std::vector<uint8_t> d = hex("010203");
    EXPECT_TRUE(b.assign(view(d)));
    EXPECT_FALSE(b.append(view(d)));  // 6 > 4.
    EXPECT_EQ(b.size(), 3u);
    EXPECT_TRUE(b.append(view(d).sub(0, 1)));
    EXPECT_EQ(toHex(b.view()), "01020301");
    EXPECT_FALSE(b.resize(5));
    EXPECT_TRUE(b.resize(1));
    EXPECT_EQ(b[0], 1);
    std::vector<uint8_t> big(5);
    EXPECT_FALSE(b.assign(view(big)));
    ByteWriter w = b.writer();
    EXPECT_EQ(w.capacity(), 4u);
    b.clear();
    EXPECT_EQ(b.size(), 0u);
}

TEST(Bytes, EndianHelpers) {
    uint8_t b[8];
    storeBe16(b, 0x1234);
    EXPECT_EQ(loadBe16(b), 0x1234);
    storeBe32(b, 0xDEADBEEF);
    EXPECT_EQ(loadBe32(b), 0xDEADBEEFu);
    storeBe64(b, 0x0102030405060708ULL);
    EXPECT_EQ(toHex(b, 8), "0102030405060708");
}

TEST(Secure, CtEqualAndZero) {
    std::vector<uint8_t> a = hex("00112233"), b = hex("00112233"), c = hex("00112234");
    EXPECT_TRUE(ctEqual(a.data(), b.data(), 4));
    EXPECT_FALSE(ctEqual(a.data(), c.data(), 4));
    EXPECT_TRUE(ctEqual(view(a), view(b)));
    EXPECT_FALSE(ctEqual(view(a), view(a).sub(1)));
    EXPECT_TRUE(ctEqual(a.data(), c.data(), 0));
    secureZero(a.data(), a.size());
    EXPECT_EQ(toHex(a), "00000000");
    {
        Wipe w(b.data(), b.size());
    }
    EXPECT_EQ(toHex(b), "00000000");
    SecretBuffer<8> s;
    s.assign(view(c));
    s.wipe();
    EXPECT_EQ(s.size(), 0u);
    EXPECT_EQ(s[0], 0);
}

TEST(Status, NamesAreStable) {
    EXPECT_STREQ(toString(Status::Ok), "ok");
    EXPECT_STREQ(toString(Status::Corrupted), "corrupted");
    EXPECT_STREQ(toString(static_cast<Status>(200)), "unknown");
    EXPECT_TRUE(ok(Status::Ok));
    EXPECT_FALSE(ok(Status::IoError));
    auto f = [](Status s) -> Status {
        AHSM_TRY(s);
        return Status::InvalidState;
    };
    EXPECT_EQ(f(Status::Ok), Status::InvalidState);
    EXPECT_EQ(f(Status::NotFound), Status::NotFound);
}
