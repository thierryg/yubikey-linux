// SPDX-License-Identifier: MIT
/**
 * @file test_common_tlv.cpp
 * @brief BER-TLV reader and writer (ISO/IEC 7816-4 subset).
 */
#include <gtest/gtest.h>

#include "ahsm/common/tlv.h"
#include "fakes.h"

using namespace ahsm;
using ahsm::test::hex;
using ahsm::test::toHex;
using ahsm::test::view;

TEST(TlvReader, ShortAndLongForms) {
    std::vector<uint8_t> big(300, 0xEE);
    std::vector<uint8_t> d = hex("4F 02 A0 00   5F50 01 41   7F49 81 03 860101");
    std::vector<uint8_t> l82 = hex("53 82 01 2C");
    d.insert(d.end(), l82.begin(), l82.end());
    d.insert(d.end(), big.begin(), big.end());
    TlvReader r(view(d));
    Tlv t;
    ASSERT_TRUE(r.next(t));
    EXPECT_EQ(t.tag, 0x4Fu);
    EXPECT_FALSE(t.constructed);
    EXPECT_EQ(toHex(t.value), "a000");
    ASSERT_TRUE(r.next(t));
    EXPECT_EQ(t.tag, 0x5F50u);
    EXPECT_EQ(toHex(t.value), "41");
    ASSERT_TRUE(r.next(t));
    EXPECT_EQ(t.tag, 0x7F49u);
    EXPECT_TRUE(t.constructed);
    EXPECT_EQ(toHex(t.value), "860101");
    ASSERT_TRUE(r.next(t));
    EXPECT_EQ(t.tag, 0x53u);
    EXPECT_EQ(t.value.size(), 300u);
    EXPECT_FALSE(r.next(t));
    EXPECT_TRUE(r.ok());
    EXPECT_TRUE(r.atEnd());
}

TEST(TlvReader, ThreeByteTagAnd83Length) {
    std::vector<uint8_t> d = hex("5FC105 83 000002 AABB");
    TlvReader r(view(d));
    Tlv t;
    ASSERT_TRUE(r.next(t));
    EXPECT_EQ(t.tag, 0x5FC105u);
    EXPECT_EQ(toHex(t.value), "aabb");
}

TEST(TlvReader, Malformed) {
    const char* bad[] = {
        "4F 05 0102",       // Value truncated.
        "4F",               // Missing length.
        "4F 84 00000001 00",  // Unsupported length form.
        "5F 81 81 01 00",   // Tag longer than three bytes.
        "4F 82 01",         // Truncated long length.
    };
    for (const char* b : bad) {
        std::vector<uint8_t> d = hex(b);
        TlvReader r(view(d));
        Tlv t;
        EXPECT_FALSE(r.next(t)) << b;
        EXPECT_FALSE(r.ok()) << b;
    }
}

TEST(TlvReader, Find) {
    std::vector<uint8_t> d = hex("4F01AA 5001BB 5F2D02656E");
    Tlv t;
    ASSERT_TRUE(TlvReader::find(view(d), 0x5F2D, t));
    EXPECT_EQ(toHex(t.value), "656e");
    EXPECT_FALSE(TlvReader::find(view(d), 0x51, t));
}

TEST(TlvWriter, PutAndHeaderSize) {
    uint8_t buf[600];
    ByteWriter w(buf, sizeof buf);
    TlvWriter tw(w);
    EXPECT_TRUE(tw.putU8(0x01, 0x42));
    std::vector<uint8_t> v200(200, 1), v300(300, 2);
    EXPECT_TRUE(tw.put(0x5F50, view(v200)));
    EXPECT_TRUE(tw.put(0x5FC105, view(v300)));
    EXPECT_EQ(w.size(), 3u + (2 + 2 + 200) + (3 + 3 + 300));
    EXPECT_EQ(toHex(w.view().sub(0, 7)), "0101425f5081c8");
    EXPECT_EQ(toHex(w.view().sub(207, 6)), "5fc10582012c");
    EXPECT_EQ(TlvWriter::headerSize(0x01, 0x7F), 2u);
    EXPECT_EQ(TlvWriter::headerSize(0x5F50, 0x80), 4u);
    EXPECT_EQ(TlvWriter::headerSize(0x5FC105, 0x100), 6u);
    ByteWriter w2(buf, 4);
    TlvWriter tw2(w2);
    EXPECT_FALSE(tw2.put(0x53, view(v200)));
    ByteWriter w3(buf, sizeof buf);
    EXPECT_FALSE(TlvWriter::writeLength(w3, 0x10000));
}

TEST(TlvWriter, NestedMinimalReencoding) {
    for (size_t inner : {size_t(5), size_t(130), size_t(300)}) {
        std::vector<uint8_t> buf(1024);
        ByteWriter w(buf.data(), buf.size());
        TlvWriter tw(w);
        size_t m = tw.begin(0x7F49);
        std::vector<uint8_t> v(inner, 0x33);
        tw.put(0x86, view(v));
        ASSERT_TRUE(tw.end(m));
        // Parse back: outer then inner.
        TlvReader r(w.view());
        Tlv outer;
        ASSERT_TRUE(r.next(outer));
        EXPECT_EQ(outer.tag, 0x7F49u);
        EXPECT_TRUE(r.atEnd());
        Tlv in;
        ASSERT_TRUE(TlvReader::find(outer.value, 0x86, in));
        EXPECT_EQ(in.value.size(), inner);
        EXPECT_EQ(w.size(), TlvWriter::headerSize(0x7F49, outer.value.size()) + outer.value.size());
    }
}

TEST(TlvWriter, EndFailsOnOverflow) {
    uint8_t buf[6];
    ByteWriter w(buf, sizeof buf);
    TlvWriter tw(w);
    size_t m = tw.begin(0x7F49);
    std::vector<uint8_t> v(10);
    tw.put(0x86, view(v));
    EXPECT_FALSE(tw.end(m));
}
