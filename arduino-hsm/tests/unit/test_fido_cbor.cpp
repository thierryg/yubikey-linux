// SPDX-License-Identifier: MIT
// CBOR encoder/decoder of the FIDO module (RFC 8949 Appendix A vectors,
// CTAP2 canonical form, malformed and limit cases).
#include <gtest/gtest.h>

#include "ahsm/fido/cbor.h"
#include "fakes.h"
#include "test_fido_util.h"

namespace ahsm {
namespace fido {
namespace {

using test::Bytes;
using test::hex;
using test::toHex;
using test::view;

std::string encodeWith(void (*fn)(CborWriter&)) {
    uint8_t buf[256];
    ByteWriter bw(buf, sizeof buf);
    CborWriter w(bw);
    fn(w);
    EXPECT_TRUE(w.ok());
    return toHex(bw.view());
}

TEST(FidoCborEncode, UnsignedIntegersShortestForm) {
    struct {
        uint64_t v;
        const char* hex;
    } cases[] = {{0, "00"},
                 {1, "01"},
                 {10, "0a"},
                 {23, "17"},
                 {24, "1818"},
                 {25, "1819"},
                 {100, "1864"},
                 {255, "18ff"},
                 {256, "190100"},
                 {1000, "1903e8"},
                 {65535, "19ffff"},
                 {65536, "1a00010000"},
                 {1000000, "1a000f4240"},
                 {1000000000000ull, "1b000000e8d4a51000"},
                 {18446744073709551615ull, "1bffffffffffffffff"}};
    for (const auto& c : cases) {
        uint8_t buf[16];
        ByteWriter bw(buf, sizeof buf);
        CborWriter w(bw);
        ASSERT_TRUE(w.uint(c.v));
        EXPECT_EQ(toHex(bw.view()), c.hex) << c.v;
        EXPECT_EQ(CborWriter::headSize(c.v), bw.size());
    }
}

TEST(FidoCborEncode, NegativeIntegers) {
    struct {
        int64_t v;
        const char* hex;
    } cases[] = {{-1, "20"},       {-10, "29"},         {-24, "37"},
                 {-25, "3818"},    {-100, "3863"},      {-1000, "3903e7"},
                 {-7, "26"},       {-8, "27"},          {INT64_MIN, "3b7fffffffffffffff"}};
    for (const auto& c : cases) {
        uint8_t buf[16];
        ByteWriter bw(buf, sizeof buf);
        CborWriter w(bw);
        ASSERT_TRUE(w.integer(c.v));
        EXPECT_EQ(toHex(bw.view()), c.hex) << c.v;
    }
}

TEST(FidoCborEncode, StringsArraysMapsSimple) {
    EXPECT_EQ(encodeWith([](CborWriter& w) { w.bytes(ByteView()); }), "40");
    EXPECT_EQ(encodeWith([](CborWriter& w) {
                  const uint8_t b[] = {1, 2, 3, 4};
                  w.bytes(ByteView(b));
              }),
              "4401020304");
    EXPECT_EQ(encodeWith([](CborWriter& w) { w.text(""); }), "60");
    EXPECT_EQ(encodeWith([](CborWriter& w) { w.text("IETF"); }), "6449455446");
    EXPECT_EQ(encodeWith([](CborWriter& w) { w.text("\xc3\xbc"); }), "62c3bc");
    EXPECT_EQ(encodeWith([](CborWriter& w) {
                  w.array(3);
                  w.uint(1);
                  w.array(2);
                  w.uint(2);
                  w.uint(3);
                  w.array(2);
                  w.uint(4);
                  w.uint(5);
              }),
              "8301820203820405");
    EXPECT_EQ(encodeWith([](CborWriter& w) {
                  w.map(2);
                  w.uint(1);
                  w.uint(2);
                  w.uint(3);
                  w.uint(4);
              }),
              "a201020304");
    EXPECT_EQ(encodeWith([](CborWriter& w) { w.boolean(false); }), "f4");
    EXPECT_EQ(encodeWith([](CborWriter& w) { w.boolean(true); }), "f5");
    EXPECT_EQ(encodeWith([](CborWriter& w) { w.null(); }), "f6");
}

TEST(FidoCborEncode, OverflowIsStickyAndReported) {
    uint8_t buf[4];
    ByteWriter bw(buf, sizeof buf);
    CborWriter w(bw);
    EXPECT_TRUE(w.uint(1));
    EXPECT_FALSE(w.text("hello"));
    EXPECT_FALSE(w.ok());
    EXPECT_FALSE(w.uint(0));  // Sticky.
    EXPECT_EQ(bw.status(), Status::BufferTooSmall);
}

TEST(FidoCborEncode, LongByteStringHead) {
    Bytes data(300, 0xAB);
    Bytes out(400);
    ByteWriter bw(out.data(), out.size());
    CborWriter w(bw);
    ASSERT_TRUE(w.bytes(view(data)));
    EXPECT_EQ(bw.size(), 303u);
    EXPECT_EQ(out[0], 0x59);
    EXPECT_EQ(out[1], 0x01);
    EXPECT_EQ(out[2], 0x2C);
}

TEST(FidoCborDecode, RoundTripOfRfcVectors) {
    const char* vectors[] = {"00", "17", "1818", "1903e8", "1a000f4240", "1b000000e8d4a51000", "20", "3863",
                             "3903e7", "40", "4401020304", "60", "6449455446", "62c3bc", "80", "83010203",
                             "8301820203820405", "a0", "a201020304", "a26161016162820203", "f4", "f5", "f6", "f7",
                             "826161a161626163"};
    for (const char* v : vectors) {
        Bytes in = hex(v);
        CborItem item;
        ASSERT_EQ(cborDecode(view(in), item), Status::Ok) << v;
        EXPECT_EQ(item.raw.size(), in.size()) << v;
    }
}

TEST(FidoCborDecode, ScalarValues) {
    CborItem item;
    Bytes in = hex("1b000000e8d4a51000");
    ASSERT_EQ(cborDecode(view(in), item), Status::Ok);
    EXPECT_EQ(item.type, CborType::Unsigned);
    EXPECT_EQ(item.value, 1000000000000ull);
    int64_t v = 0;
    EXPECT_TRUE(item.toInt(v));
    EXPECT_EQ(v, 1000000000000ll);

    in = hex("3903e7");
    ASSERT_EQ(cborDecode(view(in), item), Status::Ok);
    EXPECT_EQ(item.type, CborType::Negative);
    EXPECT_TRUE(item.toInt(v));
    EXPECT_EQ(v, -1000);

    in = hex("1bffffffffffffffff");  // Does not fit int64.
    ASSERT_EQ(cborDecode(view(in), item), Status::Ok);
    EXPECT_FALSE(item.toInt(v));
    in = hex("3bffffffffffffffff");
    ASSERT_EQ(cborDecode(view(in), item), Status::Ok);
    EXPECT_FALSE(item.toInt(v));

    in = hex("6449455446");
    ASSERT_EQ(cborDecode(view(in), item), Status::Ok);
    EXPECT_TRUE(item.textEquals("IETF"));
    EXPECT_FALSE(item.textEquals("IETG"));
    EXPECT_FALSE(item.isInt());

    in = hex("f5");
    ASSERT_EQ(cborDecode(view(in), item), Status::Ok);
    EXPECT_TRUE(item.isBool());
    EXPECT_TRUE(item.boolValue());
    in = hex("f7");
    ASSERT_EQ(cborDecode(view(in), item), Status::Ok);
    EXPECT_EQ(item.type, CborType::Undefined);
}

TEST(FidoCborDecode, IteratesArraysAndMaps) {
    Bytes in = hex("a3 01 63616263 20 82 01 02 6474797065 f5");  // {1:"abc", -1:[1,2], "type":true}
    CborItem map;
    ASSERT_EQ(cborDecode(view(in), map), Status::Ok);
    ASSERT_EQ(map.type, CborType::Map);
    EXPECT_EQ(map.value, 3u);

    CborItem v;
    ASSERT_EQ(cborMapGet(map, 1, v), Status::Ok);
    EXPECT_TRUE(v.textEquals("abc"));
    ASSERT_EQ(cborMapGet(map, -1, v), Status::Ok);
    ASSERT_EQ(v.type, CborType::Array);
    CborIterator it(v);
    CborItem e;
    std::vector<int64_t> values;
    while (it.next(e)) {
        int64_t x = 0;
        ASSERT_TRUE(e.toInt(x));
        values.push_back(x);
    }
    EXPECT_EQ(values, (std::vector<int64_t>{1, 2}));
    ASSERT_EQ(cborMapGet(map, "type", v), Status::Ok);
    EXPECT_TRUE(v.boolValue());
    EXPECT_EQ(cborMapGet(map, 2, v), Status::NotFound);
    EXPECT_EQ(cborMapGet(map, "missing", v), Status::NotFound);
    CborItem notMap;
    Bytes arr = hex("80");
    ASSERT_EQ(cborDecode(view(arr), notMap), Status::Ok);
    EXPECT_EQ(cborMapGet(notMap, 1, v), Status::InvalidArgument);
    EXPECT_EQ(cborMapGet(notMap, "x", v), Status::InvalidArgument);
}

TEST(FidoCborDecode, ConsumedAllowsTrailingData) {
    Bytes in = hex("01 02");
    CborItem item;
    EXPECT_EQ(cborDecode(view(in), item), Status::InvalidArgument);  // Trailing byte.
    size_t used = 0;
    ASSERT_EQ(cborDecode(view(in), item, &used), Status::Ok);
    EXPECT_EQ(used, 1u);
}

TEST(FidoCborDecode, RejectsMalformedInput) {
    const char* bad[] = {
        "",                // Empty.
        "18",              // Missing argument byte.
        "19 01",           // Truncated 16-bit argument.
        "1a 0000",         // Truncated 32-bit argument.
        "1b 00000000",     // Truncated 64-bit argument.
        "1c",              // Reserved additional info 28.
        "1f",              // Indefinite length on an integer.
        "44 0102",         // Byte string longer than input.
        "5f 41 01 ff",     // Indefinite byte string.
        "9f 01 ff",        // Indefinite array.
        "bf 01 02 ff",     // Indefinite map.
        "82 01",           // Array missing an element.
        "a1 01",           // Map missing a value.
        "c1 1a 514b67b0",  // Tag.
        "f9 3c00",         // Half float.
        "fa 47c35000",     // Single float.
        "fb 3ff199999999999a",  // Double float.
        "f0",              // Unassigned simple value.
        "f8 20",           // Two-byte simple value.
        "ff",              // Lone break.
        "a1 f5 01",        // Map key must be integer or text.
        "a1 41 00 01",     // Byte-string map key.
        "9b ffffffffffffffff",  // Absurd element count.
        "bb 8000000000000000",  // Map count overflowing count*2.
        "7b ffffffffffffffff",  // Absurd text length.
    };
    for (const char* b : bad) {
        Bytes in = hex(b);
        CborItem item;
        EXPECT_NE(cborDecode(view(in), item), Status::Ok) << b;
    }
}

TEST(FidoCborDecode, RejectsInvalidUtf8) {
    const char* bad[] = {
        "61 ff",          // Invalid byte.
        "61 80",          // Lone continuation.
        "62 c0 80",       // Overlong NUL.
        "63 e0 80 80",    // Overlong.
        "63 ed a0 80",    // UTF-16 surrogate.
        "64 f4 90 80 80", // Above U+10FFFF.
        "62 e2 82",       // Truncated sequence inside the string.
    };
    for (const char* b : bad) {
        Bytes in = hex(b);
        CborItem item;
        EXPECT_EQ(cborDecode(view(in), item), Status::InvalidArgument) << b;
    }
    Bytes ok = hex("64 f0 9f 98 80");  // U+1F600
    CborItem item;
    EXPECT_EQ(cborDecode(view(ok), item), Status::Ok);
}

TEST(FidoCborDecode, NestingDepthLimit) {
    // kCborMaxDepth nested arrays are fine, one more is rejected.
    Bytes in(kCborMaxDepth - 1, 0x81);
    in.push_back(0x01);
    CborItem item;
    EXPECT_EQ(cborDecode(view(in), item), Status::Ok);
    Bytes deep(kCborMaxDepth, 0x81);
    deep.push_back(0x01);
    EXPECT_EQ(cborDecode(view(deep), item), Status::NotSupported);
    // A very deep input must not blow the stack.
    Bytes huge(100000, 0x81);
    huge.push_back(0x01);
    EXPECT_NE(cborDecode(view(huge), item), Status::Ok);
}

TEST(FidoCborCanonical, KeyOrdering) {
    auto enc = [](const char* h) { return hex(h); };
    Bytes k1 = enc("01"), k10 = enc("0a"), k24 = enc("1818"), kNeg = enc("20"), kRk = enc("62726b"),
          kUp = enc("627570"), kPlat = enc("64706c6174");
    EXPECT_TRUE(cborCanonicalLess(view(k1), view(k10)));
    EXPECT_TRUE(cborCanonicalLess(view(k10), view(kNeg)));  // Major type 0 before 1.
    EXPECT_TRUE(cborCanonicalLess(view(kNeg), view(k24)));  // Shorter first.
    EXPECT_TRUE(cborCanonicalLess(view(kRk), view(kUp)));
    EXPECT_TRUE(cborCanonicalLess(view(kUp), view(kPlat)));
    EXPECT_FALSE(cborCanonicalLess(view(kUp), view(kUp)));

    CborItem item;
    Bytes good = hex("a3 01 01 20 01 627570 01");
    ASSERT_EQ(cborDecode(view(good), item), Status::Ok);
    EXPECT_TRUE(cborIsCanonical(item));
    Bytes unordered = hex("a2 02 01 01 01");
    ASSERT_EQ(cborDecode(view(unordered), item), Status::Ok);
    EXPECT_FALSE(cborIsCanonical(item));
    Bytes duplicate = hex("a2 01 01 01 02");
    ASSERT_EQ(cborDecode(view(duplicate), item), Status::Ok);
    EXPECT_FALSE(cborIsCanonical(item));
    Bytes nested = hex("81 a2 02 01 01 01");
    ASSERT_EQ(cborDecode(view(nested), item), Status::Ok);
    EXPECT_FALSE(cborIsCanonical(item));
}

TEST(FidoCborUtf8, CodePointCount) {
    EXPECT_EQ(utf8CodePoints(ByteView::fromString("1234")), 4u);
    EXPECT_EQ(utf8CodePoints(ByteView::fromString("\xc3\xa9\xc3\xa9")), 2u);
    EXPECT_EQ(utf8CodePoints(ByteView::fromString("\xf0\x9f\x98\x80" "a")), 2u);
    EXPECT_TRUE(utf8Valid(ByteView::fromString("plain")));
    EXPECT_FALSE(utf8Valid(ByteView::fromString("\xc3")));
}

TEST(FidoCborRoundTrip, DeviceEncoderMatchesIndependentDecoder) {
    uint8_t buf[256];
    ByteWriter bw(buf, sizeof buf);
    CborWriter w(bw);
    w.map(3);
    w.uint(1);
    w.text("packed");
    w.uint(2);
    const uint8_t b[] = {9, 8, 7};
    w.bytes(ByteView(b));
    w.integer(-3);
    w.array(2);
    w.boolean(true);
    w.null();
    ASSERT_TRUE(w.ok());
    test::CV cv;
    ASSERT_TRUE(test::decode(Bytes(buf, buf + bw.size()), cv));
    EXPECT_EQ(cv.get(1)->text, "packed");
    EXPECT_EQ(cv.get(2)->bytes, (Bytes{9, 8, 7}));
    EXPECT_EQ(cv.get(-3)->arr.size(), 2u);
    // And the independent encoder output is accepted by the device decoder.
    Bytes enc = test::encode(cv);
    EXPECT_EQ(enc, Bytes(buf, buf + bw.size()));
    CborItem item;
    EXPECT_EQ(cborDecode(view(enc), item), Status::Ok);
}

}  // namespace
}  // namespace fido
}  // namespace ahsm
