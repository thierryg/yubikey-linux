// SPDX-License-Identifier: MIT
/**
 * @file test_apdu_parse.cpp
 * @brief Command APDU parsing, ISO/IEC 7816-4 section 5.1 (all cases).
 */
#include <gtest/gtest.h>

#include "ahsm/apdu/apdu.h"
#include "fakes.h"

using namespace ahsm;
using ahsm::test::hex;
using ahsm::test::toHex;
using ahsm::test::view;

namespace {
Apdu parse(const std::string& h, Status expect = Status::Ok) {
    std::vector<uint8_t> d = hex(h);
    Apdu a;
    EXPECT_EQ(parseApdu(view(d), a), expect) << h;
    // Data views point into d; copy what the tests need before d dies.
    return a;
}
}  // namespace

TEST(ApduParse, Case1) {
    Apdu a = parse("00A40400");
    EXPECT_EQ(a.cla, 0x00);
    EXPECT_EQ(a.ins, 0xA4);
    EXPECT_EQ(a.p1, 0x04);
    EXPECT_EQ(a.p2, 0x00);
    EXPECT_FALSE(a.hasLe);
    EXPECT_TRUE(a.data.empty());
}

TEST(ApduParse, Case2Short) {
    Apdu a = parse("00CA006E10");
    EXPECT_TRUE(a.hasLe);
    EXPECT_EQ(a.le, 0x10u);
    EXPECT_FALSE(a.extended);
    EXPECT_EQ(parse("00CA006E00").le, 256u);
}

TEST(ApduParse, Case3And4Short) {
    std::vector<uint8_t> d = hex("0020008106313233343536");
    Apdu a;
    ASSERT_EQ(parseApdu(view(d), a), Status::Ok);
    EXPECT_EQ(toHex(a.data), "313233343536");
    EXPECT_FALSE(a.hasLe);
    std::vector<uint8_t> d4 = hex("00A4040005A00000030800");
    ASSERT_EQ(parseApdu(view(d4), a), Status::Ok);
    EXPECT_EQ(toHex(a.data), "a000000308");
    EXPECT_TRUE(a.hasLe);
    EXPECT_EQ(a.le, 256u);
}

TEST(ApduParse, ExtendedCases) {
    Apdu a = parse("00CB3FFF000000");
    EXPECT_TRUE(a.extended);
    EXPECT_EQ(a.le, 65536u);
    a = parse("00CB3FFF000102");
    EXPECT_EQ(a.le, 0x0102u);
    std::vector<uint8_t> big(300, 0x5A);
    std::vector<uint8_t> d = hex("00DB3FFF00012C");
    d.insert(d.end(), big.begin(), big.end());
    ASSERT_EQ(parseApdu(view(d), a), Status::Ok);
    EXPECT_TRUE(a.extended);
    EXPECT_EQ(a.data.size(), 300u);
    EXPECT_FALSE(a.hasLe);
    d.push_back(0x00);
    d.push_back(0x00);
    ASSERT_EQ(parseApdu(view(d), a), Status::Ok);
    EXPECT_EQ(a.le, 65536u);
    EXPECT_EQ(a.data.size(), 300u);
}

TEST(ApduParse, Malformed) {
    parse("", Status::InvalidArgument);
    parse("00A404", Status::InvalidArgument);
    parse("0020008106313233", Status::InvalidArgument);        // Lc too long.
    parse("00200081023132333435", Status::InvalidArgument);    // Extra bytes.
    parse("002000810000", Status::InvalidArgument);            // 00 00 is not a valid body.
    parse("00200081000000", Status::Ok);                       // Case 2E, Le=65536.
    parse("0020008100000131", Status::Ok);                     // Case 3E.
    parse("00200081000002 31", Status::InvalidArgument);       // Truncated 3E.
    parse("002000810000013100", Status::InvalidArgument);      // 3E + 1 stray byte.
}

TEST(ApduParse, ChainingBit) {
    EXPECT_TRUE(parse("10DB3FFF0101").chained());
    EXPECT_FALSE(parse("00DB3FFF0101").chained());
}

TEST(StatusWords, Helpers) {
    EXPECT_EQ(sw::moreData(0x20), 0x6120);
    EXPECT_EQ(sw::moreData(300), 0x6100);
    EXPECT_EQ(sw::verifyFailed(2), 0x63C2);
    EXPECT_EQ(sw::fromStatus(Status::Ok), sw::kOk);
    EXPECT_EQ(sw::fromStatus(Status::NotFound), sw::kReferenceNotFound);
    EXPECT_EQ(sw::fromStatus(Status::Blocked), sw::kAuthMethodBlocked);
    EXPECT_EQ(sw::fromStatus(Status::NoSpace), sw::kNotEnoughMemory);
    EXPECT_EQ(sw::fromStatus(Status::Corrupted), sw::kMemoryFailure);
}
