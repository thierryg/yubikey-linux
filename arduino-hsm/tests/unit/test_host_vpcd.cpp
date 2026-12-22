// SPDX-License-Identifier: MIT
/** @file test_host_vpcd.cpp  @brief vpcd framing used by the simulator. */
#include <gtest/gtest.h>

#include "vpcd_codec.h"

using namespace ahsm::host;

TEST(Vpcd, EncodeAddsBigEndianLength) {
    const uint8_t d[] = {0x90, 0x00};
    EXPECT_EQ(vpcdEncode(d, 2), (std::vector<uint8_t>{0x00, 0x02, 0x90, 0x00}));
    std::vector<uint8_t> big(300, 0xAB);
    std::vector<uint8_t> f = vpcdEncode(big.data(), big.size());
    EXPECT_EQ(f[0], 0x01);
    EXPECT_EQ(f[1], 0x2C);
    EXPECT_EQ(f.size(), 302u);
}

TEST(Vpcd, DecoderReassemblesSplitFrames) {
    VpcdDecoder d;
    std::vector<uint8_t> stream = {0x00, 0x01, 0x04, 0x00, 0x05, 0x00, 0xA4, 0x04, 0x00, 0x00};
    std::vector<uint8_t> p;
    d.feed(stream.data(), 1);
    EXPECT_FALSE(d.next(p));
    d.feed(stream.data() + 1, 4);
    ASSERT_TRUE(d.next(p));
    EXPECT_EQ(vpcdClassify(p), VpcdKind::GetAtr);
    EXPECT_FALSE(d.next(p));
    d.feed(stream.data() + 5, stream.size() - 5);
    ASSERT_TRUE(d.next(p));
    EXPECT_EQ(vpcdClassify(p), VpcdKind::Apdu);
    EXPECT_EQ(p.size(), 5u);
}

TEST(Vpcd, ControlCodes) {
    EXPECT_EQ(vpcdClassify({0x00}), VpcdKind::PowerOff);
    EXPECT_EQ(vpcdClassify({0x01}), VpcdKind::PowerOn);
    EXPECT_EQ(vpcdClassify({0x02}), VpcdKind::Reset);
    EXPECT_EQ(vpcdClassify({0x04}), VpcdKind::GetAtr);
    EXPECT_EQ(vpcdClassify({0x03}), VpcdKind::Invalid);
    EXPECT_EQ(vpcdClassify({0x00, 0xA4}), VpcdKind::Invalid);
    EXPECT_EQ(vpcdClassify({}), VpcdKind::Invalid);
}

TEST(Vpcd, OversizedPayloadIsDropped) {
    std::vector<uint8_t> huge(70000, 1);
    EXPECT_EQ(vpcdEncode(huge.data(), huge.size()), (std::vector<uint8_t>{0x00, 0x00}));
}
