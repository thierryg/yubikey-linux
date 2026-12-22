// SPDX-License-Identifier: MIT
/**
 * @file test_device_identity.cpp
 * @brief Serial number derivation from the secure element unique id.
 */
#include <gtest/gtest.h>

#include <cstring>

#include "ahsm/crypto/hash.h"
#include "ahsm/device/identity.h"
#include "fakes.h"

using namespace ahsm;
using ahsm::host::SoftSecureElement;

TEST(DeviceIdentity, SerialFromUniqueId) {
    SoftSecureElement se;
    DeviceIdentity id;
    ASSERT_EQ(DeviceIdentity::fromSecureElement(se, id), Status::Ok);
    // Recompute: first 4 bytes of SHA-256("ahsm/serial" || uid), top bit cleared.
    SoftSecureElement::Options o;
    std::vector<uint8_t> msg = {'a', 'h', 's', 'm', '/', 's', 'e', 'r', 'i', 'a', 'l'};
    msg.insert(msg.end(), o.uniqueId.begin(), o.uniqueId.end());
    uint8_t d[32];
    Sha256::hash(ByteView(msg.data(), msg.size()), d);
    EXPECT_EQ(id.serial, loadBe32(d) & 0x7FFFFFFFu);
    EXPECT_NE(id.serial, 0u);
    EXPECT_EQ(id.serial & 0x80000000u, 0u);
    EXPECT_EQ(id.version[0], kFirmwareMajor);
    EXPECT_EQ(id.version[1], kFirmwareMinor);
    EXPECT_EQ(id.version[2], kFirmwarePatch);
}

TEST(DeviceIdentity, DifferentBoardsDifferentSerials) {
    SoftSecureElement::Options o1, o2;
    o2.uniqueId[17] ^= 0x01;
    SoftSecureElement a(o1), b(o2);
    DeviceIdentity ia, ib, ia2;
    DeviceIdentity::fromSecureElement(a, ia);
    DeviceIdentity::fromSecureElement(b, ib);
    DeviceIdentity::fromSecureElement(a, ia2);
    EXPECT_NE(ia.serial, ib.serial);
    EXPECT_EQ(ia.serial, ia2.serial);  // Stable.
}

TEST(DeviceIdentity, SecureElementFailure) {
    SoftSecureElement se;
    se.failNext(1);
    DeviceIdentity id;
    EXPECT_EQ(DeviceIdentity::fromSecureElement(se, id), Status::IoError);
    EXPECT_EQ(id.serial, 0u);
}

TEST(DeviceIdentity, UsbIdentityIsNotYubico) {
    EXPECT_EQ(kUsbVendorId, 0x1209);  // pid.codes, never Yubico's 0x1050.
    EXPECT_EQ(std::strstr(kUsbProduct, "YubiKey"), nullptr);
    EXPECT_EQ(std::strstr(kUsbManufacturer, "Yubico"), nullptr);
    EXPECT_NE(std::strstr(kUsbProduct, "SE050"), nullptr);
}
