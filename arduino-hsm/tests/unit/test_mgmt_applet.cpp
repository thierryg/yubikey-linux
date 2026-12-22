// SPDX-License-Identifier: MIT
// Tests of the Management applet (mgmt/management_applet.h) and the
// persistent DeviceConfig (mgmt/device_config.h).
#include <gtest/gtest.h>

#include <map>

#include "ahsm/mgmt/management_applet.h"
#include "fakes.h"

using namespace ahsm;
using namespace ahsm::test;

namespace {
typedef std::vector<uint8_t> Bytes;

const Bytes kAid = hex("A0 00 00 05 27 47 11 17");

struct MgmtFixture : public ::testing::Test {
    MgmtFixture() : config(env.storage) { rebuild(); }
    void rebuild() {
        config.load();
        applet.reset(new ManagementApplet(config, env.sealed, 0x01020304));
        dispatcher.reset(new ApduDispatcher());
        dispatcher->add(applet.get());
        transmit(*dispatcher, apdu(0x00, 0xA4, 0x04, 0x00, kAid));
    }
    std::map<uint8_t, Bytes> info() {
        RApdu r = transmit(*dispatcher, apdu(0x00, 0x1D, 0x00, 0x00));
        EXPECT_EQ(r.sw, 0x9000);
        std::map<uint8_t, Bytes> m;
        if (r.data.empty()) return m;
        EXPECT_EQ(r.data[0] + 1u, r.data.size());  // yubikit DeviceInfo.parse length check
        size_t i = 1;
        while (i + 2 <= r.data.size()) {
            uint8_t tag = r.data[i];
            size_t len = r.data[i + 1];
            m[tag] = Bytes(r.data.begin() + static_cast<long>(i + 2), r.data.begin() + static_cast<long>(i + 2 + len));
            i += 2 + len;
        }
        return m;
    }
    uint16_t writeConfig(const Bytes& tlvs) {
        Bytes d = {static_cast<uint8_t>(tlvs.size())};
        d.insert(d.end(), tlvs.begin(), tlvs.end());
        return transmit(*dispatcher, apdu(0x00, 0x1C, 0x00, 0x00, d)).sw;
    }
    TestEnv env;
    DeviceConfig config;
    std::unique_ptr<ManagementApplet> applet;
    std::unique_ptr<ApduDispatcher> dispatcher;
};

Bytes lockTlv(uint8_t tag, uint8_t fill) {
    Bytes t = {tag, 16};
    t.insert(t.end(), 16, fill);
    return t;
}
}  // namespace

TEST_F(MgmtFixture, SelectReturnsVersionString) {
    RApdu r = transmit(*dispatcher, apdu(0x00, 0xA4, 0x04, 0x00, kAid));
    ASSERT_EQ(r.sw, 0x9000);
    EXPECT_EQ(std::string(r.data.begin(), r.data.end()), "5.7.0");
}

TEST_F(MgmtFixture, DeviceInfoTlv) {
    auto m = info();
    EXPECT_EQ(toHex(m[0x01]), "023b");  // OTP U2F OPENPGP PIV OATH FIDO2
    EXPECT_EQ(toHex(m[0x02]), "01020304");
    EXPECT_EQ(toHex(m[0x03]), "023b");
    EXPECT_EQ(toHex(m[0x04]), "00");
    EXPECT_EQ(toHex(m[0x05]), "050700");
    EXPECT_EQ(toHex(m[0x06]), "0000");
    EXPECT_EQ(toHex(m[0x07]), "0f");
    EXPECT_EQ(toHex(m[0x08]), "00");
    EXPECT_EQ(toHex(m[0x0A]), "00");
    EXPECT_EQ(m.count(0x0D), 0u);  // no NFC
    EXPECT_EQ(m.count(0x0E), 0u);
    EXPECT_EQ(m.count(0x10), 0u);  // single page
    EXPECT_EQ(transmit(*dispatcher, apdu(0x00, 0x1D, 0x01, 0x00)).sw, 0x6A86);
}

TEST_F(MgmtFixture, WriteConfigPersists) {
    // Disable OTP and OpenPGP, set timeouts and flags, request a reboot.
    Bytes t = hex("0C 00  03 02 02 32  06 02 01 2C  07 01 0A  08 01 80");
    ASSERT_EQ(writeConfig(t), 0x9000);
    EXPECT_TRUE(applet->rebootRequested());
    applet->clearRebootRequest();
    EXPECT_FALSE(applet->rebootRequested());
    EXPECT_FALSE(config.enabled(Capability::Otp));
    EXPECT_FALSE(config.enabled(Capability::OpenPgp));
    EXPECT_TRUE(config.enabled(Capability::Fido2));
    EXPECT_TRUE(config.enabled(Capability::Oath));
    // Reload from storage (power cycle).
    DeviceConfig fresh(env.storage);
    ASSERT_EQ(fresh.load(), Status::Ok);
    EXPECT_EQ(fresh.enabledMask(), 0x0232);
    EXPECT_EQ(fresh.autoEjectTimeout(), 300);
    EXPECT_EQ(fresh.challengeResponseTimeout(), 10);
    EXPECT_EQ(fresh.deviceFlags(), device_flag::kEject);
    auto m = info();
    EXPECT_EQ(toHex(m[0x03]), "0232");
    EXPECT_EQ(toHex(m[0x06]), "012c");
}

TEST_F(MgmtFixture, UnsupportedBitsAreDropped) {
    ASSERT_EQ(writeConfig(hex("03 02 03 3B")), 0x9000);  // HSMAUTH (0x100) requested
    EXPECT_EQ(config.enabledMask(), 0x023B);
    EXPECT_FALSE(config.enabled(Capability::HsmAuth));
}

TEST_F(MgmtFixture, RefusesToDisableEverything) {
    EXPECT_EQ(writeConfig(hex("03 02 00 00")), 0x6A80);
    EXPECT_EQ(writeConfig(hex("03 02 01 00")), 0x6A80);  // only unsupported bits
    EXPECT_EQ(config.enabledMask(), DeviceConfig::kSupported);
}

TEST_F(MgmtFixture, MalformedWrites) {
    EXPECT_EQ(transmit(*dispatcher, apdu(0x00, 0x1C, 0x00, 0x00, hex("05 03 02 00"))).sw, 0x6A80);  // length
    EXPECT_EQ(writeConfig(hex("03 01 3B")), 0x6A80);         // wrong value size
    EXPECT_EQ(writeConfig(hex("42 01 00")), 0x6A80);         // unknown tag
    EXPECT_EQ(writeConfig(hex("03 05 00")), 0x6A80);         // truncated TLV
    EXPECT_EQ(writeConfig(hex("0B 02 00 00")), 0x6A80);      // short unlock code
    EXPECT_EQ(writeConfig(hex("0E 02 00 00  17 01 01")), 0x9000);  // NFC tags ignored
    EXPECT_EQ(transmit(*dispatcher, apdu(0x00, 0x16, 0x11, 0x00, hex("06 00 00 00"))).sw, 0x6D00);
    EXPECT_EQ(transmit(*dispatcher, apdu(0x00, 0x1F, 0x00, 0x00)).sw, 0x6D00);
}

TEST_F(MgmtFixture, LockCode) {
    ASSERT_EQ(writeConfig(lockTlv(0x0A, 0x42)), 0x9000);
    EXPECT_TRUE(applet->locked());
    EXPECT_EQ(toHex(info()[0x0A]), "01");
    // Without, or with a wrong, unlock code: refused and nothing changes.
    EXPECT_EQ(writeConfig(hex("03 02 00 20")), 0x6982);
    Bytes wrong = lockTlv(0x0B, 0x43);
    Bytes en = hex("03 02 00 20");
    wrong.insert(wrong.end(), en.begin(), en.end());
    EXPECT_EQ(writeConfig(wrong), 0x6982);
    EXPECT_EQ(config.enabledMask(), DeviceConfig::kSupported);
    // With the right code.
    Bytes right = lockTlv(0x0B, 0x42);
    right.insert(right.end(), en.begin(), en.end());
    EXPECT_EQ(writeConfig(right), 0x9000);
    EXPECT_EQ(config.enabledMask(), 0x0020);
    // Lock persists over a power cycle; remove it with an all-zero code.
    rebuild();
    EXPECT_TRUE(applet->locked());
    Bytes clear = lockTlv(0x0B, 0x42);
    Bytes zero = lockTlv(0x0A, 0x00);
    clear.insert(clear.end(), zero.begin(), zero.end());
    EXPECT_EQ(writeConfig(clear), 0x9000);
    EXPECT_FALSE(applet->locked());
    EXPECT_EQ(writeConfig(hex("03 02 02 3B")), 0x9000);
}

TEST(DeviceConfig, DefaultsAndCorruptRecord) {
    RamStorage storage;
    DeviceConfig c(storage);
    EXPECT_EQ(c.load(), Status::Ok);  // missing record: defaults
    EXPECT_EQ(c.enabledMask(), DeviceConfig::kSupported);
    EXPECT_TRUE(c.enabled(Capability::Piv));
    EXPECT_TRUE(c.enabled(Capability::U2f));
    EXPECT_FALSE(c.enabled(Capability::HsmAuth));
    EXPECT_EQ(c.challengeResponseTimeout(), 15);

    storage.put(DeviceConfig::kRecord, view(hex("02 00 20 00 00 0F 00")));  // unknown version
    c.setEnabledMask(0x20);
    EXPECT_EQ(c.load(), Status::Corrupted);
    EXPECT_EQ(c.enabledMask(), DeviceConfig::kSupported);
    storage.put(DeviceConfig::kRecord, view(hex("01 00")));  // truncated
    EXPECT_EQ(c.load(), Status::Corrupted);

    c.setEnabledMask(0xFFFF);
    EXPECT_EQ(c.enabledMask(), DeviceConfig::kSupported);
    c.setEnabledMask(0x0010);
    ASSERT_EQ(c.save(), Status::Ok);
    DeviceConfig d(storage);
    ASSERT_EQ(d.load(), Status::Ok);
    EXPECT_TRUE(d.enabled(Capability::Piv));
    EXPECT_FALSE(d.enabled(Capability::Oath));
}
