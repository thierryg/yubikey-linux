// SPDX-License-Identifier: MIT
/**
 * @file test_device_integration.cpp
 * @brief End-to-end tests of ahsm::Device through its USB-level entry points.
 *
 * The device is driven exactly like the firmware drives it: raw 64-byte
 * CTAPHID reports and raw CCID bulk messages in, raw reports and messages
 * out. Protocol details are covered by the per-module suites; these tests
 * check the wiring (every application reachable, configuration gating,
 * reset handling, identity shared by all interfaces).
 */
#include <gtest/gtest.h>

#include <algorithm>
#include <memory>
#include <vector>

#include "ahsm/device/device.h"
#include "fakes.h"

using namespace ahsm;
using namespace ahsm::test;

namespace {

/** Captures FIDO HID input reports. */
class HidCapture : public IHidOut {
public:
    bool sendReport(const uint8_t r[kHidReportSize]) override {
        reports.emplace_back(r, r + kHidReportSize);
        return true;
    }
    std::vector<std::vector<uint8_t>> reports;
};

/** Captures CCID bulk IN messages. */
class BulkCapture : public IBulkOut {
public:
    bool send(const uint8_t* d, size_t n) override {
        messages.emplace_back(d, d + n);
        return true;
    }
    std::vector<std::vector<uint8_t>> messages;
};

/** Captures typed keys. */
class KeyboardCapture : public IKeyboardOut {
public:
    bool typeKeys(const uint8_t*, const uint8_t* usages, size_t count) override {
        keys.insert(keys.end(), usages, usages + count);
        return true;
    }
    std::vector<uint8_t> keys;
};

class DeviceTest : public ::testing::Test {
protected:
    DeviceTest() : se(TestEnv::makeOptions()) {}

    void SetUp() override {
        DevicePorts p;
        p.fidoOut = &hid;
        p.ccidOut = &bulk;
        p.keyboard = &keyboard;
        p.ccidPacketSize = 64;
        device.reset(new Device(se, storage, clock, presence, &indicator, p));
        ASSERT_EQ(device->begin(), Status::Ok);
    }

    // ---- CTAPHID helpers ----
    std::vector<uint8_t> ctapInit(uint32_t cid = 0xFFFFFFFF) {
        uint8_t r[64] = {};
        storeBe32(r, cid);
        r[4] = 0x86;  // CTAPHID_INIT
        r[6] = 8;
        for (int i = 0; i < 8; ++i) r[7 + i] = static_cast<uint8_t>(0xA0 + i);
        hid.reports.clear();
        device->onFidoReport(r);
        return hid.reports.empty() ? std::vector<uint8_t>() : hid.reports.back();
    }

    /** Send a one-packet CTAPHID_CBOR command, return status || CBOR. */
    std::vector<uint8_t> ctapCbor(uint32_t cid, const std::vector<uint8_t>& payload) {
        uint8_t r[64] = {};
        storeBe32(r, cid);
        r[4] = 0x90;  // CTAPHID_CBOR
        r[5] = 0;
        r[6] = static_cast<uint8_t>(payload.size());
        std::copy(payload.begin(), payload.end(), r + 7);
        hid.reports.clear();
        device->onFidoReport(r);
        // Reassemble the response (skip keep-alives, cmd 0xBB).
        std::vector<uint8_t> out;
        size_t total = 0;
        bool started = false;
        for (const auto& rep : hid.reports) {
            if (!started) {
                if (rep[4] != 0x90) continue;
                total = static_cast<size_t>(rep[5] << 8 | rep[6]);
                out.insert(out.end(), rep.begin() + 7, rep.begin() + 7 + std::min<size_t>(total, 57));
                started = true;
            } else {
                size_t left = total - out.size();
                out.insert(out.end(), rep.begin() + 5, rep.begin() + 5 + std::min<size_t>(left, 59));
            }
        }
        return out;
    }

    // ---- CCID helpers ----
    std::vector<uint8_t> ccid(uint8_t type, const std::vector<uint8_t>& data = {}, uint8_t p0 = 0) {
        std::vector<uint8_t> m(10 + data.size(), 0);
        m[0] = type;
        uint32_t n = static_cast<uint32_t>(data.size());
        m[1] = static_cast<uint8_t>(n);
        m[2] = static_cast<uint8_t>(n >> 8);
        m[3] = static_cast<uint8_t>(n >> 16);
        m[4] = static_cast<uint8_t>(n >> 24);
        m[6] = seq++;
        m[7] = p0;
        std::copy(data.begin(), data.end(), m.begin() + 10);
        bulk.messages.clear();
        for (size_t off = 0; off < m.size(); off += 64) {
            size_t len = std::min<size_t>(64, m.size() - off);
            device->onCcidPacket(m.data() + off, len);
        }
        return bulk.messages.empty() ? std::vector<uint8_t>() : bulk.messages.back();
    }

    /** One APDU through XfrBlock; returns data || SW (61xx followed). */
    RApdu card(const std::vector<uint8_t>& apduBytes) {
        RApdu r;
        std::vector<uint8_t> cmd = apduBytes;
        for (;;) {
            std::vector<uint8_t> resp = ccid(0x6F, cmd);
            if (resp.size() < 12 || resp[0] != 0x80) {
                r.sw = 0;
                return r;
            }
            std::vector<uint8_t> body(resp.begin() + 10, resp.end());
            r.data.insert(r.data.end(), body.begin(), body.end() - 2);
            r.sw = static_cast<uint16_t>(body[body.size() - 2] << 8 | body.back());
            if ((r.sw >> 8) != 0x61) return r;
            cmd = {0x00, 0xC0, 0x00, 0x00, 0x00};
        }
    }

    host::SoftSecureElement se;
    RamStorage storage;
    FakeClock clock;
    FakeUserPresence presence;
    FakeIndicator indicator;
    HidCapture hid;
    BulkCapture bulk;
    KeyboardCapture keyboard;
    std::unique_ptr<Device> device;
    uint8_t seq = 0;
};

const std::vector<uint8_t> kOathAid = hex("A0000005272101");
const std::vector<uint8_t> kPivAid = hex("A000000308");
const std::vector<uint8_t> kPgpAid = hex("D27600012401");
const std::vector<uint8_t> kOtpAid = hex("A0000005272001");
const std::vector<uint8_t> kMgmtAid = hex("A000000527471117");

}  // namespace

TEST_F(DeviceTest, BootReportAndIdentity) {
    const BootReport& r = device->report();
    EXPECT_EQ(r.secureElement, Status::Ok);
    EXPECT_EQ(r.storage, Status::Ok);
    EXPECT_EQ(r.identity, Status::Ok);
    EXPECT_EQ(r.fido, Status::Ok);
    EXPECT_EQ(r.openpgp, Status::Ok);
    EXPECT_EQ(r.piv, Status::Ok);
    EXPECT_EQ(r.otp, Status::Ok);
    EXPECT_NE(device->identity().serial, 0u);
    EXPECT_LT(device->identity().serial, 0x80000000u);
    EXPECT_TRUE(device->fidoEnabled());
    EXPECT_EQ(indicator.history.back(), Indicator::Idle);
}

TEST_F(DeviceTest, CtapHidInitAllocatesChannel) {
    std::vector<uint8_t> r = ctapInit();
    ASSERT_EQ(r.size(), 64u);
    EXPECT_EQ(loadBe32(r.data()), 0xFFFFFFFFu);
    EXPECT_EQ(r[4], 0x86);
    for (int i = 0; i < 8; ++i) EXPECT_EQ(r[7 + i], 0xA0 + i);  // Nonce echoed.
    uint32_t cid = loadBe32(r.data() + 15);
    EXPECT_NE(cid, 0u);
    EXPECT_NE(cid, 0xFFFFFFFFu);
}

TEST_F(DeviceTest, CtapGetInfoAdvertisesAaguid) {
    std::vector<uint8_t> init = ctapInit();
    uint32_t cid = loadBe32(init.data() + 15);
    std::vector<uint8_t> info = ctapCbor(cid, {0x04});  // authenticatorGetInfo
    ASSERT_GT(info.size(), 20u);
    EXPECT_EQ(info[0], 0x00);  // CTAP2_OK
    // The AAGUID appears as a 16-byte string in the response.
    std::vector<uint8_t> aaguid(kAaguid, kAaguid + 16);
    auto it = std::search(info.begin(), info.end(), aaguid.begin(), aaguid.end());
    EXPECT_NE(it, info.end());
}

TEST_F(DeviceTest, CcidPowerOnReturnsAtr) {
    std::vector<uint8_t> r = ccid(0x62);  // PC_to_RDR_IccPowerOn
    ASSERT_GE(r.size(), 10u + ccid::kAtrSize);
    EXPECT_EQ(r[0], 0x80);  // RDR_to_PC_DataBlock
    EXPECT_TRUE(std::equal(ccid::kAtr, ccid::kAtr + ccid::kAtrSize, r.begin() + 10));
}

TEST_F(DeviceTest, EverySmartCardApplicationIsReachable) {
    ccid(0x62);
    for (const auto& aid : {kMgmtAid, kOathAid, kPivAid, kPgpAid, kOtpAid}) {
        RApdu r = card(apdu(0x00, 0xA4, 0x04, 0x00, aid));
        EXPECT_EQ(r.sw, 0x9000) << toHex(aid);
    }
}

TEST_F(DeviceTest, SerialIsTheSameOnPivAndManagement) {
    ccid(0x62);
    ASSERT_EQ(card(apdu(0x00, 0xA4, 0x04, 0x00, kPivAid)).sw, 0x9000);
    RApdu serial = card(apdu(0x00, 0xF8, 0x00, 0x00));  // Yubico GET SERIAL
    ASSERT_EQ(serial.sw, 0x9000);
    ASSERT_EQ(serial.data.size(), 4u);
    EXPECT_EQ(loadBe32(serial.data.data()), device->identity().serial);
}

TEST_F(DeviceTest, DisabledApplicationIsNotSelectableAfterReboot) {
    // Disable PIV in the stored configuration, then boot a new device on the
    // same storage and secure element (what a reboot does).
    device->config().setEnabledMask(static_cast<uint16_t>(device->config().enabledMask() &
                                                          ~static_cast<uint16_t>(Capability::Piv)));
    ASSERT_EQ(device->config().save(), Status::Ok);

    DevicePorts p;
    p.fidoOut = &hid;
    p.ccidOut = &bulk;
    p.keyboard = &keyboard;
    device.reset(new Device(se, storage, clock, presence, &indicator, p));
    ASSERT_EQ(device->begin(), Status::Ok);
    ccid(0x62);
    EXPECT_EQ(card(apdu(0x00, 0xA4, 0x04, 0x00, kPivAid)).sw, sw::kFileNotFound);
    EXPECT_EQ(card(apdu(0x00, 0xA4, 0x04, 0x00, kOathAid)).sw, 0x9000);
    // Management stays reachable to turn it back on.
    EXPECT_EQ(card(apdu(0x00, 0xA4, 0x04, 0x00, kMgmtAid)).sw, 0x9000);
}

TEST_F(DeviceTest, FidoDisabledIgnoresReports) {
    device->config().setEnabledMask(static_cast<uint16_t>(Capability::Oath));
    EXPECT_FALSE(device->fidoEnabled());
    EXPECT_TRUE(ctapInit().empty());
}

TEST_F(DeviceTest, ButtonWithoutOtpConfigurationTypesNothing) {
    EXPECT_FALSE(device->onButton(otp::PressKind::Short));
    EXPECT_TRUE(keyboard.keys.empty());
}

TEST_F(DeviceTest, UsbResetDeselectsCardApplication) {
    ccid(0x62);
    ASSERT_EQ(card(apdu(0x00, 0xA4, 0x04, 0x00, kPivAid)).sw, 0x9000);
    EXPECT_NE(device->dispatcher().selected(), nullptr);
    device->onUsbReset();
    EXPECT_EQ(device->dispatcher().selected(), nullptr);
}

TEST_F(DeviceTest, SecureElementFailureIsFatal) {
    host::SoftSecureElement broken(TestEnv::makeOptions());
    broken.failNext(1);  // begin() fails.
    RamStorage st;
    DevicePorts p;
    p.fidoOut = &hid;
    p.ccidOut = &bulk;
    Device d(broken, st, clock, presence, nullptr, p);
    EXPECT_EQ(d.begin(), Status::IoError);
    EXPECT_EQ(d.report().secureElement, Status::IoError);
    // Nothing answers before a successful begin().
    uint8_t r[64] = {0xFF, 0xFF, 0xFF, 0xFF, 0x86, 0, 8};
    hid.reports.clear();
    d.onFidoReport(r);
    EXPECT_TRUE(hid.reports.empty());
}

TEST_F(DeviceTest, IdentityIsStableAcrossReboots) {
    uint32_t serial = device->identity().serial;
    DevicePorts p;
    p.fidoOut = &hid;
    p.ccidOut = &bulk;
    Device again(se, storage, clock, presence, nullptr, p);
    ASSERT_EQ(again.begin(), Status::Ok);
    EXPECT_EQ(again.identity().serial, serial);
}
