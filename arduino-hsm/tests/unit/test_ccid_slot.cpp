// SPDX-License-Identifier: MIT
// Tests of the USB CCID message engine (ccid/ccid.h) and its descriptor.
#include <gtest/gtest.h>

#include "ahsm/ccid/ccid.h"
#include "ahsm/platform/touch_gate.h"
#include "fakes.h"

using namespace ahsm;
using namespace ahsm::ccid;
using namespace ahsm::test;

namespace {

/** Records every message the slot sends on bulk IN. */
class FakeBulk : public IBulkOut {
public:
    bool send(const uint8_t* data, size_t len) override {
        messages.emplace_back(data, data + len);
        return true;
    }
    std::vector<std::vector<uint8_t>> messages;
};

/**
 * Minimal applet: INS 01 echoes, INS 02 waits for a touch, INS 03 returns
 * P1*256+P2 bytes of a counter pattern.
 */
class DummyApplet : public IApplet {
public:
    explicit DummyApplet(TouchGate& t) : touch(t) {}
    const char* name() const override { return "dummy"; }
    ByteView aid() const override { return ByteView(kAid, sizeof kAid); }
    uint16_t select(const Apdu&, ByteWriter& out) override {
        out.u8(0x42);
        return sw::kOk;
    }
    uint16_t process(const Apdu& a, ByteWriter& out) override {
        switch (a.ins) {
            case 0x01:
                out.bytes(a.data);
                return sw::kOk;
            case 0x02:
                return touch.require() == Status::Ok ? sw::kOk : sw::kConditionsNotSatisfied;
            case 0x03: {
                size_t n = static_cast<size_t>(a.p1) * 256 + a.p2;
                for (size_t i = 0; i < n; ++i) out.u8(static_cast<uint8_t>(i));
                return sw::kOk;
            }
            default:
                return sw::kInsNotSupported;
        }
    }
    static const uint8_t kAid[6];
    TouchGate& touch;
};
const uint8_t DummyApplet::kAid[6] = {0xF0, 0x01, 0x02, 0x03, 0x04, 0x05};

std::vector<uint8_t> message(uint8_t type, const std::vector<uint8_t>& data = {}, uint8_t seq = 0, uint8_t slot = 0,
                             uint8_t b7 = 0, uint8_t b8 = 0, uint8_t b9 = 0) {
    std::vector<uint8_t> m = {type,
                              static_cast<uint8_t>(data.size()),
                              static_cast<uint8_t>(data.size() >> 8),
                              static_cast<uint8_t>(data.size() >> 16),
                              static_cast<uint8_t>(data.size() >> 24),
                              slot,
                              seq,
                              b7,
                              b8,
                              b9};
    m.insert(m.end(), data.begin(), data.end());
    return m;
}

uint32_t dwLength(const std::vector<uint8_t>& m) {
    return static_cast<uint32_t>(m[1] | m[2] << 8 | m[3] << 16 | m[4] << 24);
}

struct CcidFixture : public ::testing::Test {
    CcidFixture() : touch(env.presence, env.clock), applet(touch), slot(dispatcher, bulk, touch) {
        dispatcher.add(&applet);
    }

    /** Send a message in 64-byte packets, the way the USB host does. */
    void sendPackets(const std::vector<uint8_t>& m) {
        size_t off = 0;
        while (off < m.size()) {
            size_t n = std::min<size_t>(64, m.size() - off);
            slot.onBulkOut(m.data() + off, n);
            off += n;
        }
        if (m.size() % 64 == 0) slot.onBulkOut(nullptr, 0);  // ZLP
    }

    std::vector<uint8_t> last() { return bulk.messages.empty() ? std::vector<uint8_t>() : bulk.messages.back(); }
    /** abData of the last message. */
    std::vector<uint8_t> body() {
        std::vector<uint8_t> m = last();
        return m.size() > 10 ? std::vector<uint8_t>(m.begin() + 10, m.end()) : std::vector<uint8_t>();
    }

    void powerOn() {
        sendPackets(message(msg::kIccPowerOn));
        bulk.messages.clear();
    }

    /** XfrBlock round trip; returns the response APDU. */
    std::vector<uint8_t> xfr(const std::vector<uint8_t>& apdu, uint8_t seq = 7) {
        bulk.messages.clear();
        sendPackets(message(msg::kXfrBlock, apdu, seq));
        EXPECT_FALSE(bulk.messages.empty());
        std::vector<uint8_t> r = last();
        EXPECT_EQ(r[0], msg::kDataBlock);
        EXPECT_EQ(r[6], seq);
        return std::vector<uint8_t>(r.begin() + 10, r.end());
    }

    TestEnv env;
    TouchGate touch;
    ApduDispatcher dispatcher;
    DummyApplet applet;
    FakeBulk bulk;
    CcidSlot slot;
};

}  // namespace

TEST(CcidDescriptor, FieldsMatchSpecification) {
    EXPECT_EQ(sizeof kCcidClassDescriptor, 0x36u);
    EXPECT_EQ(kCcidClassDescriptor[0], 0x36);
    EXPECT_EQ(kCcidClassDescriptor[1], 0x21);
    EXPECT_EQ(kCcidClassDescriptor[2], 0x10);  // bcdCCID 1.10
    EXPECT_EQ(kCcidClassDescriptor[3], 0x01);
    EXPECT_EQ(kCcidClassDescriptor[4], 0x00);  // one slot
    // dwProtocols at offset 6: T=1 only.
    EXPECT_EQ(kCcidClassDescriptor[6], 0x02);
    EXPECT_EQ(kCcidClassDescriptor[7], 0x00);
    // dwFeatures at offset 40.
    uint32_t features = static_cast<uint32_t>(kCcidClassDescriptor[40] | kCcidClassDescriptor[41] << 8 |
                                              kCcidClassDescriptor[42] << 16 | kCcidClassDescriptor[43] << 24);
    EXPECT_EQ(features, 0x000400FEu);
    EXPECT_TRUE(features & 0x00040000u);  // extended APDU level exchange
    // dwMaxCCIDMessageLength at offset 44.
    uint32_t maxLen = static_cast<uint32_t>(kCcidClassDescriptor[44] | kCcidClassDescriptor[45] << 8 |
                                            kCcidClassDescriptor[46] << 16 | kCcidClassDescriptor[47] << 24);
    EXPECT_EQ(maxLen, kMaxMessageSize);
    EXPECT_GE(maxLen, 10u + 4 + 3 + kMaxApduData + 2);  // largest extended APDU fits
    EXPECT_EQ(kCcidClassDescriptor[48], 0xFF);  // bClassGetResponse
    EXPECT_EQ(kCcidClassDescriptor[49], 0xFF);  // bClassEnvelope
    EXPECT_EQ(kCcidClassDescriptor[53], 0x01);  // bMaxCCIDBusySlots
}

TEST(CcidAtr, ChecksumAndStructure) {
    EXPECT_EQ(kAtr[0], 0x3B);
    EXPECT_EQ(kAtr[1] & 0x0F, 13);          // K historical bytes
    EXPECT_EQ(kAtr[kAtrSize - 1], atrChecksum(kAtr, kAtrSize));
    // XOR of T0..TCK must be zero (ISO 7816-3 8.2.5).
    uint8_t x = 0;
    for (size_t i = 1; i < kAtrSize; ++i) x ^= kAtr[i];
    EXPECT_EQ(x, 0);
    EXPECT_EQ(kAtr[2] & 0x0F, 1);  // TD1: T=1
    EXPECT_EQ(kAtr[3] & 0x0F, 1);  // TD2: T=1
    // Historical bytes name the project, not another vendor.
    std::string hist(reinterpret_cast<const char*>(kAtr + 12), 7);
    EXPECT_EQ(hist, "ArduHSM");
    EXPECT_EQ(std::string(reinterpret_cast<const char*>(kAtr), kAtrSize).find("Yubi"), std::string::npos);
}

TEST_F(CcidFixture, PowerOnReturnsAtr) {
    sendPackets(message(msg::kIccPowerOn, {}, 3));
    ASSERT_EQ(bulk.messages.size(), 1u);
    auto r = last();
    EXPECT_EQ(r[0], msg::kDataBlock);
    EXPECT_EQ(dwLength(r), kAtrSize);
    EXPECT_EQ(r[6], 3);     // bSeq echoed
    EXPECT_EQ(r[7], 0x00);  // active, command OK
    EXPECT_EQ(std::vector<uint8_t>(r.begin() + 10, r.end()), std::vector<uint8_t>(kAtr, kAtr + kAtrSize));
    EXPECT_TRUE(slot.powered());
}

TEST_F(CcidFixture, SlotStatusReflectsPower) {
    sendPackets(message(msg::kGetSlotStatus, {}, 1));
    EXPECT_EQ(last()[0], msg::kSlotStatus);
    EXPECT_EQ(last()[7], 0x01);  // present, inactive
    powerOn();
    sendPackets(message(msg::kGetSlotStatus, {}, 2));
    EXPECT_EQ(last()[7], 0x00);  // present, active
    sendPackets(message(msg::kIccPowerOff, {}, 3));
    EXPECT_EQ(last()[0], msg::kSlotStatus);
    EXPECT_EQ(last()[7], 0x01);
    EXPECT_FALSE(slot.powered());
}

TEST_F(CcidFixture, XfrBlockRoundTrip) {
    powerOn();
    auto sel = xfr(apdu(0x00, 0xA4, 0x04, 0x00, hex("F0 01 02 03 04 05")));
    EXPECT_EQ(toHex(sel), "429000");
    auto echo = xfr(apdu(0x00, 0x01, 0x00, 0x00, hex("01 02 03"), 0));
    EXPECT_EQ(toHex(echo), "0102039000");
    auto bad = xfr(apdu(0x00, 0x7F, 0x00, 0x00));
    EXPECT_EQ(toHex(bad), "6d00");
}

TEST_F(CcidFixture, ExtendedApduAcrossManyPackets) {
    powerOn();
    xfr(apdu(0x00, 0xA4, 0x04, 0x00, hex("F0 01 02 03 04 05")));
    std::vector<uint8_t> data(3000);
    for (size_t i = 0; i < data.size(); ++i) data[i] = static_cast<uint8_t>(i * 7);
    auto r = xfr(apdu(0x00, 0x01, 0x00, 0x00, data, 4096));
    ASSERT_EQ(r.size(), data.size() + 2);
    EXPECT_TRUE(std::equal(data.begin(), data.end(), r.begin()));
    EXPECT_EQ(r[r.size() - 2], 0x90);
    // Largest response the dispatcher produces fits in one message.
    auto big = xfr(apdu(0x00, 0x03, 0x10, 0x00, {}, 65536));
    ASSERT_EQ(big.size(), 4096u + 2);
    EXPECT_EQ(big[4096], 0x90);
}

TEST_F(CcidFixture, MessageExactlyMultipleOf64NeedsNoZlp) {
    powerOn();
    xfr(apdu(0x00, 0xA4, 0x04, 0x00, hex("F0 01 02 03 04 05")));
    // 10-byte header + 118-byte APDU = 128 bytes = two full packets.
    std::vector<uint8_t> data(118 - 5, 0xAB);
    auto a = apdu(0x00, 0x01, 0x00, 0x00, data);
    ASSERT_EQ(a.size() + 10, 128u);
    bulk.messages.clear();
    auto m = message(msg::kXfrBlock, a, 9);
    slot.onBulkOut(m.data(), 64);
    EXPECT_TRUE(bulk.messages.empty());
    slot.onBulkOut(m.data() + 64, 64);
    ASSERT_EQ(bulk.messages.size(), 1u);  // executed without waiting for a ZLP
    slot.onBulkOut(nullptr, 0);           // the ZLP is ignored
    EXPECT_EQ(bulk.messages.size(), 1u);
}

TEST_F(CcidFixture, WholeMessageInOneChunk) {
    powerOn();
    auto m = message(msg::kXfrBlock, apdu(0x00, 0xA4, 0x04, 0x00, hex("F0 01 02 03 04 05")), 4);
    slot.onBulkOut(m.data(), m.size());
    ASSERT_EQ(bulk.messages.size(), 1u);
    EXPECT_EQ(toHex(body()), "429000");
}

TEST_F(CcidFixture, XfrBlockWhilePoweredOffIsMute) {
    sendPackets(message(msg::kXfrBlock, hex("00 A4 04 00 06 F0 01 02 03 04 05"), 5));
    auto r = last();
    EXPECT_EQ(r[0], msg::kDataBlock);
    EXPECT_EQ(r[7], 0x41);  // failed, card inactive
    EXPECT_EQ(r[8], err::kIccMute);
    EXPECT_EQ(dwLength(r), 0u);
}

TEST_F(CcidFixture, WrongSlotIsRejected) {
    sendPackets(message(msg::kIccPowerOn, {}, 1, /*slot=*/1));
    auto r = last();
    EXPECT_EQ(r[0], msg::kDataBlock);
    EXPECT_EQ(r[5], 1);
    EXPECT_EQ(r[7], 0x42);  // failed, no ICC
    EXPECT_EQ(r[8], err::kBadSlot);
    sendPackets(message(msg::kGetSlotStatus, {}, 2, 3));
    EXPECT_EQ(last()[0], msg::kSlotStatus);
    EXPECT_EQ(last()[8], err::kBadSlot);
    sendPackets(message(msg::kGetParameters, {}, 2, 3));
    EXPECT_EQ(last()[0], msg::kParameters);
    EXPECT_EQ(last()[8], err::kBadSlot);
    EXPECT_FALSE(slot.powered());
}

TEST_F(CcidFixture, OversizedLengthIsDiscardedThenRejected) {
    powerOn();
    std::vector<uint8_t> m = message(msg::kXfrBlock, {}, 6);
    uint32_t huge = static_cast<uint32_t>(kMaxDataSize + 1);
    m[1] = static_cast<uint8_t>(huge);
    m[2] = static_cast<uint8_t>(huge >> 8);
    m[3] = static_cast<uint8_t>(huge >> 16);
    m.resize(10 + huge, 0x55);
    sendPackets(m);
    ASSERT_EQ(bulk.messages.size(), 1u);
    EXPECT_EQ(last()[0], msg::kSlotStatus);
    EXPECT_EQ(last()[7] >> 6, 1);
    EXPECT_EQ(last()[8], err::kBadLength);
    // The engine is resynchronized: the next command works.
    sendPackets(message(msg::kGetSlotStatus, {}, 7));
    EXPECT_EQ(last()[0], msg::kSlotStatus);
    EXPECT_EQ(last()[6], 7);
    EXPECT_EQ(last()[7], 0x00);
}

TEST_F(CcidFixture, TruncatedMessageEndsWithShortPacket) {
    powerOn();
    auto m = message(msg::kXfrBlock, std::vector<uint8_t>(100, 1), 2);
    m.resize(40);  // short packet, 70 bytes missing
    slot.onBulkOut(m.data(), m.size());
    ASSERT_EQ(bulk.messages.size(), 1u);
    EXPECT_EQ(last()[0], msg::kSlotStatus);
    EXPECT_EQ(last()[8], err::kBadLength);
    // A short header-only fragment is silently dropped.
    slot.onBulkOut(m.data(), 5);
    EXPECT_EQ(bulk.messages.size(), 1u);
    sendPackets(message(msg::kGetSlotStatus, {}, 3));
    EXPECT_EQ(last()[6], 3);
    EXPECT_EQ(last()[8], 0);
}

TEST_F(CcidFixture, ParametersT1) {
    sendPackets(message(msg::kGetParameters, {}, 1));
    auto r = last();
    EXPECT_EQ(r[0], msg::kParameters);
    EXPECT_EQ(r[9], 0x01);  // T=1
    ASSERT_EQ(dwLength(r), 7u);
    EXPECT_EQ(r[15], 0xFE);  // IFSC
    sendPackets(message(msg::kSetParameters, hex("13 10 00 45 00 20 00"), 2, 0, 0x01));
    r = last();
    EXPECT_EQ(r[7] >> 6, 0);
    EXPECT_EQ(r[10], 0x13);
    EXPECT_EQ(r[15], 0x20);
    sendPackets(message(msg::kSetParameters, hex("11 10 00 15 00 FE 00 00 00"), 3, 0, 0x00));  // T=0
    r = last();
    EXPECT_EQ(r[7] >> 6, 1);
    EXPECT_EQ(r[8], err::kBadProtocolNum);
    sendPackets(message(msg::kSetParameters, hex("11 10 00 15"), 4, 0, 0x01));  // short structure
    EXPECT_EQ(last()[8], err::kBadLength);
    sendPackets(message(msg::kSetParameters, hex("11 12 00 15 00 FE 00"), 5, 0, 0x01));  // inverse convention
    EXPECT_EQ(last()[7] >> 6, 1);
    sendPackets(message(msg::kResetParameters, {}, 6));
    EXPECT_EQ(last()[10], 0x11);
    EXPECT_EQ(last()[15], 0xFE);
}

TEST_F(CcidFixture, EscapeAndUnknownCommandsAreUnsupported) {
    sendPackets(message(msg::kEscape, hex("01 02"), 1));
    EXPECT_EQ(last()[0], msg::kEscapeResponse);
    EXPECT_EQ(last()[7] >> 6, 1);
    EXPECT_EQ(last()[8], err::kCmdNotSupported);
    sendPackets(message(msg::kIccClock, {}, 2));
    EXPECT_EQ(last()[0], msg::kSlotStatus);
    EXPECT_EQ(last()[8], err::kCmdNotSupported);
    sendPackets(message(0x99, {}, 3));
    EXPECT_EQ(last()[0], msg::kSlotStatus);
    EXPECT_EQ(last()[7] >> 6, 1);
}

TEST_F(CcidFixture, AbortAnswersSlotStatus) {
    powerOn();
    sendPackets(message(msg::kAbort, {}, 8));
    EXPECT_EQ(last()[0], msg::kSlotStatus);
    EXPECT_EQ(last()[7], 0x00);
    EXPECT_EQ(last()[6], 8);
}

TEST_F(CcidFixture, LevelParameterChainingNotSupported) {
    powerOn();
    sendPackets(message(msg::kXfrBlock, hex("00 A4 04 00"), 2, 0, 0, 0x01, 0x00));
    EXPECT_EQ(last()[7] >> 6, 1);
    EXPECT_EQ(last()[8], err::kBadLevelParameter);
}

TEST_F(CcidFixture, TimeExtensionsDuringTouchWait) {
    powerOn();
    xfr(apdu(0x00, 0xA4, 0x04, 0x00, hex("F0 01 02 03 04 05")));
    env.presence.ticksPerWait = 5;
    slot.setTimeExtensionInterval(0);  // one per tick
    bulk.messages.clear();
    sendPackets(message(msg::kXfrBlock, apdu(0x00, 0x02, 0x00, 0x00), 0x21));
    ASSERT_EQ(bulk.messages.size(), 6u);
    for (size_t i = 0; i < 5; ++i) {
        const auto& m = bulk.messages[i];
        EXPECT_EQ(m.size(), 10u);
        EXPECT_EQ(m[0], msg::kDataBlock);
        EXPECT_EQ(m[6], 0x21);  // same bSeq as the command
        EXPECT_EQ(m[7], 0x80);  // time extension requested
        EXPECT_EQ(m[8], 0x01);  // BWT multiplier
    }
    EXPECT_EQ(toHex(body()), "9000");
    EXPECT_EQ(slot.timeExtensionsSent(), 5u);
    EXPECT_EQ(touch.observer(), nullptr);  // observer restored after the command
}

TEST_F(CcidFixture, TimeExtensionsAreRateLimited) {
    powerOn();
    xfr(apdu(0x00, 0xA4, 0x04, 0x00, hex("F0 01 02 03 04 05")));
    env.presence.ticksPerWait = 10;  // clock does not move: one extension
    slot.setTimeExtensionInterval(500);
    bulk.messages.clear();
    sendPackets(message(msg::kXfrBlock, apdu(0x00, 0x02, 0x00, 0x00), 1));
    EXPECT_EQ(bulk.messages.size(), 2u);
}

namespace {
/** A slot whose button cancels the command in the middle of the wait. */
class CancelRig {
public:
    explicit CancelRig(FakeClock& clock) : presence(*this), gate(presence, clock), applet(gate), slot(disp, bulk, gate) {
        disp.add(&applet);
    }
    class Presence_ : public IUserPresence {
    public:
        explicit Presence_(CancelRig& r) : rig(r) {}
        Presence waitForTouch(uint32_t, IWaitObserver* o) override {
            o->onWaitTick();
            rig.slot.cancel();  // e.g. the ABORT class request arrives
            return o->onWaitTick() ? Presence::Confirmed : Presence::Cancelled;
        }
        bool isPressed() override { return false; }
        CancelRig& rig;
    };
    void send(const std::vector<uint8_t>& m) { slot.onBulkOut(m.data(), m.size()); }
    Presence_ presence;
    TouchGate gate;
    DummyApplet applet;
    ApduDispatcher disp;
    FakeBulk bulk;
    CcidSlot slot;
};
}  // namespace

TEST_F(CcidFixture, StaleCancelIsClearedByNextXfr) {
    powerOn();
    xfr(apdu(0x00, 0xA4, 0x04, 0x00, hex("F0 01 02 03 04 05")));
    slot.cancel();  // an ABORT that arrived between commands
    EXPECT_EQ(toHex(xfr(apdu(0x00, 0x02, 0x00, 0x00))), "9000");
}

TEST(CcidCancel, CancelDuringTouchWaitAbortsCommand) {
    FakeClock clock;
    CancelRig rig(clock);
    rig.send(message(msg::kIccPowerOn));
    rig.send(message(msg::kXfrBlock, apdu(0x00, 0xA4, 0x04, 0x00, hex("F0 01 02 03 04 05")), 1));
    rig.send(message(msg::kXfrBlock, apdu(0x00, 0x02, 0x00, 0x00), 2));
    auto r = rig.bulk.messages.back();
    EXPECT_EQ(r[0], msg::kDataBlock);
    EXPECT_EQ(r[6], 2);
    EXPECT_EQ(r[7] >> 6, 1);
    EXPECT_EQ(r[8], err::kCmdAborted);
    EXPECT_EQ(rig.gate.observer(), nullptr);
}

TEST_F(CcidFixture, PowerOffDeselectsApplet) {
    powerOn();
    xfr(apdu(0x00, 0xA4, 0x04, 0x00, hex("F0 01 02 03 04 05")));
    EXPECT_EQ(dispatcher.selected(), &applet);
    sendPackets(message(msg::kIccPowerOff));
    EXPECT_EQ(dispatcher.selected(), nullptr);
    powerOn();
    EXPECT_EQ(toHex(xfr(apdu(0x00, 0x01, 0x00, 0x00, hex("01")))), "6985");
}

TEST_F(CcidFixture, ResetDropsPartialMessage) {
    powerOn();
    auto m = message(msg::kXfrBlock, std::vector<uint8_t>(200, 1), 2);
    slot.onBulkOut(m.data(), 64);
    slot.reset();
    EXPECT_FALSE(slot.powered());
    bulk.messages.clear();
    sendPackets(message(msg::kGetSlotStatus, {}, 9));
    ASSERT_EQ(bulk.messages.size(), 1u);
    EXPECT_EQ(last()[6], 9);
}

TEST(CcidNotify, SlotChange) {
    uint8_t n[2];
    EXPECT_EQ(CcidSlot::slotChangeNotification(n), 2u);
    EXPECT_EQ(n[0], 0x50);
    EXPECT_EQ(n[1], 0x03);
}

TEST(CcidHighSpeed, Reassembles512BytePackets) {
    TestEnv env;
    TouchGate touch(env.presence, env.clock);
    DummyApplet applet(touch);
    ApduDispatcher dispatcher;
    dispatcher.add(&applet);
    FakeBulk bulk;
    CcidSlot slot(dispatcher, bulk, touch, 512);
    EXPECT_EQ(slot.maxPacketSize(), 512u);

    auto on = message(msg::kIccPowerOn);
    slot.onBulkOut(on.data(), on.size());
    auto sel = message(msg::kXfrBlock, apdu(0x00, 0xA4, 0x04, 0x00, hex("F0 01 02 03 04 05")), 1);
    slot.onBulkOut(sel.data(), sel.size());
    bulk.messages.clear();

    std::vector<uint8_t> data(2000);
    for (size_t i = 0; i < data.size(); ++i) data[i] = static_cast<uint8_t>(i);
    auto m = message(msg::kXfrBlock, apdu(0x00, 0x01, 0x00, 0x00, data, 4096), 2);
    // A 64-byte chunk is not short at high speed: no premature error.
    size_t off = 0;
    while (off < m.size()) {
        size_t n = std::min<size_t>(512, m.size() - off);
        slot.onBulkOut(m.data() + off, n);
        off += n;
        if (off < m.size()) {
            EXPECT_TRUE(bulk.messages.empty());
        }
    }
    ASSERT_EQ(bulk.messages.size(), 1u);
    const auto& r = bulk.messages[0];
    ASSERT_EQ(r.size(), 10 + data.size() + 2);
    EXPECT_TRUE(std::equal(data.begin(), data.end(), r.begin() + 10));

    // At high speed a 100-byte packet is short: an incomplete message fails.
    bulk.messages.clear();
    auto big = message(msg::kXfrBlock, std::vector<uint8_t>(600, 1), 3);
    slot.onBulkOut(big.data(), 100);
    ASSERT_EQ(bulk.messages.size(), 1u);
    EXPECT_EQ(bulk.messages[0][8], err::kBadLength);
    // While at full speed a 64-byte chunk would continue the message.
    slot.setMaxPacketSize(64);
    bulk.messages.clear();
    slot.onBulkOut(big.data(), 64);
    EXPECT_TRUE(bulk.messages.empty());
    slot.reset();
}
