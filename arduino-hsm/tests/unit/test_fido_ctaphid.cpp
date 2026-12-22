// SPDX-License-Identifier: MIT
// CTAPHID framing (CTAP 2.1 §11.2): channels, fragmentation, errors,
// timeouts, LOCK, WINK, keep-alives and cancellation during a touch wait.
#include <gtest/gtest.h>

#include <array>
#include <deque>

#include "ahsm/fido/ctaphid.h"
#include "fakes.h"
#include "test_fido_util.h"

namespace ahsm {
namespace fido {
namespace {

using test::Bytes;
using Report = std::array<uint8_t, 64>;

class CaptureOut : public IHidOut {
public:
    bool sendReport(const uint8_t report[kHidReportSize]) override {
        Report r;
        memcpy(r.data(), report, 64);
        reports.push_back(r);
        return !fail;
    }
    std::vector<Report> reports;
    bool fail = false;
};

class QueueSource : public IHidReportSource {
public:
    bool pollReport(uint8_t report[kHidReportSize]) override {
        if (queue.empty()) return false;
        memcpy(report, queue.front().data(), 64);
        queue.pop_front();
        return true;
    }
    std::deque<Report> queue;
};

/** Scriptable handler: optionally waits for "touch" ticks like an applet would. */
class FakeHandler : public ICtapHidHandler {
public:
    explicit FakeHandler(test::FakeClock& clock) : clock_(clock) {}

    size_t handleMsg(ByteView apdu, uint8_t* out, size_t cap, IWaitObserver& observer) override {
        lastRequest.assign(apdu.begin(), apdu.end());
        if (!wait(observer)) {
            storeBe16(out, 0x6985);
            return 2;
        }
        (void)cap;
        memcpy(out, apdu.data(), apdu.size());
        storeBe16(out + apdu.size(), 0x9000);
        return apdu.size() + 2;
    }
    size_t handleCbor(ByteView request, uint8_t* out, size_t cap, IWaitObserver& observer) override {
        lastRequest.assign(request.begin(), request.end());
        if (!wait(observer)) {
            out[0] = err::kKeepaliveCancel;
            return 1;
        }
        size_t n = responseSize ? responseSize : request.size();
        if (n > cap) n = cap;
        out[0] = 0;
        for (size_t i = 1; i < n; ++i) out[i] = static_cast<uint8_t>(i);
        return n;
    }
    void wink() override { ++winks; }

    bool wait(IWaitObserver& observer) {
        for (int i = 0; i < waitTicks; ++i) {
            if (!observer.onWaitTick()) return false;
            clock_.advance(tickMs);
        }
        return true;
    }

    test::FakeClock& clock_;
    Bytes lastRequest;
    int waitTicks = 0;
    uint32_t tickMs = 50;
    size_t responseSize = 0;
    int winks = 0;
};

struct Message {
    uint32_t cid = 0;
    uint8_t cmd = 0;
    Bytes data;
};

Report initPacket(uint32_t cid, uint8_t cmd, const Bytes& payload, int bcnt = -1) {
    Report r{};
    storeBe32(r.data(), cid);
    r[4] = static_cast<uint8_t>(0x80 | cmd);
    size_t total = bcnt < 0 ? payload.size() : static_cast<size_t>(bcnt);
    storeBe16(r.data() + 5, static_cast<uint16_t>(total));
    if (!payload.empty()) memcpy(r.data() + 7, payload.data(), std::min<size_t>(payload.size(), 57));
    return r;
}

Report contPacket(uint32_t cid, uint8_t seq, const Bytes& payload) {
    Report r{};
    storeBe32(r.data(), cid);
    r[4] = seq;
    if (!payload.empty()) memcpy(r.data() + 5, payload.data(), std::min<size_t>(payload.size(), 59));
    return r;
}

/** Fragment @p data into reports. */
std::vector<Report> fragment(uint32_t cid, uint8_t cmd, const Bytes& data) {
    std::vector<Report> out;
    out.push_back(initPacket(cid, cmd, data));
    size_t off = std::min<size_t>(data.size(), 57);
    uint8_t seq = 0;
    while (off < data.size()) {
        size_t n = std::min<size_t>(data.size() - off, 59);
        out.push_back(contPacket(cid, seq++, Bytes(data.begin() + static_cast<long>(off),
                                                   data.begin() + static_cast<long>(off + n))));
        off += n;
    }
    return out;
}

/** Reassemble the device's output reports into messages. */
std::vector<Message> reassemble(const std::vector<Report>& reports) {
    std::vector<Message> out;
    size_t i = 0;
    while (i < reports.size()) {
        const Report& r = reports[i++];
        EXPECT_NE(r[4] & 0x80, 0) << "expected an init packet";
        Message m;
        m.cid = loadBe32(r.data());
        m.cmd = r[4] & 0x7F;
        size_t total = loadBe16(r.data() + 5);
        size_t n = std::min<size_t>(total, 57);
        m.data.assign(r.begin() + 7, r.begin() + 7 + static_cast<long>(n));
        uint8_t seq = 0;
        while (m.data.size() < total && i < reports.size()) {
            const Report& c = reports[i++];
            EXPECT_EQ(loadBe32(c.data()), m.cid);
            EXPECT_EQ(c[4], seq++);
            size_t k = std::min<size_t>(total - m.data.size(), 59);
            m.data.insert(m.data.end(), c.begin() + 5, c.begin() + 5 + static_cast<long>(k));
        }
        out.push_back(m);
    }
    return out;
}

class CtapHidTest : public ::testing::Test {
protected:
    CtapHidTest() : handler(clock), hid(out, clock, handler) { hid.setReportSource(&source); }

    void feed(const std::vector<Report>& reports) {
        for (const auto& r : reports) hid.onReport(r.data());
    }
    void feed(const Report& r) { hid.onReport(r.data()); }

    std::vector<Message> take() {
        std::vector<Message> m = reassemble(out.reports);
        out.reports.clear();
        return m;
    }

    uint32_t allocate() {
        Bytes nonce = {1, 2, 3, 4, 5, 6, 7, 8};
        feed(initPacket(hid::kBroadcastCid, hid::kInit, nonce));
        std::vector<Message> m = take();
        EXPECT_EQ(m.size(), 1u);
        return loadBe32(m[0].data.data() + 8);
    }

    void expectError(const std::vector<Message>& m, uint32_t cid, uint8_t code) {
        ASSERT_EQ(m.size(), 1u);
        EXPECT_EQ(m[0].cid, cid);
        EXPECT_EQ(m[0].cmd, hid::kError);
        ASSERT_EQ(m[0].data.size(), 1u);
        EXPECT_EQ(m[0].data[0], code);
    }

    test::FakeClock clock;
    CaptureOut out;
    QueueSource source;
    FakeHandler handler;
    CtapHid hid;
};

TEST_F(CtapHidTest, InitAllocatesChannelAndEchoesNonce) {
    Bytes nonce = {0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18};
    feed(initPacket(hid::kBroadcastCid, hid::kInit, nonce));
    std::vector<Message> m = take();
    ASSERT_EQ(m.size(), 1u);
    EXPECT_EQ(m[0].cid, hid::kBroadcastCid);
    EXPECT_EQ(m[0].cmd, hid::kInit);
    ASSERT_EQ(m[0].data.size(), 17u);
    EXPECT_EQ(Bytes(m[0].data.begin(), m[0].data.begin() + 8), nonce);
    uint32_t cid = loadBe32(m[0].data.data() + 8);
    EXPECT_NE(cid, 0u);
    EXPECT_NE(cid, hid::kBroadcastCid);
    EXPECT_EQ(m[0].data[12], hid::kProtocolVersion);
    EXPECT_EQ(m[0].data[13], kFirmwareMajor);
    EXPECT_EQ(m[0].data[14], kFirmwareMinor);
    EXPECT_EQ(m[0].data[15], kFirmwarePatch);
    EXPECT_EQ(m[0].data[16], hid::kCapWink | hid::kCapCbor);  // MSG supported: no NMSG.
}

TEST_F(CtapHidTest, EachInitGetsADistinctChannel) {
    uint32_t a = allocate(), b = allocate(), c = allocate();
    EXPECT_NE(a, b);
    EXPECT_NE(b, c);
    EXPECT_NE(a, c);
}

TEST_F(CtapHidTest, InitOnExistingChannelResynchronizes) {
    uint32_t cid = allocate();
    Bytes nonce(8, 0x55);
    feed(initPacket(cid, hid::kInit, nonce));
    std::vector<Message> m = take();
    ASSERT_EQ(m.size(), 1u);
    EXPECT_EQ(m[0].cid, cid);
    EXPECT_EQ(loadBe32(m[0].data.data() + 8), cid);
}

TEST_F(CtapHidTest, InitAbortsPendingTransactionOnSameChannel) {
    uint32_t cid = allocate();
    feed(initPacket(cid, hid::kPing, Bytes(57, 1), 100));  // Waiting for continuation.
    EXPECT_TRUE(hid.assembling());
    feed(initPacket(cid, hid::kInit, Bytes(8, 2)));
    EXPECT_FALSE(hid.assembling());
    std::vector<Message> m = take();
    ASSERT_EQ(m.size(), 1u);
    EXPECT_EQ(m[0].cmd, hid::kInit);
}

TEST_F(CtapHidTest, InitWithWrongLengthIsRejected) {
    feed(initPacket(hid::kBroadcastCid, hid::kInit, Bytes(7, 0)));
    expectError(take(), hid::kBroadcastCid, hid::kErrInvalidLen);
}

TEST_F(CtapHidTest, PingSingleAndMultiPacket) {
    uint32_t cid = allocate();
    Bytes small = {1, 2, 3};
    feed(fragment(cid, hid::kPing, small));
    std::vector<Message> m = take();
    ASSERT_EQ(m.size(), 1u);
    EXPECT_EQ(m[0].cmd, hid::kPing);
    EXPECT_EQ(m[0].data, small);

    Bytes big(1000);
    for (size_t i = 0; i < big.size(); ++i) big[i] = static_cast<uint8_t>(i * 7);
    feed(fragment(cid, hid::kPing, big));
    m = take();
    ASSERT_EQ(m.size(), 1u);
    EXPECT_EQ(m[0].data, big);

    feed(fragment(cid, hid::kPing, Bytes()));
    m = take();
    ASSERT_EQ(m.size(), 1u);
    EXPECT_TRUE(m[0].data.empty());
}

TEST_F(CtapHidTest, MaximumMessageSize) {
    uint32_t cid = allocate();
    Bytes max(kMaxMessageSize, 0x5A);
    std::vector<Report> r = fragment(cid, hid::kPing, max);
    EXPECT_EQ(r.size(), 129u);  // 1 init + 128 continuations (seq 0..127).
    feed(r);
    std::vector<Message> m = take();
    ASSERT_EQ(m.size(), 1u);
    EXPECT_EQ(m[0].data.size(), kMaxMessageSize);

    feed(initPacket(cid, hid::kPing, Bytes(), static_cast<int>(kMaxMessageSize + 1)));
    expectError(take(), cid, hid::kErrInvalidLen);
    EXPECT_FALSE(hid.assembling());
}

TEST_F(CtapHidTest, InvalidChannels) {
    feed(initPacket(hid::kBroadcastCid, hid::kPing, Bytes{1}));
    expectError(take(), hid::kBroadcastCid, hid::kErrInvalidChannel);
    feed(initPacket(0x12345678, hid::kPing, Bytes{1}));
    expectError(take(), 0x12345678, hid::kErrInvalidChannel);
    feed(initPacket(0, hid::kPing, Bytes{1}));
    expectError(take(), 0, hid::kErrInvalidChannel);
    feed(initPacket(0x12345678, hid::kInit, Bytes(8, 0)));  // INIT on an unknown channel.
    expectError(take(), 0x12345678, hid::kErrInvalidChannel);
}

TEST_F(CtapHidTest, WrongSequenceNumber) {
    uint32_t cid = allocate();
    feed(initPacket(cid, hid::kPing, Bytes(57, 1), 200));
    feed(contPacket(cid, 1, Bytes(59, 2)));  // Expected seq 0.
    expectError(take(), cid, hid::kErrInvalidSeq);
    EXPECT_FALSE(hid.assembling());
}

TEST_F(CtapHidTest, SpuriousContinuationIsIgnored) {
    uint32_t cid = allocate();
    feed(contPacket(cid, 0, Bytes(59, 1)));
    EXPECT_TRUE(out.reports.empty());
    uint32_t other = allocate();
    feed(initPacket(cid, hid::kPing, Bytes(57, 1), 100));
    feed(contPacket(other, 0, Bytes(59, 1)));  // Other channel: ignored.
    EXPECT_TRUE(out.reports.empty());
    EXPECT_TRUE(hid.assembling());
}

TEST_F(CtapHidTest, OtherChannelIsBusyDuringReassembly) {
    uint32_t a = allocate(), b = allocate();
    Bytes data(100, 0x33);
    std::vector<Report> r = fragment(a, hid::kPing, data);
    feed(r[0]);
    feed(fragment(b, hid::kPing, Bytes{9}));
    expectError(take(), b, hid::kErrChannelBusy);
    feed(r[1]);
    std::vector<Message> m = take();
    ASSERT_EQ(m.size(), 1u);
    EXPECT_EQ(m[0].cid, a);
    EXPECT_EQ(m[0].data, data);
}

TEST_F(CtapHidTest, NewRequestOnSameChannelDuringReassembly) {
    uint32_t cid = allocate();
    feed(initPacket(cid, hid::kPing, Bytes(57, 1), 100));
    feed(initPacket(cid, hid::kPing, Bytes{1}));
    expectError(take(), cid, hid::kErrInvalidSeq);
    EXPECT_FALSE(hid.assembling());
    // CANCEL silently aborts a reassembly.
    feed(initPacket(cid, hid::kPing, Bytes(57, 1), 100));
    feed(initPacket(cid, hid::kCancel, Bytes()));
    EXPECT_TRUE(out.reports.empty());
    EXPECT_FALSE(hid.assembling());
}

TEST_F(CtapHidTest, TransactionTimeoutFromPoll) {
    uint32_t cid = allocate();
    feed(initPacket(cid, hid::kPing, Bytes(57, 1), 100));
    clock.advance(CtapHid::kTransactionTimeoutMs - 1);
    hid.poll();
    EXPECT_TRUE(out.reports.empty());
    clock.advance(1);
    hid.poll();
    expectError(take(), cid, hid::kErrMsgTimeout);
    EXPECT_FALSE(hid.assembling());
    feed(contPacket(cid, 0, Bytes(59, 1)));  // Too late: ignored.
    EXPECT_TRUE(out.reports.empty());
}

TEST_F(CtapHidTest, TransactionTimeoutDetectedOnNextReport) {
    uint32_t a = allocate(), b = allocate();
    feed(initPacket(a, hid::kPing, Bytes(57, 1), 100));
    clock.advance(5000);
    feed(fragment(b, hid::kPing, Bytes{7}));
    std::vector<Message> m = take();
    ASSERT_EQ(m.size(), 2u);
    EXPECT_EQ(m[0].cid, a);
    EXPECT_EQ(m[0].cmd, hid::kError);
    EXPECT_EQ(m[0].data[0], hid::kErrMsgTimeout);
    EXPECT_EQ(m[1].cid, b);
    EXPECT_EQ(m[1].cmd, hid::kPing);
}

TEST_F(CtapHidTest, UnknownCommand) {
    uint32_t cid = allocate();
    feed(fragment(cid, 0x2A, Bytes{1}));
    expectError(take(), cid, hid::kErrInvalidCmd);
}

TEST_F(CtapHidTest, Wink) {
    uint32_t cid = allocate();
    feed(fragment(cid, hid::kWink, Bytes()));
    std::vector<Message> m = take();
    ASSERT_EQ(m.size(), 1u);
    EXPECT_EQ(m[0].cmd, hid::kWink);
    EXPECT_TRUE(m[0].data.empty());
    EXPECT_EQ(handler.winks, 1);
    feed(fragment(cid, hid::kWink, Bytes{1}));
    expectError(take(), cid, hid::kErrInvalidLen);
    EXPECT_EQ(handler.winks, 1);
}

TEST_F(CtapHidTest, LockReservesTheDevice) {
    uint32_t a = allocate(), b = allocate();
    feed(fragment(a, hid::kLock, Bytes{5}));
    std::vector<Message> m = take();
    ASSERT_EQ(m.size(), 1u);
    EXPECT_EQ(m[0].cmd, hid::kLock);
    feed(fragment(b, hid::kPing, Bytes{1}));
    expectError(take(), b, hid::kErrChannelBusy);
    feed(fragment(a, hid::kPing, Bytes{1}));
    EXPECT_EQ(take()[0].cmd, hid::kPing);
    clock.advance(5000);
    hid.poll();
    feed(fragment(b, hid::kPing, Bytes{1}));
    EXPECT_EQ(take()[0].cmd, hid::kPing);  // Lock expired.

    feed(fragment(a, hid::kLock, Bytes{10}));
    take();
    feed(fragment(a, hid::kLock, Bytes{0}));  // Release.
    take();
    feed(fragment(b, hid::kPing, Bytes{1}));
    EXPECT_EQ(take()[0].cmd, hid::kPing);

    feed(fragment(a, hid::kLock, Bytes{11}));
    expectError(take(), a, hid::kErrInvalidPar);
    feed(fragment(a, hid::kLock, Bytes{}));
    expectError(take(), a, hid::kErrInvalidLen);
}

TEST_F(CtapHidTest, CborAndMsgAreDispatched) {
    uint32_t cid = allocate();
    feed(fragment(cid, hid::kCbor, Bytes{0x04}));
    std::vector<Message> m = take();
    ASSERT_EQ(m.size(), 1u);
    EXPECT_EQ(m[0].cmd, hid::kCbor);
    EXPECT_EQ(handler.lastRequest, Bytes{0x04});
    EXPECT_EQ(m[0].data[0], 0);

    handler.responseSize = 3000;  // Multi-packet response.
    feed(fragment(cid, hid::kCbor, Bytes{0x01, 0xA0}));
    m = take();
    ASSERT_EQ(m.size(), 1u);
    EXPECT_EQ(m[0].data.size(), 3000u);
    EXPECT_EQ(m[0].data[2999], static_cast<uint8_t>(2999));

    Bytes apdu = {0x00, 0x03, 0x00, 0x00};
    feed(fragment(cid, hid::kMsg, apdu));
    m = take();
    ASSERT_EQ(m.size(), 1u);
    EXPECT_EQ(m[0].cmd, hid::kMsg);
    EXPECT_EQ(m[0].data, test::concat(apdu, Bytes{0x90, 0x00}));

    feed(fragment(cid, hid::kCbor, Bytes()));
    expectError(take(), cid, hid::kErrInvalidLen);
    feed(fragment(cid, hid::kMsg, Bytes()));
    expectError(take(), cid, hid::kErrInvalidLen);
}

TEST_F(CtapHidTest, CancelWithoutTransactionIsSilent) {
    uint32_t cid = allocate();
    feed(fragment(cid, hid::kCancel, Bytes()));
    EXPECT_TRUE(out.reports.empty());
}

TEST_F(CtapHidTest, KeepalivesWhileWaitingForTouch) {
    uint32_t cid = allocate();
    handler.waitTicks = 7;  // 7 ticks of 50 ms = 350 ms.
    feed(fragment(cid, hid::kCbor, Bytes{0x01, 0xA0}));
    std::vector<Message> m = take();
    ASSERT_GE(m.size(), 2u);
    size_t keepalives = 0;
    for (size_t i = 0; i + 1 < m.size(); ++i) {
        EXPECT_EQ(m[i].cid, cid);
        EXPECT_EQ(m[i].cmd, hid::kKeepalive);
        ASSERT_EQ(m[i].data.size(), 1u);
        EXPECT_EQ(m[i].data[0], hid::kStatusUpNeeded);
        ++keepalives;
    }
    // t = 0, 100, 200, 300 ms.
    EXPECT_EQ(keepalives, 4u);
    EXPECT_EQ(m.back().cmd, hid::kCbor);
    EXPECT_EQ(m.back().data[0], 0);
}

TEST_F(CtapHidTest, CancelDuringTouchWait) {
    uint32_t cid = allocate();
    handler.waitTicks = 100;
    source.queue.push_back(initPacket(cid, hid::kCancel, Bytes()));
    feed(fragment(cid, hid::kCbor, Bytes{0x01, 0xA0}));
    std::vector<Message> m = take();
    ASSERT_GE(m.size(), 2u);
    EXPECT_EQ(m.front().cmd, hid::kKeepalive);
    EXPECT_EQ(m.back().cmd, hid::kCbor);
    ASSERT_EQ(m.back().data.size(), 1u);
    EXPECT_EQ(m.back().data[0], err::kKeepaliveCancel);
    EXPECT_FALSE(hid.processing());
}

TEST_F(CtapHidTest, CancelOnOtherChannelDoesNotAbort) {
    uint32_t a = allocate(), b = allocate();
    handler.waitTicks = 3;
    source.queue.push_back(initPacket(b, hid::kCancel, Bytes()));
    feed(fragment(a, hid::kCbor, Bytes{0x01, 0xA0}));
    std::vector<Message> m = take();
    EXPECT_EQ(m.back().cmd, hid::kCbor);
    EXPECT_EQ(m.back().data[0], 0);
}

TEST_F(CtapHidTest, TrafficFromOtherChannelsWhileBusy) {
    uint32_t a = allocate(), b = allocate();
    handler.waitTicks = 2;
    source.queue.push_back(initPacket(b, hid::kPing, Bytes{1}));                   // -> busy
    source.queue.push_back(initPacket(hid::kBroadcastCid, hid::kInit, Bytes(8, 3)));  // -> served
    source.queue.push_back(initPacket(a, hid::kPing, Bytes{1}));                   // same channel -> busy
    source.queue.push_back(contPacket(b, 0, Bytes(59, 1)));                        // ignored
    source.queue.push_back(initPacket(0x777, hid::kPing, Bytes{1}));               // invalid channel
    feed(fragment(a, hid::kCbor, Bytes{0x01, 0xA0}));
    std::vector<Message> m = take();
    bool busyB = false, init = false, busyA = false, invalid = false;
    for (const auto& msg : m) {
        if (msg.cid == b && msg.cmd == hid::kError && msg.data[0] == hid::kErrChannelBusy) busyB = true;
        if (msg.cid == hid::kBroadcastCid && msg.cmd == hid::kInit) init = true;
        if (msg.cid == a && msg.cmd == hid::kError && msg.data[0] == hid::kErrChannelBusy) busyA = true;
        if (msg.cid == 0x777 && msg.cmd == hid::kError && msg.data[0] == hid::kErrInvalidChannel) invalid = true;
    }
    EXPECT_TRUE(busyB);
    EXPECT_TRUE(init);
    EXPECT_TRUE(busyA);
    EXPECT_TRUE(invalid);
    EXPECT_EQ(m.back().cmd, hid::kCbor);
    EXPECT_EQ(m.back().data[0], 0);
}

TEST_F(CtapHidTest, InitOnActiveChannelAbortsAndDropsResponse) {
    uint32_t a = allocate();
    handler.waitTicks = 10;
    source.queue.push_back(initPacket(a, hid::kInit, Bytes(8, 9)));
    feed(fragment(a, hid::kCbor, Bytes{0x01, 0xA0}));
    std::vector<Message> m = take();
    for (const auto& msg : m) EXPECT_NE(msg.cmd, hid::kCbor);
    EXPECT_EQ(m.back().cmd, hid::kInit);
    EXPECT_EQ(loadBe32(m.back().data.data() + 8), a);
}

TEST_F(CtapHidTest, ReentrantReportIsTreatedAsBusyTraffic) {
    // A board that feeds reports straight into onReport() from the wait loop.
    class Reentrant : public ICtapHidHandler {
    public:
        size_t handleMsg(ByteView, uint8_t* out, size_t, IWaitObserver&) override {
            out[0] = 0x90;
            out[1] = 0;
            return 2;
        }
        size_t handleCbor(ByteView, uint8_t* out, size_t, IWaitObserver& obs) override {
            hid->onReport(cancel.data());
            out[0] = obs.onWaitTick() ? 0 : err::kKeepaliveCancel;
            return 1;
        }
        void wink() override {}
        CtapHid* hid = nullptr;
        Report cancel{};
    } h;
    CtapHid local(out, clock, h);
    h.hid = &local;
    Bytes nonce(8, 1);
    local.onReport(initPacket(hid::kBroadcastCid, hid::kInit, nonce).data());
    uint32_t cid = loadBe32(take()[0].data.data() + 8);
    h.cancel = initPacket(cid, hid::kCancel, Bytes());
    local.onReport(initPacket(cid, hid::kCbor, Bytes{0x04}).data());
    std::vector<Message> m = take();
    EXPECT_EQ(m.back().cmd, hid::kCbor);
    EXPECT_EQ(m.back().data[0], err::kKeepaliveCancel);
}

TEST_F(CtapHidTest, HostGoneDoesNotCrash) {
    uint32_t cid = allocate();
    out.fail = true;
    feed(fragment(cid, hid::kPing, Bytes(500, 1)));
    EXPECT_EQ(out.reports.size(), 1u);  // Stops after the first failed report.
    out.fail = false;
    out.reports.clear();
    hid.reset();
    feed(fragment(cid, hid::kPing, Bytes{1}));  // Channels forgotten.
    expectError(take(), cid, hid::kErrInvalidChannel);
}

// ---- Integration with the real authenticator -----------------------------------------

class CtapHidFidoTest : public test::FidoFixture {
protected:
    void SetUp() override {
        FidoFixture::SetUp();
        hid.reset(new CtapHid(out, env.clock, *fido));
        hid->setReportSource(&source);
        Bytes nonce(8, 7);
        hid->onReport(initPacket(hid::kBroadcastCid, hid::kInit, nonce).data());
        cid = loadBe32(reassemble(out.reports)[0].data.data() + 8);
        out.reports.clear();
    }
    std::vector<Message> send(uint8_t cmd, const Bytes& data) {
        for (const auto& r : fragment(cid, cmd, data)) hid->onReport(r.data());
        std::vector<Message> m = reassemble(out.reports);
        out.reports.clear();
        return m;
    }
    CaptureOut out;
    QueueSource source;
    std::unique_ptr<CtapHid> hid;
    uint32_t cid = 0;
};

TEST_F(CtapHidFidoTest, GetInfoOverHid) {
    std::vector<Message> m = send(hid::kCbor, Bytes{cmd::kGetInfo});
    ASSERT_EQ(m.size(), 1u);
    EXPECT_EQ(m[0].data[0], 0);
    test::CV info;
    ASSERT_TRUE(test::decode(Bytes(m[0].data.begin() + 1, m[0].data.end()), info));
    EXPECT_EQ(info.get(5)->asInt(), static_cast<int64_t>(kMaxMessageSize));
}

TEST_F(CtapHidFidoTest, MakeCredentialSendsKeepalivesAndCanBeCancelled) {
    env.presence.ticksPerWait = 50;
    McOptions o;
    Bytes cdh = test::sha256("x");
    Bytes req = {cmd::kMakeCredential};
    req = test::concat(req, test::encode(mcParams(o, cdh)));

    // Not cancelled: keep-alive first, then the response.
    std::vector<Message> m = send(hid::kCbor, req);
    ASSERT_GE(m.size(), 2u);
    EXPECT_EQ(m.front().cmd, hid::kKeepalive);
    EXPECT_EQ(m.back().cmd, hid::kCbor);
    EXPECT_EQ(m.back().data[0], 0);

    // CANCEL queued by the USB layer while the user is asked to touch.
    source.queue.push_back(initPacket(cid, hid::kCancel, Bytes()));
    m = send(hid::kCbor, req);
    EXPECT_EQ(m.back().cmd, hid::kCbor);
    ASSERT_EQ(m.back().data.size(), 1u);
    EXPECT_EQ(m.back().data[0], err::kKeepaliveCancel);
}

TEST_F(CtapHidFidoTest, U2fVersionOverMsg) {
    std::vector<Message> m = send(hid::kMsg, Bytes{0x00, 0x03, 0x00, 0x00, 0x00});
    ASSERT_EQ(m.size(), 1u);
    EXPECT_EQ(m[0].cmd, hid::kMsg);
    EXPECT_EQ(std::string(m[0].data.begin(), m[0].data.end() - 2), "U2F_V2");
    EXPECT_EQ(m[0].data[m[0].data.size() - 2], 0x90);
}

TEST_F(CtapHidFidoTest, WinkDrivesIndicator) {
    send(hid::kWink, Bytes());
    ASSERT_FALSE(env.indicator.history.empty());
    EXPECT_EQ(env.indicator.history.back(), Indicator::Wink);
}

}  // namespace
}  // namespace fido
}  // namespace ahsm
