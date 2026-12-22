// SPDX-License-Identifier: MIT
/**
 * @file test_apdu_dispatcher.cpp
 * @brief ApduDispatcher: SELECT routing (full/partial AID), command
 *        chaining, response chaining (61xx + GET RESPONSE or the applet's own
 *        instruction), maxChunk, error handling.
 */
#include <gtest/gtest.h>

#include <memory>

#include "fakes.h"

using namespace ahsm;
using ahsm::test::apdu;
using ahsm::test::hex;
using ahsm::test::toHex;
using ahsm::test::transmit;
using ahsm::test::view;

namespace {

/** Scriptable applet recording what it receives. */
class EchoApplet : public IApplet {
public:
    EchoApplet(const char* name, const std::vector<uint8_t>& aid) : name_(name), aid_(aid) {}
    const char* name() const override { return name_; }
    ByteView aid() const override { return view(aid_); }
    uint16_t select(const Apdu&, ByteWriter& out) override {
        ++selects;
        out.bytes(ByteView::fromString(name_));
        return sw::kOk;
    }
    void deselect() override { ++deselects; }
    uint16_t process(const Apdu& a, ByteWriter& out) override {
        ++calls;
        lastIns = a.ins;
        lastCla = a.cla;
        lastData.assign(a.data.begin(), a.data.end());
        if (a.ins == 0x01) {  // Echo.
            out.bytes(a.data);
            return sw::kOk;
        }
        if (a.ins == 0x02) {  // Big response of p1*256+p2 bytes.
            size_t n = static_cast<size_t>(a.p1) << 8 | a.p2;
            for (size_t i = 0; i < n; ++i) out.u8(static_cast<uint8_t>(i));
            return sw::kOk;
        }
        if (a.ins == 0x03) {  // Error with data: data must be dropped.
            out.bytes(ByteView::fromString("leak"));
            return sw::kSecurityNotSatisfied;
        }
        if (a.ins == 0x04) {  // Overflow the response buffer.
            for (size_t i = 0; i < kMaxApduResponse + 1; ++i) out.u8(0);
            return sw::kOk;
        }
        if (a.ins == 0x05) {  // Warning with data keeps data.
            out.bytes(ByteView::fromString("w"));
            return sw::verifyFailed(2);
        }
        if (a.ins == sendRemaining && sendRemaining != 0) {
            out.bytes(ByteView::fromString("own"));
            return sw::kOk;
        }
        return sw::kInsNotSupported;
    }
    uint8_t sendRemainingIns() const override { return sendRemaining; }
    size_t maxChunk() const override { return chunk; }

    const char* name_;
    std::vector<uint8_t> aid_;
    int selects = 0, deselects = 0, calls = 0;
    uint8_t lastIns = 0, lastCla = 0;
    std::vector<uint8_t> lastData;
    uint8_t sendRemaining = 0;
    size_t chunk = 0;
};

const std::vector<uint8_t> kAidA = hex("A000000527210101");  // Like YKOATH.
const std::vector<uint8_t> kAidB = hex("D27600012401");      // Like OpenPGP (prefix).

struct Raw {
    std::vector<uint8_t> data;
    uint16_t sw;
};

Raw once(ApduDispatcher& d, const std::vector<uint8_t>& cmd, size_t cap = 70000) {
    std::vector<uint8_t> out(cap);
    size_t n = d.transmit(view(cmd), out.data(), out.size());
    Raw r;
    if (n < 2) {
        r.sw = 0;
        return r;
    }
    r.data.assign(out.begin(), out.begin() + static_cast<long>(n - 2));
    r.sw = static_cast<uint16_t>(out[n - 2] << 8 | out[n - 1]);
    return r;
}

}  // namespace

class DispatcherTest : public ::testing::Test {
protected:
    void SetUp() override {
        ASSERT_TRUE(d->add(&a));
        ASSERT_TRUE(d->add(&b));
    }
    std::unique_ptr<ApduDispatcher> d{new ApduDispatcher()};
    EchoApplet a{"alpha", kAidA};
    EchoApplet b{"beta", kAidB};
    std::vector<uint8_t> selectA = apdu(0x00, 0xA4, 0x04, 0x00, kAidA);
    std::vector<uint8_t> selectB = apdu(0x00, 0xA4, 0x04, 0x00, kAidB);
};

TEST_F(DispatcherTest, SelectFullAndPartialAid) {
    Raw r = once(*d, selectA);
    EXPECT_EQ(r.sw, 0x9000);
    EXPECT_EQ(std::string(r.data.begin(), r.data.end()), "alpha");
    EXPECT_EQ(d->selected(), &a);
    // Partial AID (5 bytes) selects B, deselecting A.
    r = once(*d, apdu(0x00, 0xA4, 0x04, 0x00, hex("D276000124")));
    EXPECT_EQ(r.sw, 0x9000);
    EXPECT_EQ(d->selected(), &b);
    EXPECT_EQ(a.deselects, 1);
    // Re-selecting the current applet does not deselect it.
    once(*d, selectB);
    EXPECT_EQ(b.deselects, 0);
    EXPECT_EQ(b.selects, 2);
}

TEST_F(DispatcherTest, SelectErrors) {
    EXPECT_EQ(once(*d, apdu(0x00, 0xA4, 0x04, 0x00, hex("A0000005"))).sw, sw::kFileNotFound);  // < 5 bytes.
    EXPECT_EQ(once(*d, apdu(0x00, 0xA4, 0x04, 0x00, hex("A0000005FF"))).sw, sw::kFileNotFound);
    EXPECT_EQ(once(*d, apdu(0x00, 0xA4, 0x00, 0x00, kAidA)).sw, sw::kIncorrectP1P2);
    // Longer than the applet AID does not match.
    std::vector<uint8_t> longer = kAidA;
    longer.push_back(0x01);
    EXPECT_EQ(once(*d, apdu(0x00, 0xA4, 0x04, 0x00, longer)).sw, sw::kFileNotFound);
    EXPECT_EQ(d->selected(), nullptr);
}

TEST_F(DispatcherTest, InsA4WithOtherP1GoesToSelectedApplet) {
    // YKOATH CALCULATE ALL is CLA 00 INS A4 P1 00: not a SELECT once an
    // applet is selected.
    ASSERT_EQ(once(*d, selectA).sw, 0x9000);
    a.sendRemaining = 0xA4;  // Make the echo applet answer INS A4.
    Raw r = once(*d, apdu(0x00, 0xA4, 0x00, 0x01, hex("7408")));
    EXPECT_EQ(r.sw, 0x9000);
    EXPECT_EQ(a.calls, 1);
    EXPECT_EQ(a.lastIns, 0xA4);
    EXPECT_EQ(d->selected(), &a);
    // SELECT (P1 04) still switches applets.
    EXPECT_EQ(once(*d, selectB).sw, 0x9000);
    EXPECT_EQ(d->selected(), &b);
}

TEST_F(DispatcherTest, CommandsNeedSelection) {
    EXPECT_EQ(once(*d, apdu(0x00, 0x01, 0, 0, hex("01"))).sw, sw::kConditionsNotSatisfied);
    once(*d, selectA);
    Raw r = once(*d, apdu(0x00, 0x01, 0, 0, hex("0102")));
    EXPECT_EQ(r.sw, 0x9000);
    EXPECT_EQ(toHex(r.data), "0102");
    EXPECT_EQ(once(*d, apdu(0x00, 0x7F, 0, 0)).sw, sw::kInsNotSupported);
}

TEST_F(DispatcherTest, ClassByteChecks) {
    once(*d, selectA);
    EXPECT_EQ(once(*d, apdu(0x01, 0x01, 0, 0)).sw, sw::kLogicalChannelNotSupported);
    EXPECT_EQ(once(*d, apdu(0x0C, 0x01, 0, 0)).sw, sw::kSecureMessagingNotSupported);
    EXPECT_EQ(once(*d, hex("00")).sw, sw::kWrongLength);  // Unparseable.
}

TEST_F(DispatcherTest, CommandChaining) {
    once(*d, selectA);
    EXPECT_EQ(once(*d, apdu(0x10, 0x01, 0, 0, hex("0102"))).sw, 0x9000);
    EXPECT_EQ(once(*d, apdu(0x10, 0x01, 0, 0, hex("0304"))).sw, 0x9000);
    EXPECT_EQ(a.calls, 0);  // Nothing delivered yet.
    Raw r = once(*d, apdu(0x00, 0x01, 0, 0, hex("05")));
    EXPECT_EQ(r.sw, 0x9000);
    EXPECT_EQ(a.calls, 1);
    EXPECT_EQ(toHex(a.lastData), "0102030405");
    EXPECT_EQ(a.lastCla, 0x00);
    EXPECT_EQ(toHex(r.data), "0102030405");
}

TEST_F(DispatcherTest, ChainAbortedByOtherCommand) {
    once(*d, selectA);
    once(*d, apdu(0x10, 0x01, 0, 0, hex("0102")));
    // A different, unchained command drops the chain and runs normally.
    Raw r = once(*d, apdu(0x00, 0x01, 0, 1, hex("AA")));
    EXPECT_EQ(r.sw, 0x9000);
    EXPECT_EQ(toHex(a.lastData), "aa");
    // A different chained command while chaining is an error.
    once(*d, apdu(0x10, 0x01, 0, 0, hex("0102")));
    EXPECT_EQ(once(*d, apdu(0x10, 0x01, 0, 1, hex("03"))).sw, sw::kLastCommandOfChainExpected);
    // After the error the state is clean.
    r = once(*d, apdu(0x00, 0x01, 0, 0, hex("BB")));
    EXPECT_EQ(toHex(a.lastData), "bb");
}

TEST_F(DispatcherTest, ChainTooLong) {
    once(*d, selectA);
    std::vector<uint8_t> chunk(255, 0x11);
    uint16_t last = 0x9000;
    for (int i = 0; i < 20 && last == 0x9000; ++i) last = once(*d, apdu(0x10, 0x01, 0, 0, chunk)).sw;
    EXPECT_EQ(last, sw::kWrongLength);
    EXPECT_EQ(a.calls, 0);
}

TEST_F(DispatcherTest, ResponseChainingWithGetResponse) {
    once(*d, selectA);
    Raw r = once(*d, apdu(0x00, 0x02, 0x02, 0x00));  // 512 bytes, Le absent -> 256.
    EXPECT_EQ(r.data.size(), 256u);
    EXPECT_EQ(r.sw, 0x6100);  // 256 or more left.
    r = once(*d, hex("00C0000010"));  // Le = 16.
    EXPECT_EQ(r.data.size(), 16u);
    EXPECT_EQ(r.sw, 0x61F0);  // 240 left.
    EXPECT_EQ(r.data[0], 0x00);  // Byte 256 of the pattern.
    r = once(*d, hex("00C0000000"));
    EXPECT_EQ(r.data.size(), 240u);
    EXPECT_EQ(r.sw, 0x9000);
    // Nothing pending any more.
    EXPECT_EQ(once(*d, hex("00C0000000")).sw, sw::kConditionsNotSatisfied);
    // The helper follows the chain transparently.
    ahsm::test::RApdu full = transmit(*d, apdu(0x00, 0x02, 0x03, 0x00));
    ASSERT_EQ(full.data.size(), 768u);
    EXPECT_EQ(full.sw, 0x9000);
    for (size_t i = 0; i < full.data.size(); ++i) ASSERT_EQ(full.data[i], static_cast<uint8_t>(i));
}

TEST_F(DispatcherTest, ExtendedLeReturnsEverything) {
    once(*d, selectA);
    Raw r = once(*d, apdu(0x00, 0x02, 0x04, 0x00, {}, 65536 - 1));
    EXPECT_EQ(r.data.size(), 1024u);
    EXPECT_EQ(r.sw, 0x9000);
}

TEST_F(DispatcherTest, OutputCapacityLimitsChunk) {
    once(*d, selectA);
    Raw r = once(*d, apdu(0x00, 0x02, 0x00, 0x40), 34);  // Room for 32 + SW.
    EXPECT_EQ(r.data.size(), 32u);
    EXPECT_EQ(r.sw, 0x6120);
}

TEST_F(DispatcherTest, OwnSendRemainingInstruction) {
    a.sendRemaining = 0xA5;
    once(*d, selectA);
    Raw r = once(*d, apdu(0x00, 0x02, 0x01, 0x10));  // 272 bytes.
    EXPECT_EQ(r.sw, 0x6110);
    r = once(*d, hex("00A50000"));
    EXPECT_EQ(r.data.size(), 16u);
    EXPECT_EQ(r.sw, 0x9000);
    // Without a pending response the instruction reaches the applet.
    r = once(*d, hex("00A50000"));
    EXPECT_EQ(std::string(r.data.begin(), r.data.end()), "own");
    // transmit() helper with the custom instruction.
    ahsm::test::RApdu full = transmit(*d, apdu(0x00, 0x02, 0x02, 0x00), 0xA5);
    EXPECT_EQ(full.data.size(), 512u);
}

TEST_F(DispatcherTest, MaxChunk) {
    a.chunk = 100;
    once(*d, selectA);
    Raw r = once(*d, apdu(0x00, 0x02, 0x01, 0x00));  // 256 bytes.
    EXPECT_EQ(r.data.size(), 100u);
    EXPECT_EQ(r.sw, 0x619C);
    ahsm::test::RApdu full = transmit(*d, apdu(0x00, 0x02, 0x01, 0x00));
    EXPECT_EQ(full.data.size(), 256u);
}

TEST_F(DispatcherTest, OtherCommandAbandonsPendingResponse) {
    once(*d, selectA);
    EXPECT_EQ(once(*d, apdu(0x00, 0x02, 0x02, 0x00)).sw, 0x6100);
    EXPECT_EQ(once(*d, apdu(0x00, 0x01, 0, 0, hex("01"))).sw, 0x9000);
    EXPECT_EQ(once(*d, hex("00C0000000")).sw, sw::kConditionsNotSatisfied);
}

TEST_F(DispatcherTest, ErrorsDropDataWarningsKeepIt) {
    once(*d, selectA);
    Raw r = once(*d, apdu(0x00, 0x03, 0, 0));
    EXPECT_EQ(r.sw, sw::kSecurityNotSatisfied);
    EXPECT_TRUE(r.data.empty());
    r = once(*d, apdu(0x00, 0x05, 0, 0));
    EXPECT_EQ(r.sw, 0x63C2);
    EXPECT_EQ(std::string(r.data.begin(), r.data.end()), "w");
}

TEST_F(DispatcherTest, ResponseOverflowIsUnknownError) {
    once(*d, selectA);
    Raw r = once(*d, apdu(0x00, 0x04, 0, 0));
    EXPECT_EQ(r.sw, sw::kUnknown);
    EXPECT_TRUE(r.data.empty());
}

TEST_F(DispatcherTest, ResetDeselectsAndDropsState) {
    once(*d, selectA);
    once(*d, apdu(0x00, 0x02, 0x02, 0x00));
    d->reset();
    EXPECT_EQ(d->selected(), nullptr);
    EXPECT_EQ(a.deselects, 1);
    EXPECT_EQ(once(*d, hex("00C0000000")).sw, sw::kConditionsNotSatisfied);
}

TEST_F(DispatcherTest, TinyOutputBuffer) {
    std::vector<uint8_t> out(1);
    EXPECT_EQ(d->transmit(view(selectA), out.data(), out.size()), 0u);
}

TEST(Dispatcher, TableFull) {
    std::unique_ptr<ApduDispatcher> d(new ApduDispatcher());
    std::vector<std::unique_ptr<EchoApplet>> apps;
    for (size_t i = 0; i < ApduDispatcher::kMaxApplets; ++i) {
        apps.emplace_back(new EchoApplet("x", kAidA));
        EXPECT_TRUE(d->add(apps.back().get()));
    }
    EchoApplet extra("y", kAidB);
    EXPECT_FALSE(d->add(&extra));
    EXPECT_FALSE(d->add(nullptr));
}
