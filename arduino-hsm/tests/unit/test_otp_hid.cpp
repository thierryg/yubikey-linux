// SPDX-License-Identifier: MIT
// Tests of the OTP HID feature-report protocol (otp/hid_frame.h), driven by
// a host model that follows yubikit core/otp.py (OtpProtocol) step by step.
#include "test_otp_fixture.h"

using namespace ahsm;
using namespace ahsm::otp;
using namespace ahsm::test;

namespace {

/** Host side of the protocol, as implemented by yubikit OtpProtocol. */
class HostOtp {
public:
    explicit HostOtp(OtpHidTransport& t) : hid(t) {}

    Bytes receive() {
        Bytes r(8);
        hid.getFeature(r.data());
        return r;
    }
    Bytes readStatus() {
        Bytes r = receive();
        return Bytes(r.begin() + 1, r.end() - 1);
    }
    /** _send_frame: split a 70-byte frame, skipping all-zero middle reports. */
    void sendFrame(uint8_t slot, const Bytes& data, bool corruptCrc = false) {
        Bytes payload = data;
        payload.resize(64, 0);
        uint16_t crc = crc16(view(payload));
        if (corruptCrc) crc ^= 1;
        Bytes frame = payload;
        frame.push_back(slot);
        frame.push_back(static_cast<uint8_t>(crc));
        frame.push_back(static_cast<uint8_t>(crc >> 8));
        frame.resize(70, 0);
        for (uint8_t seq = 0; seq < 10; ++seq) {
            Bytes report(frame.begin() + seq * 7, frame.begin() + seq * 7 + 7);
            bool any = false;
            for (uint8_t b : report) any = any || b != 0;
            if (seq == 0 || seq == 9 || any) {
                EXPECT_EQ(receive()[7] & 0x80, 0) << "device must be ready to receive";
                report.push_back(static_cast<uint8_t>(0x80 | seq));
                hid.onSetFeature(report.data());
            }
        }
    }
    /** _read_frame: collect response reports until the end marker. */
    bool readFrame(Bytes& response, Bytes& status) {
        response.clear();
        uint8_t seq = 0;
        for (int guard = 0; guard < 100; ++guard) {
            Bytes r = receive();
            uint8_t st = r[7];
            if (st & 0x40) {
                if (seq == (st & 0x1F)) {
                    response.insert(response.end(), r.begin(), r.begin() + 7);
                    ++seq;
                } else if ((st & 0x1F) == 0) {
                    Bytes reset(8, 0);
                    reset[7] = 0xFF;
                    hid.onSetFeature(reset.data());
                    return true;
                }
            } else if (st == 0) {
                status.assign(r.begin() + 1, r.end() - 1);
                return false;
            } else {
                return false;  // busy: the test drives poll() itself
            }
        }
        ADD_FAILURE() << "no end of frame";
        return false;
    }
    OtpHidTransport& hid;
};

}  // namespace

TEST_F(OtpFixture, HidStatusReport) {
    HostOtp host(*hid);
    Bytes r = host.receive();
    EXPECT_EQ(toHex(r), "0005070000000000");
    EXPECT_EQ(toHex(host.readStatus()), "050700000000");
}

TEST_F(OtpFixture, HidConfigWriteIncrementsSequence) {
    HostOtp host(*hid);
    Bytes cfg = buildConfig(hex("2d344e83"), hex("8792ebfe26cc"), hex("ecde18dbe76fbd0c33330f1c354871db"),
                            kExtDefault, kTktAppendCr, 0);
    cfg.resize(58, 0);
    host.sendFrame(kCmdConfig1, cfg);
    EXPECT_TRUE(hid->busy());
    EXPECT_EQ(host.receive()[7], 0x80);  // queued: processing flag
    ASSERT_TRUE(hid->poll());
    EXPECT_FALSE(hid->poll());
    Bytes resp, status;
    EXPECT_FALSE(host.readFrame(resp, status));
    EXPECT_EQ(toHex(status), "050700010500");
}

TEST_F(OtpFixture, HidRejectedWriteKeepsSequence) {
    HostOtp host(*hid);
    Bytes cfg(58, 0x11);  // bad CRC inside the configuration
    host.sendFrame(kCmdConfig1, cfg);
    ASSERT_TRUE(hid->poll());
    Bytes resp, status;
    EXPECT_FALSE(host.readFrame(resp, status));
    EXPECT_EQ(status[3], 0);  // host reports CommandRejectedError
}

TEST_F(OtpFixture, HidFrameWithBadCrcIsIgnored) {
    HostOtp host(*hid);
    host.sendFrame(kCmdDeviceSerial, {}, /*corruptCrc=*/true);
    EXPECT_FALSE(hid->busy());
    EXPECT_FALSE(hid->poll());
    EXPECT_EQ(host.receive()[7], 0);
}

TEST_F(OtpFixture, HidSerialWithCrc) {
    HostOtp host(*hid);
    host.sendFrame(kCmdDeviceSerial, {});
    ASSERT_TRUE(hid->poll());
    Bytes resp, status;
    ASSERT_TRUE(host.readFrame(resp, status));
    ASSERT_GE(resp.size(), 6u);
    EXPECT_EQ(toHex(Bytes(resp.begin(), resp.begin() + 4)), "00bc614e");
    EXPECT_TRUE(crcOk(ByteView(resp.data(), 6)));  // yubikit check_crc(response[:4 + 2])
    EXPECT_FALSE(hid->busy());                      // reset report returned it to idle
}

TEST_F(OtpFixture, HidHmacChallengeResponse) {
    // Program through CCID, use through HID (as KeePassXC / ykchalresp do).
    select();
    Bytes key(20, 0x0b);
    Bytes uid(key.begin() + 16, key.end());
    uid.resize(6, 0);
    ASSERT_EQ(write(kCmdConfig2, buildConfig({}, uid, Bytes(key.begin(), key.begin() + 16), kExtDefault,
                                             kTktChalResp, static_cast<uint8_t>(kCfgChalHmac | kCfgHmacLt64)))
                  .sw,
              0x9000);
    HostOtp host(*hid);
    Bytes chal = {'H', 'i', ' ', 'T', 'h', 'e', 'r', 'e'};
    host.sendFrame(kCmdChalHmac2, chal);
    ASSERT_TRUE(hid->poll());
    Bytes resp, status;
    ASSERT_TRUE(host.readFrame(resp, status));
    ASSERT_GE(resp.size(), 22u);
    EXPECT_EQ(toHex(Bytes(resp.begin(), resp.begin() + 20)), "b617318655057264e28bc0b6fb378c8ef146be00");
    EXPECT_TRUE(crcOk(ByteView(resp.data(), 22)));
}

TEST_F(OtpFixture, HidDeviceInfo) {
    HostOtp host(*hid);
    host.sendFrame(kCmdYk4Capabilities, {0});
    ASSERT_TRUE(hid->poll());
    Bytes resp, status;
    ASSERT_TRUE(host.readFrame(resp, status));
    size_t rlen = resp[0];
    ASSERT_GE(resp.size(), rlen + 3);
    EXPECT_TRUE(crcOk(ByteView(resp.data(), rlen + 3)));  // ManagementOtpBackend.read_config
    EXPECT_EQ(resp[1], 0x01);                              // first tag: USB supported
}

TEST_F(OtpFixture, HidTouchWaitFlagAndCancel) {
    select();
    Bytes key(20, 0x0b);
    Bytes uid(key.begin() + 16, key.end());
    uid.resize(6, 0);
    ASSERT_EQ(write(kCmdConfig1, buildConfig({}, uid, Bytes(key.begin(), key.begin() + 16), kExtDefault,
                                             kTktChalResp,
                                             static_cast<uint8_t>(kCfgChalHmac | kCfgHmacLt64 | kCfgChalBtnTrig)))
                  .sw,
              0x9000);

    // A button that lets the host poll while the device waits.
    class PollingPresence : public IUserPresence {
    public:
        PollingPresence(OtpHidTransport*& h, bool cancel) : hid(h), cancelDuringWait(cancel) {}
        Presence waitForTouch(uint32_t, IWaitObserver* o) override {
            if (!o->onWaitTick()) return Presence::Cancelled;
            uint8_t r[8];
            hid->getFeature(r);
            seenFlag = r[7];
            if (cancelDuringWait) {
                uint8_t reset[8] = {0, 0, 0, 0, 0, 0, 0, 0xFF};
                hid->onSetFeature(reset);
                if (!o->onWaitTick()) return Presence::Cancelled;
            }
            return Presence::Confirmed;
        }
        bool isPressed() override { return false; }
        OtpHidTransport*& hid;
        bool cancelDuringWait;
        uint8_t seenFlag = 0;
    };
    OtpHidTransport* raw = nullptr;
    PollingPresence presence(raw, false);
    TouchGate gate(presence, env.clock);
    OtpApplication app2(env.sealed, env.se, gate, kSerial);
    OtpHidTransport hid2(app2, gate);
    raw = &hid2;
    HostOtp host(hid2);
    host.sendFrame(kCmdChalHmac1, {0x01});
    ASSERT_TRUE(hid2.poll());
    EXPECT_EQ(presence.seenFlag, OtpHidTransport::kFlagTimeoutWait);
    Bytes resp, status;
    ASSERT_TRUE(host.readFrame(resp, status));
    EXPECT_EQ(Bytes(resp.begin(), resp.begin() + 20), hmacSha1(key, Bytes{1}));
    EXPECT_EQ(gate.observer(), nullptr);

    // The host gives up (reset report) during the wait: no response.
    presence.cancelDuringWait = true;
    host.sendFrame(kCmdChalHmac1, {0x01});
    ASSERT_TRUE(hid2.poll());
    EXPECT_FALSE(hid2.busy());
    EXPECT_EQ(host.receive()[7], 0);
}

TEST_F(OtpFixture, HidIgnoresStrayReports) {
    HostOtp host(*hid);
    uint8_t r[8] = {1, 2, 3, 4, 5, 6, 7, 0x83};  // continuation without a start
    hid->onSetFeature(r);
    uint8_t notWrite[8] = {1, 2, 3, 4, 5, 6, 7, 0x03};
    hid->onSetFeature(notWrite);
    uint8_t badSeq[8] = {1, 2, 3, 4, 5, 6, 7, 0x8A};
    hid->onSetFeature(badSeq);
    EXPECT_FALSE(hid->busy());
    EXPECT_FALSE(hid->poll());
    // A dummy write resets a partial frame.
    uint8_t start[8] = {0, 0, 0, 0, 0, 0, 0, 0x80};
    hid->onSetFeature(start);
    uint8_t dummy[8] = {0, 0, 0, 0, 0, 0, 0, 0x8F};
    hid->onSetFeature(dummy);
    uint8_t last[8] = {0, 0, 0, 0, 0, 0, 0, 0x89};
    hid->onSetFeature(last);
    EXPECT_FALSE(hid->poll());
    EXPECT_EQ(toHex(host.readStatus()), "050700000000");
}

TEST_F(OtpFixture, HidWritesIgnoredWhileBusy) {
    HostOtp host(*hid);
    host.sendFrame(kCmdDeviceSerial, {});
    uint8_t start[8] = {9, 9, 9, 9, 9, 9, 9, 0x80};
    hid->onSetFeature(start);  // ignored: a command is queued
    ASSERT_TRUE(hid->poll());
    Bytes resp, status;
    ASSERT_TRUE(host.readFrame(resp, status));
    EXPECT_EQ(toHex(Bytes(resp.begin(), resp.begin() + 4)), "00bc614e");
}
