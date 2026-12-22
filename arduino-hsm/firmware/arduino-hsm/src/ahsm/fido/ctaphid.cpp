// SPDX-License-Identifier: MIT
#include "ctaphid.h"

#include "../common/secure.h"
#include "../device/identity.h"

namespace ahsm {
namespace fido {

namespace {

inline uint32_t elapsed(uint32_t now, uint32_t since) { return static_cast<uint32_t>(now - since); }

}  // namespace

// Out-of-line definitions of the class constants (ODR-used, C++14).
const uint32_t CtapHid::kTransactionTimeoutMs;
const uint32_t CtapHid::kKeepaliveIntervalMs;
const uint8_t CtapHid::kMaxLockSeconds;

CtapHid::CtapHid(IHidOut& out, IClock& clock, ICtapHidHandler& handler)
    : out_(out),
      clock_(clock),
      handler_(handler),
      source_(nullptr),
      observer_(*this),
      nextCid_(1),
      assembling_(false),
      cid_(0),
      cmd_(0),
      expected_(0),
      received_(0),
      nextSeq_(0),
      lastPacketMs_(0),
      processing_(false),
      cancelled_(false),
      suppressResponse_(false),
      keepaliveSent_(false),
      lastKeepaliveMs_(0),
      lockCid_(0),
      lockUntilMs_(0) {}

void CtapHid::reset() {
    assembling_ = false;
    lockCid_ = 0;
    nextCid_ = 1;
    secureZero(request_, sizeof request_);
    secureZero(response_, sizeof response_);
}

bool CtapHid::channelValid(uint32_t cid) const {
    // Channels are allocated sequentially from 1; 0 and broadcast are never valid.
    return cid != 0 && cid != hid::kBroadcastCid && cid < nextCid_;
}

void CtapHid::expire(uint32_t now) {
    if (assembling_ && elapsed(now, lastPacketMs_) >= kTransactionTimeoutMs) {
        uint32_t cid = cid_;
        abortAssembly();
        sendError(cid, hid::kErrMsgTimeout);
    }
    if (lockCid_ != 0 && static_cast<int32_t>(now - lockUntilMs_) >= 0) {
        lockCid_ = 0;
    }
}

void CtapHid::poll() {
    if (!processing_) expire(clock_.millis());
}

void CtapHid::onReport(const uint8_t report[kHidReportSize]) {
    if (processing_) {
        // Re-entered while a command runs (only possible if the board code
        // feeds reports from the wait loop directly): treat as busy traffic.
        handleWhileBusy(report);
        return;
    }
    uint32_t now = clock_.millis();
    expire(now);

    uint32_t cid = loadBe32(report);
    uint8_t b = report[4];
    if (cid == 0) {
        sendError(cid, hid::kErrInvalidChannel);
        return;
    }

    if ((b & 0x80) == 0) {
        // Continuation packet. Spurious ones (no transaction, other channel)
        // are ignored as required by §11.2.4.
        if (!assembling_ || cid != cid_) return;
        if (b != nextSeq_) {
            abortAssembly();
            sendError(cid, hid::kErrInvalidSeq);
            return;
        }
        size_t n = expected_ - received_;
        if (n > hid::kContPayload) n = hid::kContPayload;
        memcpy(request_ + received_, report + 5, n);
        received_ += n;
        nextSeq_ = static_cast<uint8_t>(nextSeq_ + 1);
        lastPacketMs_ = now;
        if (received_ == expected_) dispatch();
        return;
    }

    uint8_t cmd = static_cast<uint8_t>(b & 0x7F);
    size_t bcnt = loadBe16(report + 5);

    if (cmd == hid::kInit) {
        if (bcnt != 8) {
            sendError(cid, hid::kErrInvalidLen);
            return;
        }
        if (cid != hid::kBroadcastCid && !channelValid(cid)) {
            sendError(cid, hid::kErrInvalidChannel);
            return;
        }
        if (assembling_ && cid == cid_) abortAssembly();  // Resynchronisation.
        handleInit(cid, report);
        return;
    }
    if (!channelValid(cid)) {
        sendError(cid, hid::kErrInvalidChannel);
        return;
    }
    if (lockCid_ != 0 && lockCid_ != cid) {
        sendError(cid, hid::kErrChannelBusy);
        return;
    }
    if (assembling_) {
        if (cid != cid_) {
            sendError(cid, hid::kErrChannelBusy);
            return;
        }
        // A new request on the channel that is still sending the previous one.
        abortAssembly();
        if (cmd != hid::kCancel) sendError(cid, hid::kErrInvalidSeq);
        return;
    }
    if (cmd == hid::kCancel) return;  // Nothing to cancel: no response (§11.2.9.1.5).
    if (bcnt > kMaxMessageSize) {
        sendError(cid, hid::kErrInvalidLen);
        return;
    }
    assembling_ = true;
    cid_ = cid;
    cmd_ = cmd;
    expected_ = bcnt;
    received_ = bcnt < hid::kInitPayload ? bcnt : hid::kInitPayload;
    memcpy(request_, report + 7, received_);
    nextSeq_ = 0;
    lastPacketMs_ = now;
    if (received_ == expected_) dispatch();
}

void CtapHid::handleInit(uint32_t cid, const uint8_t* report) {
    uint8_t resp[17];
    memcpy(resp, report + 7, 8);  // Nonce.
    uint32_t newCid = cid;
    if (cid == hid::kBroadcastCid) {
        newCid = nextCid_++;
        if (nextCid_ == hid::kBroadcastCid) nextCid_ = 1;  // Practically unreachable.
    }
    storeBe32(resp + 8, newCid);
    resp[12] = hid::kProtocolVersion;
    resp[13] = kFirmwareMajor;
    resp[14] = kFirmwareMinor;
    resp[15] = kFirmwarePatch;
    resp[16] = static_cast<uint8_t>(hid::kCapWink | hid::kCapCbor);
    send(cid, hid::kInit, resp, sizeof resp);
}

void CtapHid::dispatch() {
    assembling_ = false;
    const uint32_t cid = cid_;
    const size_t len = expected_;
    switch (cmd_) {
        case hid::kPing:
            memmove(response_, request_, len);
            send(cid, hid::kPing, response_, len);
            return;
        case hid::kWink:
            if (len != 0) {
                sendError(cid, hid::kErrInvalidLen);
                return;
            }
            handler_.wink();
            send(cid, hid::kWink, response_, 0);
            return;
        case hid::kLock: {
            if (len != 1) {
                sendError(cid, hid::kErrInvalidLen);
                return;
            }
            uint8_t seconds = request_[0];
            if (seconds > kMaxLockSeconds) {
                sendError(cid, hid::kErrInvalidPar);
                return;
            }
            if (seconds == 0) {
                lockCid_ = 0;
            } else {
                lockCid_ = cid;
                lockUntilMs_ = clock_.millis() + seconds * 1000u;
            }
            send(cid, hid::kLock, response_, 0);
            return;
        }
        case hid::kMsg:
        case hid::kCbor: {
            if (len == 0) {
                sendError(cid, hid::kErrInvalidLen);
                return;
            }
            processing_ = true;
            cancelled_ = false;
            suppressResponse_ = false;
            keepaliveSent_ = false;
            ByteView req(request_, len);
            size_t n = cmd_ == hid::kMsg ? handler_.handleMsg(req, response_, sizeof response_, observer_)
                                         : handler_.handleCbor(req, response_, sizeof response_, observer_);
            processing_ = false;
            secureZero(request_, len);  // May hold encrypted PINs, salts, tokens.
            if (!suppressResponse_) {
                if (n == 0) {
                    sendError(cid, hid::kErrOther);
                } else {
                    send(cid, cmd_, response_, n);
                }
            }
            secureZero(response_, n < sizeof response_ ? n : sizeof response_);
            return;
        }
        default:
            sendError(cid, hid::kErrInvalidCmd);
            return;
    }
}

bool CtapHid::waitTick() {
    uint32_t now = clock_.millis();
    if (!keepaliveSent_ || elapsed(now, lastKeepaliveMs_) >= kKeepaliveIntervalMs) {
        sendKeepalive(hid::kStatusUpNeeded);
        keepaliveSent_ = true;
        lastKeepaliveMs_ = now;
    }
    if (source_ != nullptr) {
        uint8_t report[kHidReportSize];
        while (!cancelled_ && source_->pollReport(report)) {
            handleWhileBusy(report);
        }
    }
    return !cancelled_;
}

void CtapHid::handleWhileBusy(const uint8_t* report) {
    uint32_t cid = loadBe32(report);
    uint8_t b = report[4];
    if ((b & 0x80) == 0) return;  // Continuations cannot start anything now.
    uint8_t cmd = static_cast<uint8_t>(b & 0x7F);
    if (cid == cid_) {
        if (cmd == hid::kCancel) {
            cancelled_ = true;
        } else if (cmd == hid::kInit && loadBe16(report + 5) == 8) {
            // Resynchronisation of the active channel aborts the command and
            // its response is dropped.
            cancelled_ = true;
            suppressResponse_ = true;
            handleInit(cid, report);
        } else {
            sendError(cid, hid::kErrChannelBusy);
        }
        return;
    }
    if (cmd == hid::kInit && loadBe16(report + 5) == 8 && (cid == hid::kBroadcastCid || channelValid(cid))) {
        handleInit(cid, report);
        return;
    }
    if (cmd == hid::kCancel) return;
    sendError(cid, channelValid(cid) ? hid::kErrChannelBusy : hid::kErrInvalidChannel);
}

void CtapHid::sendError(uint32_t cid, uint8_t code) { send(cid, hid::kError, &code, 1); }

void CtapHid::sendKeepalive(uint8_t status) { send(cid_, hid::kKeepalive, &status, 1); }

void CtapHid::send(uint32_t cid, uint8_t cmd, const uint8_t* data, size_t len) {
    uint8_t pkt[kHidReportSize];
    memset(pkt, 0, sizeof pkt);
    storeBe32(pkt, cid);
    pkt[4] = static_cast<uint8_t>(0x80 | cmd);
    storeBe16(pkt + 5, static_cast<uint16_t>(len));
    size_t n = len < hid::kInitPayload ? len : hid::kInitPayload;
    if (n) memcpy(pkt + 7, data, n);
    if (!out_.sendReport(pkt)) return;
    size_t off = n;
    uint8_t seq = 0;
    while (off < len) {
        memset(pkt + 4, 0, sizeof pkt - 4);
        pkt[4] = seq++;
        n = len - off < hid::kContPayload ? len - off : hid::kContPayload;
        memcpy(pkt + 5, data + off, n);
        off += n;
        if (!out_.sendReport(pkt)) return;
    }
    secureZero(pkt, sizeof pkt);
}

}  // namespace fido
}  // namespace ahsm
