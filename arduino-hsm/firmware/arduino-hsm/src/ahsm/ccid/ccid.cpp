// SPDX-License-Identifier: MIT
#include "ccid.h"

#include <string.h>

#include "../common/secure.h"

namespace ahsm {
namespace ccid {

const uint8_t kAtr[kAtrSize] = {0x3B, 0x8D, 0x81, 0x31, 0xFE, 0x15, 0x80, 0x73, 0xC0, 0x21,
                                0xC0, 0x57, 'A',  'r',  'd',  'u',  'H',  'S',  'M',  0x27};

uint8_t atrChecksum(const uint8_t* atr, size_t len) {
    uint8_t x = 0;
    for (size_t i = 1; i + 1 < len; ++i) x = static_cast<uint8_t>(x ^ atr[i]);
    return x;
}

namespace {
inline uint32_t loadLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) | (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}
inline void storeLe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
    p[3] = static_cast<uint8_t>(v >> 24);
}
}  // namespace

CcidSlot::CcidSlot(ApduDispatcher& dispatcher, IBulkOut& bulkIn, TouchGate& touch, size_t maxPacketSize)
    : dispatcher_(dispatcher), out_(bulkIn), touch_(touch),
      maxPacket_(maxPacketSize == 0 ? kBulkPacketSize : maxPacketSize), inLen_(0), expected_(0), discarding_(false),
      discardTotal_(0), discardSeen_(0), powered_(false), params_(), inXfr_(false), xfrSeq_(0),
      cancelRequested_(false), timeExtensionMs_(500), lastExtension_(0), extensionSent_(false),
      timeExtensions_(0) {}

size_t CcidSlot::slotChangeNotification(uint8_t out[2]) {
    out[0] = msg::kNotifySlotChange;
    out[1] = 0x03;  // Slot 0: card present (bit 0), state changed (bit 1).
    return 2;
}

void CcidSlot::reset() {
    inLen_ = 0;
    expected_ = 0;
    discarding_ = false;
    secureZero(in_, sizeof in_);
    if (powered_) dispatcher_.reset();
    powered_ = false;
    params_ = T1Parameters();
}

void CcidSlot::onBulkOut(const uint8_t* data, size_t len) {
    if (data == nullptr || len == 0) {
        return;  // Zero-length packet: terminates a message we already completed.
    }
    const bool shortPacket = len < maxPacket_;

    if (discarding_) {
        discardSeen_ += len;
        if (discardSeen_ >= discardTotal_ || shortPacket) {
            discarding_ = false;
            sendSlotStatus(err::kBadLength, true);
            inLen_ = 0;
        }
        return;
    }

    // Copy what fits; the header tells how much we expect.
    size_t offset = 0;
    while (offset < len) {
        size_t want = expected_ != 0 ? expected_ - inLen_ : kHeaderSize - inLen_;
        size_t take = len - offset < want ? len - offset : want;
        memcpy(in_ + inLen_, data + offset, take);
        inLen_ += take;
        offset += take;
        if (expected_ == 0 && inLen_ == kHeaderSize) {
            uint32_t dwLength = loadLe32(in_ + 1);
            if (dwLength > kMaxDataSize) {
                // Too long for us: swallow the payload, then answer an error
                // naming dwLength (section 6.2.6).
                discarding_ = true;
                discardTotal_ = dwLength;
                discardSeen_ = len - offset;
                if (discardSeen_ >= discardTotal_ || shortPacket) {
                    discarding_ = false;
                    sendSlotStatus(err::kBadLength, true);
                    inLen_ = 0;
                }
                return;
            }
            expected_ = kHeaderSize + dwLength;
        }
        if (expected_ != 0 && inLen_ == expected_) {
            execute();
            secureZero(in_, inLen_);
            inLen_ = 0;
            expected_ = 0;
            return;  // Trailing bytes after a complete message are ignored.
        }
    }
    if (shortPacket) {
        // The transfer ended before the message was complete.
        if (inLen_ >= kHeaderSize) {
            sendSlotStatus(err::kBadLength, true);
        }
        secureZero(in_, inLen_);
        inLen_ = 0;
        expected_ = 0;
    }
}

void CcidSlot::sendFrame(size_t dataLen) { out_.send(outBuf_, kHeaderSize + dataLen); }

void CcidSlot::sendHeader(uint8_t type, size_t dataLen, uint8_t status, uint8_t error, uint8_t specific) {
    outBuf_[0] = type;
    storeLe32(outBuf_ + 1, static_cast<uint32_t>(dataLen));
    outBuf_[5] = in_[5];  // bSlot echoed
    outBuf_[6] = in_[6];  // bSeq echoed
    outBuf_[7] = status;
    outBuf_[8] = error;
    outBuf_[9] = specific;
}

void CcidSlot::sendSlotStatus(uint8_t error, bool failed) {
    IccStatus icc = iccStatus();
    if (failed && error == err::kBadSlot) icc = IccStatus::Absent;
    sendHeader(msg::kSlotStatus, 0, makeStatus(icc, failed ? CommandStatus::Failed : CommandStatus::Ok),
               failed ? error : 0, 0x00 /* bClockStatus: running */);
    sendFrame(0);
}

void CcidSlot::sendDataBlock(const uint8_t* data, size_t len, uint8_t error, bool failed) {
    if (data != nullptr && len != 0 && data != outBuf_ + kHeaderSize) {
        memmove(outBuf_ + kHeaderSize, data, len);
    }
    sendHeader(msg::kDataBlock, len, makeStatus(iccStatus(), failed ? CommandStatus::Failed : CommandStatus::Ok),
               failed ? error : 0, 0x00 /* bChainParameter */);
    sendFrame(len);
}

void CcidSlot::sendParameters(uint8_t error, bool failed) {
    uint8_t* d = outBuf_ + kHeaderSize;
    d[0] = params_.fiDi;
    d[1] = params_.tcckst1;
    d[2] = params_.guardTime;
    d[3] = params_.waiting;
    d[4] = params_.clockStop;
    d[5] = params_.ifsc;
    d[6] = params_.nad;
    sendHeader(msg::kParameters, 7, makeStatus(iccStatus(), failed ? CommandStatus::Failed : CommandStatus::Ok),
               failed ? error : 0, 0x01 /* bProtocolNum: T=1 */);
    sendFrame(7);
}

void CcidSlot::handlePowerOn() {
    // A power on of an active card is a warm reset.
    dispatcher_.reset();
    powered_ = true;
    params_ = T1Parameters();
    sendDataBlock(kAtr, kAtrSize, 0, false);
}

void CcidSlot::handleXfrBlock() {
    if (!powered_) {
        sendDataBlock(nullptr, 0, err::kIccMute, true);
        return;
    }
    uint16_t level = static_cast<uint16_t>(in_[8] | (in_[9] << 8));
    if (level != 0) {
        // APDU chaining across messages is never needed: every APDU and
        // response fits in dwMaxCCIDMessageLength.
        sendDataBlock(nullptr, 0, err::kBadLevelParameter, true);
        return;
    }
    size_t cmdLen = expected_ - kHeaderSize;

    cancelRequested_ = false;
    inXfr_ = true;
    xfrSeq_ = in_[6];
    extensionSent_ = false;
    IWaitObserver* previous = touch_.observer();
    touch_.setObserver(this);
    size_t n = dispatcher_.transmit(ByteView(in_ + kHeaderSize, cmdLen), outBuf_ + kHeaderSize, kMaxDataSize);
    touch_.setObserver(previous);
    inXfr_ = false;

    if (cancelRequested_) {
        cancelRequested_ = false;
        secureZero(outBuf_ + kHeaderSize, n);
        sendDataBlock(nullptr, 0, err::kCmdAborted, true);
        return;
    }
    sendDataBlock(outBuf_ + kHeaderSize, n, 0, false);
    secureZero(outBuf_ + kHeaderSize, n);
}

void CcidSlot::handleSetParameters() {
    uint8_t protocol = in_[7];
    size_t len = expected_ - kHeaderSize;
    if (protocol != 0x01) {
        sendParameters(err::kBadProtocolNum, true);
        return;
    }
    if (len != 7) {
        sendParameters(err::kBadLength, true);
        return;
    }
    const uint8_t* d = in_ + kHeaderSize;
    // Only direct convention with LRC is meaningful for a virtual T=1 card;
    // the reader works at APDU level so the timing values are informative.
    if ((d[1] & 0xFE) != 0x10) {
        sendParameters(static_cast<uint8_t>(err::kBadParameters + 1), true);
        return;
    }
    params_.fiDi = d[0];
    params_.tcckst1 = d[1];
    params_.guardTime = d[2];
    params_.waiting = d[3];
    params_.clockStop = d[4];
    params_.ifsc = d[5];
    params_.nad = d[6];
    sendParameters(0, false);
}

void CcidSlot::execute() {
    const uint8_t type = in_[0];
    const uint8_t slot = in_[5];
    if (slot != 0) {
        // Section 6.2.6: unknown slot -> bError = offset of bSlot.
        switch (type) {
            case msg::kIccPowerOn:
            case msg::kXfrBlock:
                sendHeader(msg::kDataBlock, 0, makeStatus(IccStatus::Absent, CommandStatus::Failed), err::kBadSlot, 0);
                sendFrame(0);
                return;
            case msg::kGetParameters:
            case msg::kResetParameters:
            case msg::kSetParameters:
                sendHeader(msg::kParameters, 0, makeStatus(IccStatus::Absent, CommandStatus::Failed), err::kBadSlot,
                           0);
                sendFrame(0);
                return;
            case msg::kEscape:
                sendHeader(msg::kEscapeResponse, 0, makeStatus(IccStatus::Absent, CommandStatus::Failed),
                           err::kBadSlot, 0);
                sendFrame(0);
                return;
            default:
                sendSlotStatus(err::kBadSlot, true);
                return;
        }
    }

    switch (type) {
        case msg::kIccPowerOn:
            handlePowerOn();
            return;
        case msg::kIccPowerOff:
            if (powered_) dispatcher_.reset();
            powered_ = false;
            sendSlotStatus(0, false);
            return;
        case msg::kGetSlotStatus:
            sendSlotStatus(0, false);
            return;
        case msg::kXfrBlock:
            handleXfrBlock();
            return;
        case msg::kGetParameters:
            sendParameters(0, false);
            return;
        case msg::kResetParameters:
            params_ = T1Parameters();
            sendParameters(0, false);
            return;
        case msg::kSetParameters:
            handleSetParameters();
            return;
        case msg::kEscape:
            sendHeader(msg::kEscapeResponse, 0, makeStatus(iccStatus(), CommandStatus::Failed), err::kCmdNotSupported,
                       0);
            sendFrame(0);
            return;
        case msg::kAbort:
            cancelRequested_ = false;
            sendSlotStatus(0, false);
            return;
        case msg::kIccClock:
        case msg::kT0Apdu:
        case msg::kSecure:
        case msg::kMechanical:
        case msg::kSetDataRateAndClock:
        default:
            sendSlotStatus(err::kCmdNotSupported, true);
            return;
    }
}

bool CcidSlot::onWaitTick() {
    if (cancelRequested_) {
        return false;
    }
    if (!inXfr_) {
        return true;
    }
    uint32_t now = touch_.clock().millis();
    if (extensionSent_ && timeExtensionMs_ != 0 && static_cast<uint32_t>(now - lastExtension_) < timeExtensionMs_) {
        return true;
    }
    uint8_t m[kHeaderSize];
    m[0] = msg::kDataBlock;
    storeLe32(m + 1, 0);
    m[5] = 0;
    m[6] = xfrSeq_;
    m[7] = makeStatus(IccStatus::Active, CommandStatus::TimeExtension);
    m[8] = 0x01;  // BWT multiplier.
    m[9] = 0x00;
    extensionSent_ = true;
    lastExtension_ = now;
    ++timeExtensions_;
    out_.send(m, sizeof m);  // A lost keep-alive is not fatal.
    return true;
}

}  // namespace ccid
}  // namespace ahsm
