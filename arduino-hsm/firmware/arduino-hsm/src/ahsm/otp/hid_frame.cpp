// SPDX-License-Identifier: MIT
#include "hid_frame.h"

#include <string.h>

#include "../common/secure.h"

namespace ahsm {
namespace otp {

const size_t OtpHidTransport::kReportSize;
const size_t OtpHidTransport::kFrameSize;
const size_t OtpHidTransport::kPayloadSize;
const uint8_t OtpHidTransport::kFlagWrite;
const uint8_t OtpHidTransport::kFlagResponsePending;
const uint8_t OtpHidTransport::kFlagTimeoutWait;
const uint8_t OtpHidTransport::kDummyWrite;
const uint8_t OtpHidTransport::kResetWrite;

namespace {
const size_t kDataPerReport = 7;
const uint8_t kSeqMask = 0x1F;
const uint8_t kLastSeq = 9;  // 70-byte frame / 7 bytes per report - 1
}  // namespace

OtpHidTransport::OtpHidTransport(OtpApplication& app, TouchGate& touch)
    : app_(app), touch_(touch), state_(State::Idle), cancel_(false), frame_(), response_(), responseLen_(0),
      responseSeq_(0) {}

void OtpHidTransport::goIdle() {
    secureZero(response_, sizeof response_);
    responseLen_ = 0;
    responseSeq_ = 0;
    state_ = State::Idle;
}

void OtpHidTransport::onSetFeature(const uint8_t report[kReportSize]) {
    const uint8_t ctl = report[kReportSize - 1];
    if (ctl == kResetWrite || ctl == kDummyWrite) {
        if (state_ == State::Processing || state_ == State::WaitingTouch) {
            cancel_ = true;  // poll() returns to idle once the command stops.
            return;
        }
        secureZero(frame_, sizeof frame_);
        goIdle();
        return;
    }
    if ((ctl & kFlagWrite) == 0) return;  // Not a write report.
    if (state_ == State::Queued || state_ == State::Processing || state_ == State::WaitingTouch) {
        return;  // Busy: the host must wait for the write flag to clear.
    }
    const uint8_t seq = ctl & kSeqMask;
    if (seq > kLastSeq) return;
    if (seq == 0) {
        secureZero(frame_, sizeof frame_);
        if (state_ == State::Responding) goIdle();
        state_ = State::Receiving;
    } else if (state_ != State::Receiving) {
        return;  // Continuation without a start.
    }
    memcpy(frame_ + seq * kDataPerReport, report, kDataPerReport);
    if (seq != kLastSeq) return;

    // Frame complete: check the CRC over the payload.
    uint16_t crc = static_cast<uint16_t>(frame_[kPayloadSize + 1] | (frame_[kPayloadSize + 2] << 8));
    if (crc16(ByteView(frame_, kPayloadSize)) != crc) {
        secureZero(frame_, sizeof frame_);
        state_ = State::Idle;
        return;
    }
    cancel_ = false;
    state_ = State::Queued;
}

void OtpHidTransport::getFeature(uint8_t report[kReportSize]) {
    memset(report, 0, kReportSize);
    switch (state_) {
        case State::Responding: {
            size_t off = responseSeq_ * kDataPerReport;
            if (off < responseLen_) {
                size_t n = responseLen_ - off < kDataPerReport ? responseLen_ - off : kDataPerReport;
                memcpy(report, response_ + off, n);
                report[kReportSize - 1] = static_cast<uint8_t>(kFlagResponsePending | (responseSeq_ & kSeqMask));
                ++responseSeq_;
            } else {
                // End marker: pending flag with sequence 0.
                report[kReportSize - 1] = kFlagResponsePending;
            }
            return;
        }
        case State::Queued:
        case State::Processing:
            report[kReportSize - 1] = kFlagWrite;
            return;
        case State::WaitingTouch:
            report[kReportSize - 1] = kFlagTimeoutWait;
            return;
        case State::Idle:
        case State::Receiving:
            break;
    }
    uint8_t st[kStatusSize];
    app_.statusFromRam(st);  // ISR-safe: no storage access
    memcpy(report + 1, st, kStatusSize);
}

bool OtpHidTransport::onWaitTick() {
    if (cancel_) return false;
    state_ = State::WaitingTouch;
    return true;
}

bool OtpHidTransport::poll() {
    if (state_ != State::Queued) return false;
    state_ = State::Processing;
    const uint8_t cmd = frame_[kPayloadSize];

    uint8_t data[OtpApplication::kMaxResponse];
    ByteWriter w(data, sizeof data);
    IWaitObserver* previous = touch_.observer();
    touch_.setObserver(this);
    Status s = app_.execute(cmd, ByteView(frame_, kPayloadSize), w);
    touch_.setObserver(previous);
    secureZero(frame_, sizeof frame_);

    if (cancel_) {
        cancel_ = false;
        secureZero(data, sizeof data);
        goIdle();
        return true;
    }
    if (s == Status::Ok && OtpApplication::isDataCommand(cmd) && w.size() + 2 <= sizeof response_) {
        memcpy(response_, data, w.size());
        uint16_t crc = static_cast<uint16_t>(~crc16(w.view()));
        response_[w.size()] = static_cast<uint8_t>(crc);
        response_[w.size() + 1] = static_cast<uint8_t>(crc >> 8);
        responseLen_ = w.size() + 2;
        responseSeq_ = 0;
        state_ = State::Responding;
    } else {
        // Configuration commands: the host reads the new status. Failures
        // leave pgmSeq unchanged, which the host reports as rejected.
        goIdle();
    }
    secureZero(data, sizeof data);
    return true;
}

}  // namespace otp
}  // namespace ahsm
