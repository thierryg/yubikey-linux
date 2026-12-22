// SPDX-License-Identifier: MIT
/**
 * @file hid_frame.h
 * @brief OTP configuration protocol over HID feature reports.
 *
 * The keyboard HID interface carries, besides key presses, the YubiKey
 * configuration protocol in 8-byte feature reports (yubikit core/otp.py,
 * ykcore). ykman (OTP interface), ykpersonalize, ykchalresp and KeePassXC
 * use it.
 *
 * Host to device (SET_REPORT, feature): a 70-byte frame
 *
 *     payload(64) | slot(1) | crc16(payload)(2, LE) | filler(3)
 *
 * cut into ten reports of 7 data bytes; byte 7 is 0x80 | seq (seq 0..9).
 * All-zero reports other than the first and last are skipped by the host.
 * Byte 7 = 0x8F (dummy write) or 0xFF (reset) abort the current exchange.
 *
 * Device to host (GET_REPORT, feature):
 *  - idle: 00 | version(3) | pgmSeq | touchLevel(2, LE) | 00
 *    (the host reads report[1:7] as the status bytes);
 *  - busy: byte 7 = 0x80 (processing) or 0x20 (waiting for a touch);
 *  - response: successive reads return 7 bytes of response with byte 7 =
 *    0x40 | seq; one more read with byte 7 = 0x40 (seq 0) marks the end.
 *    The host then writes the reset report and the device goes idle.
 *    Responses carry the complemented CRC-16 (LE) after the data.
 *
 * Threading: onSetFeature() and getFeature() only copy bytes and change
 * the state flag (no storage access, no blocking) and may run in the USB
 * interrupt context; poll() executes the queued command (storage writes,
 * touch wait) and must run in the main loop. OtpApplication::begin() must
 * have run before the USB interface is enabled.
 */
#pragma once

#include "../platform/touch_gate.h"
#include "otp_application.h"

namespace ahsm {
namespace otp {

class OtpHidTransport : public IWaitObserver {
public:
    static const size_t kReportSize = 8;
    static const size_t kFrameSize = 70;
    static const size_t kPayloadSize = 64;

    /** Status byte (report byte 7) flags. */
    static const uint8_t kFlagWrite = 0x80;
    static const uint8_t kFlagResponsePending = 0x40;
    static const uint8_t kFlagTimeoutWait = 0x20;
    static const uint8_t kDummyWrite = 0x8F;
    static const uint8_t kResetWrite = 0xFF;

    OtpHidTransport(OtpApplication& app, TouchGate& touch);

    /** Host SET_REPORT (feature, 8 bytes). */
    void onSetFeature(const uint8_t report[kReportSize]);

    /** Host GET_REPORT (feature, 8 bytes). May advance the response. */
    void getFeature(uint8_t report[kReportSize]);

    /**
     * Run a command received through onSetFeature(), if any.
     * @return true when a command was executed.
     */
    bool poll();

    /** True while a command is queued, running or being read back. */
    bool busy() const { return state_ != State::Idle && state_ != State::Receiving; }

    /** IWaitObserver: flags the wait for touch, reports a host reset. */
    bool onWaitTick() override;

private:
    enum class State : uint8_t { Idle, Receiving, Queued, Processing, WaitingTouch, Responding };

    void goIdle();

    OtpApplication& app_;
    TouchGate& touch_;
    volatile State state_;
    volatile bool cancel_;
    uint8_t frame_[kFrameSize];
    uint8_t response_[OtpApplication::kMaxResponse + 2 + 7];
    size_t responseLen_;
    size_t responseSeq_;
};

}  // namespace otp
}  // namespace ahsm
