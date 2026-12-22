// SPDX-License-Identifier: MIT
/**
 * @file ctaphid.h
 * @brief CTAPHID framing layer (CTAP 2.1 §11.2, USB HID transport).
 *
 * CtapHid turns 64-byte HID output reports into complete CTAPHID messages,
 * dispatches them, and fragments the responses into input reports:
 *
 *  - Packets: initialization (CID | CMD|0x80 | BCNT | 57 data bytes) and
 *    continuation (CID | SEQ 0..127 | 59 data bytes); maximum message
 *    57 + 128 * 59 = 7609 bytes (kMaxMessageSize).
 *  - Commands: INIT (channel allocation and resynchronisation), PING, MSG
 *    (U2F raw messages), CBOR (CTAP2), CANCEL, WINK, LOCK; responses
 *    KEEPALIVE and ERROR. Capabilities: WINK | CBOR (NMSG not set: MSG is
 *    supported).
 *  - Errors: INVALID_CMD, INVALID_PAR, INVALID_LEN, INVALID_SEQ,
 *    MSG_TIMEOUT (3 s without a continuation packet), CHANNEL_BUSY,
 *    INVALID_CHANNEL.
 *
 * Single-threaded design (the firmware has no RTOS threads for USB):
 *
 *   The USB driver never calls into CtapHid from its interrupt handler. It
 *   pushes every OUT report into a ring buffer and the main loop does:
 *
 *   @code
 *     uint8_t r[64];
 *     while (usbFifo.pollReport(r)) hid.onReport(r);
 *     hid.poll();   // transaction and lock timeouts
 *   @endcode
 *
 *   While a command is executed, the handler may block in
 *   TouchGate::require() for up to 30 s. CtapHid passes the handler an
 *   IWaitObserver, which the handler installs on its TouchGate. Every tick
 *   of the touch wait (the button driver calls it at least every 50 ms),
 *   the observer (1) emits a KEEPALIVE (STATUS_UPNEEDED) every 100 ms on the
 *   active channel and (2) drains the same ring buffer through the
 *   IHidReportSource registered with setReportSource(). Drained reports
 *   are handled in "busy" mode: CTAPHID_CANCEL (or INIT) on the active
 *   channel aborts the wait (onWaitTick() returns false, the applet gets
 *   Status::Cancelled and answers CTAP2_ERR_KEEPALIVE_CANCEL), INIT on
 *   another channel is answered normally, any other request on another
 *   channel gets ERR_CHANNEL_BUSY.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "../common/bytes.h"
#include "../platform/platform.h"
#include "../platform/transport.h"
#include "ctap_defs.h"

namespace ahsm {
namespace fido {

/** CTAPHID command codes (without the 0x80 init-packet bit). */
namespace hid {
static const uint8_t kPing = 0x01;
static const uint8_t kMsg = 0x03;
static const uint8_t kLock = 0x04;
static const uint8_t kInit = 0x06;
static const uint8_t kWink = 0x08;
static const uint8_t kCbor = 0x10;
static const uint8_t kCancel = 0x11;
static const uint8_t kKeepalive = 0x3B;
static const uint8_t kError = 0x3F;

static const uint8_t kErrInvalidCmd = 0x01;
static const uint8_t kErrInvalidPar = 0x02;
static const uint8_t kErrInvalidLen = 0x03;
static const uint8_t kErrInvalidSeq = 0x04;
static const uint8_t kErrMsgTimeout = 0x05;
static const uint8_t kErrChannelBusy = 0x06;
static const uint8_t kErrLockRequired = 0x0A;
static const uint8_t kErrInvalidChannel = 0x0B;
static const uint8_t kErrOther = 0x7F;

static const uint8_t kCapWink = 0x01;
static const uint8_t kCapCbor = 0x04;
static const uint8_t kCapNmsg = 0x08;

static const uint8_t kStatusProcessing = 1;
static const uint8_t kStatusUpNeeded = 2;

static const uint32_t kBroadcastCid = 0xFFFFFFFFu;
static const uint8_t kProtocolVersion = 2;
static const size_t kInitPayload = kHidReportSize - 7;  ///< 57
static const size_t kContPayload = kHidReportSize - 5;  ///< 59
}  // namespace hid

/** Pulls queued OUT reports (implemented by the USB driver's ring buffer). */
class IHidReportSource {
public:
    virtual ~IHidReportSource() = default;
    /** Copy the oldest queued report into @p report. @return false when empty. */
    virtual bool pollReport(uint8_t report[kHidReportSize]) = 0;
};

/** Executes complete CTAPHID messages (implemented by FidoAuthenticator). */
class ICtapHidHandler {
public:
    virtual ~ICtapHidHandler() = default;
    /**
     * CTAPHID_MSG: one U2F raw message (an ISO 7816-4 APDU).
     * @return length of the response APDU (data || SW1 SW2) written to @p out.
     */
    virtual size_t handleMsg(ByteView apdu, uint8_t* out, size_t cap, IWaitObserver& observer) = 0;
    /**
     * CTAPHID_CBOR: command byte || CBOR parameters.
     * @return length of status byte || CBOR response written to @p out (>= 1).
     */
    virtual size_t handleCbor(ByteView request, uint8_t* out, size_t cap, IWaitObserver& observer) = 0;
    /** CTAPHID_WINK: show the identification pattern. */
    virtual void wink() = 0;
};

/** CTAPHID state machine; see the file comment for the threading model. */
class CtapHid {
public:
    /** Time allowed between two packets of one message. */
    static const uint32_t kTransactionTimeoutMs = 3000;
    /** Keep-alive period while the authenticator waits for the user. */
    static const uint32_t kKeepaliveIntervalMs = 100;
    /** Longest CTAPHID_LOCK (seconds). */
    static const uint8_t kMaxLockSeconds = 10;

    CtapHid(IHidOut& out, IClock& clock, ICtapHidHandler& handler);

    /** Queue drained while a command waits for the user (may be null). */
    void setReportSource(IHidReportSource* source) { source_ = source; }

    /** Process one 64-byte OUT report. */
    void onReport(const uint8_t report[kHidReportSize]);

    /** Expire stalled transactions and locks; call from the main loop. */
    void poll();

    /** Forget every channel and transaction (USB reset / reconfiguration). */
    void reset();

    /** True while a multi-packet request is being reassembled. */
    bool assembling() const { return assembling_; }
    /** True while the handler executes a command. */
    bool processing() const { return processing_; }

private:
    class Observer : public IWaitObserver {
    public:
        explicit Observer(CtapHid& hid) : hid_(hid) {}
        bool onWaitTick() override { return hid_.waitTick(); }

    private:
        CtapHid& hid_;
    };

    bool channelValid(uint32_t cid) const;
    void handleInit(uint32_t cid, const uint8_t* report);
    void handleWhileBusy(const uint8_t* report);
    void dispatch();
    bool waitTick();
    void abortAssembly() { assembling_ = false; }
    void expire(uint32_t now);
    void sendError(uint32_t cid, uint8_t code);
    void sendKeepalive(uint8_t status);
    /** Fragment and send a whole response message. */
    void send(uint32_t cid, uint8_t cmd, const uint8_t* data, size_t len);

    IHidOut& out_;
    IClock& clock_;
    ICtapHidHandler& handler_;
    IHidReportSource* source_;
    Observer observer_;

    uint32_t nextCid_;

    // Request reassembly.
    bool assembling_;
    uint32_t cid_;
    uint8_t cmd_;
    size_t expected_;
    size_t received_;
    uint8_t nextSeq_;
    uint32_t lastPacketMs_;

    // Command execution.
    bool processing_;
    bool cancelled_;
    bool suppressResponse_;
    bool keepaliveSent_;
    uint32_t lastKeepaliveMs_;

    // CTAPHID_LOCK.
    uint32_t lockCid_;
    uint32_t lockUntilMs_;

    uint8_t request_[kMaxMessageSize];
    uint8_t response_[kMaxMessageSize];
};

}  // namespace fido
}  // namespace ahsm
