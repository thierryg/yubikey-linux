// SPDX-License-Identifier: MIT
/**
 * @file ccid.h
 * @brief USB CCID (smart-card reader) message engine for one slot.
 *
 * Implements the bulk-OUT / bulk-IN message protocol of the USB "Chip/Smart
 * Card Interface Devices" specification rev 1.1, section 6, for a reader
 * with an always-present, built-in card. The "card" is the ApduDispatcher
 * and its applets (OATH, OpenPGP, PIV, OTP, Management).
 *
 * Supported commands (section 6.1):
 *  - PC_to_RDR_IccPowerOn (0x62)   -> RDR_to_PC_DataBlock with the ATR
 *  - PC_to_RDR_IccPowerOff (0x63)  -> RDR_to_PC_SlotStatus
 *  - PC_to_RDR_GetSlotStatus (0x65)-> RDR_to_PC_SlotStatus
 *  - PC_to_RDR_XfrBlock (0x6F)     -> RDR_to_PC_DataBlock (APDU level,
 *                                     short and extended APDUs)
 *  - PC_to_RDR_GetParameters (0x6C), ResetParameters (0x6D),
 *    SetParameters (0x61)          -> RDR_to_PC_Parameters (T=1)
 *  - PC_to_RDR_Escape (0x6B)       -> RDR_to_PC_Escape, "command not
 *                                     supported"
 *  - PC_to_RDR_Abort (0x72)        -> RDR_to_PC_SlotStatus
 *  - everything else               -> RDR_to_PC_SlotStatus, "command not
 *                                     supported"
 *
 * Time extensions (section 6.2.1, bmCommandStatus = 2): while an applet
 * blocks in TouchGate::require() during an XfrBlock, the slot is installed
 * as the gate's IWaitObserver and sends RDR_to_PC_DataBlock messages with
 * bStatus 0x80 and bError 0x01 (BWT multiplier) so that the host driver
 * (libccid, Windows usbccid) does not time out while the user reaches for
 * the button.
 *
 * Threading: onBulkOut() runs the command synchronously, including any
 * touch wait, and must be called from the main loop (not from an
 * interrupt). cancel() may be called from any context (e.g. the USB
 * control-request handler of the class-specific ABORT request).
 */
#pragma once

#include "../apdu/dispatcher.h"
#include "../platform/touch_gate.h"
#include "../platform/transport.h"
#include "descriptor.h"

namespace ahsm {
namespace ccid {

/** Message types (bMessageType). */
namespace msg {
static const uint8_t kSetParameters = 0x61;
static const uint8_t kIccPowerOn = 0x62;
static const uint8_t kIccPowerOff = 0x63;
static const uint8_t kGetSlotStatus = 0x65;
static const uint8_t kSecure = 0x69;
static const uint8_t kT0Apdu = 0x6A;
static const uint8_t kEscape = 0x6B;
static const uint8_t kGetParameters = 0x6C;
static const uint8_t kResetParameters = 0x6D;
static const uint8_t kIccClock = 0x6E;
static const uint8_t kXfrBlock = 0x6F;
static const uint8_t kMechanical = 0x71;
static const uint8_t kAbort = 0x72;
static const uint8_t kSetDataRateAndClock = 0x73;

static const uint8_t kDataBlock = 0x80;
static const uint8_t kSlotStatus = 0x81;
static const uint8_t kParameters = 0x82;
static const uint8_t kEscapeResponse = 0x83;
static const uint8_t kDataRateAndClock = 0x84;

/** RDR_to_PC_NotifySlotChange on the interrupt endpoint. */
static const uint8_t kNotifySlotChange = 0x50;
}  // namespace msg

/** bError values (section 6.2.6) used by this reader. */
namespace err {
static const uint8_t kCmdNotSupported = 0x00;
static const uint8_t kBadLength = 0x01;  ///< Offset of dwLength.
static const uint8_t kBadSlot = 0x05;    ///< Offset of bSlot.
static const uint8_t kBadLevelParameter = 0x08;  ///< Offset of wLevelParameter.
static const uint8_t kBadProtocolNum = 0x07;     ///< Offset of bProtocolNum.
static const uint8_t kBadParameters = 0x0A;      ///< First abProtocolData byte.
static const uint8_t kCmdAborted = 0xFF;
static const uint8_t kIccMute = 0xFE;
static const uint8_t kHwError = 0xFB;
static const uint8_t kCmdSlotBusy = 0xE0;
}  // namespace err

/** bmICCStatus (bits 0-1 of bStatus). */
enum class IccStatus : uint8_t { Active = 0, Inactive = 1, Absent = 2 };

/** bmCommandStatus (bits 6-7 of bStatus). */
enum class CommandStatus : uint8_t { Ok = 0, Failed = 1, TimeExtension = 2 };

/** Compose a bStatus byte. */
inline uint8_t makeStatus(IccStatus icc, CommandStatus cmd) {
    return static_cast<uint8_t>(static_cast<uint8_t>(icc) | (static_cast<uint8_t>(cmd) << 6));
}

/**
 * The T=1 protocol data structure of RDR_to_PC_Parameters / SetParameters
 * (CCID rev 1.1 table 6.1-14 / 6.2-2), 7 bytes.
 */
struct T1Parameters {
    uint8_t fiDi = 0x11;         ///< bmFindexDindex.
    uint8_t tcckst1 = 0x10;      ///< bmTCCKST1: LRC, direct convention.
    uint8_t guardTime = 0x00;    ///< bGuardTimeT1.
    uint8_t waiting = 0x15;      ///< bmWaitingIntegersT1 (BWI 1, CWI 5).
    uint8_t clockStop = 0x00;    ///< bClockStop.
    uint8_t ifsc = kMaxIfsd;     ///< bIFSC.
    uint8_t nad = 0x00;          ///< bNadValue.
};

/**
 * One CCID slot with a built-in card.
 *
 * Usage by the USB layer:
 * @code
 *   CcidSlot slot(dispatcher, bulkIn, touchGate);
 *   // for every packet received on the bulk OUT endpoint:
 *   slot.onBulkOut(packet, packetLen);
 *   // from the class request handler of ABORT (bRequest 0x01):
 *   slot.cancel();
 * @endcode
 */
class CcidSlot : public IWaitObserver {
public:
    /**
     * @param dispatcher the card (APDU router and applets).
     * @param bulkIn     bulk IN endpoint; send() gets whole messages.
     * @param touch      gate whose waits this slot keeps alive.
     * @param maxPacketSize wMaxPacketSize of the bulk OUT endpoint: 64 at
     *                   full speed, 512 at high speed (Portenta H7).
     */
    CcidSlot(ApduDispatcher& dispatcher, IBulkOut& bulkIn, TouchGate& touch,
             size_t maxPacketSize = kBulkPacketSize);

    /** Change the bulk OUT wMaxPacketSize (after a speed change / enumeration). */
    void setMaxPacketSize(size_t size) { maxPacket_ = size == 0 ? kBulkPacketSize : size; }
    size_t maxPacketSize() const { return maxPacket_; }

    /**
     * Feed bytes received on the bulk OUT endpoint. Messages may span
     * several packets; a message is complete once 10 + dwLength bytes have
     * arrived (dwLength is authoritative). A packet shorter than the
     * endpoint wMaxPacketSize ends a USB transfer: if it leaves the
     * current message incomplete, the message is malformed (bError
     * kBadLength). Complete messages are executed immediately.
     */
    void onBulkOut(const uint8_t* data, size_t len);

    /**
     * Abort the command in progress (host ABORT class request, USB
     * suspend, bus reset). A pending touch wait returns Cancelled.
     */
    void cancel() { cancelRequested_ = true; }

    /** USB bus reset / configuration change: drop partial messages, power off. */
    void reset();

    /**
     * Interval between two time extension messages while waiting for a
     * touch (default 500 ms). 0 sends one on every wait tick.
     */
    void setTimeExtensionInterval(uint32_t ms) { timeExtensionMs_ = ms; }

    /** @return true while the card is powered (after IccPowerOn). */
    bool powered() const { return powered_; }

    /** Number of time extension messages sent so far (diagnostics, tests). */
    uint32_t timeExtensionsSent() const { return timeExtensions_; }

    /**
     * Build the RDR_to_PC_NotifySlotChange message for the interrupt IN
     * endpoint: card present, state changed. Send it once after the USB
     * configuration is set. @return 2 (bytes written).
     */
    static size_t slotChangeNotification(uint8_t out[2]);

    /** IWaitObserver: emits time extensions, reports cancellation. */
    bool onWaitTick() override;

private:
    void execute();
    void sendHeader(uint8_t type, size_t dataLen, uint8_t status, uint8_t error, uint8_t specific);
    void sendSlotStatus(uint8_t error, bool failed);
    void sendDataBlock(const uint8_t* data, size_t len, uint8_t error, bool failed);
    void sendParameters(uint8_t error, bool failed);
    void sendFrame(size_t dataLen);
    IccStatus iccStatus() const { return powered_ ? IccStatus::Active : IccStatus::Inactive; }

    void handlePowerOn();
    void handleXfrBlock();
    void handleSetParameters();

    ApduDispatcher& dispatcher_;
    IBulkOut& out_;
    TouchGate& touch_;
    size_t maxPacket_;

    // Reassembly of the current bulk OUT message.
    uint8_t in_[kMaxMessageSize];
    size_t inLen_;
    size_t expected_;  ///< 10 + dwLength once the header is known, else 0.
    bool discarding_;  ///< dwLength too large: swallow the payload, then fail.
    size_t discardTotal_;
    size_t discardSeen_;

    // Response buffer: header + abData (the dispatcher writes in place).
    uint8_t outBuf_[kMaxMessageSize];

    bool powered_;
    T1Parameters params_;

    // State of the XfrBlock in progress (for time extensions).
    bool inXfr_;
    uint8_t xfrSeq_;
    volatile bool cancelRequested_;
    uint32_t timeExtensionMs_;
    uint32_t lastExtension_;
    bool extensionSent_;
    uint32_t timeExtensions_;
};

}  // namespace ccid
}  // namespace ahsm
