// SPDX-License-Identifier: MIT
/**
 * @file usb_device.h
 * @brief Composite USB function of arduino-hsm on the Arduino mbed core:
 *        FIDO HID + keyboard HID (OTP) + CCID, as one PluggableUSBModule.
 *
 * Interfaces (numbered from the module's first interface, n):
 *  - n+0 FIDO HID: usage page 0xF1D0, usage 0x01; 64-byte reports on an
 *        interrupt IN and an interrupt OUT endpoint (CTAPHID, FIDO CTAP 2.1
 *        section 11.2.4).
 *  - n+1 Keyboard HID: boot keyboard (subclass 1, protocol 1), 8-byte input
 *        reports on interrupt IN; 8-byte feature reports on the control pipe
 *        carry the OTP configuration protocol (ahsm/otp/hid_frame.h).
 *  - n+2 CCID: class 0x0B, bulk OUT + bulk IN, plus an interrupt IN for
 *        RDR_to_PC_NotifySlotChange only when AHSM_USB_NO_CDC is defined.
 *        Class descriptor: ahsm/ccid/descriptor.h (kCcidClassDescriptor).
 *
 * Endpoint budget (STM32H747 OTG_HS as configured by the core's USBPhyHw:
 * TX FIFOs exist for EP0..EP5 only, so at most 5 IN endpoints besides
 * EP0; see docs/porting/portenta-h7.md "Endpoint budget"):
 *
 *   | build              | IN endpoints                                  | OUT |
 *   |--------------------|-----------------------------------------------|-----|
 *   | default (with CDC) | CDC int, CDC bulk, FIDO, KBD, CCID bulk = 5   | 3   |
 *   | AHSM_USB_NO_CDC    | FIDO, KBD, CCID bulk, CCID int = 4            | 2   |
 *
 * Identity: idVendor/idProduct, the product string (BOARD_NAME) and the
 * manufacturer string ("Arduino") come from the core and the board
 * variant, not from this module. ahsm/device/identity.h values are applied
 * through the custom variant described in docs/porting/portenta-h7.md.
 *
 * Threading: every callback_* and *Isr method runs in USB interrupt
 * context. Inbound data is queued and drained from the main loop:
 *  - FIDO: pollReport() (ahsm::fido::IHidReportSource, register it with
 *    CtapHid::setReportSource()).
 *  - CCID: pollCcid() feeds the bulk OUT packets to the registered
 *    ahsm::ccid::CcidSlot (which may block for a touch).
 *  - OTP feature reports go straight to OtpHidTransport::onSetFeature /
 *    getFeature (documented as ISR-safe); OtpHidTransport::poll() runs in
 *    the main loop.
 * Outbound calls (sendReport, send, typeKeys) are made from the main loop
 * and block for a bounded time while the endpoint is busy.
 *
 * The object must be a global: its constructor plugs it into
 * PluggableUSBD() before main() calls PluggableUSBD().begin().
 */
#pragma once

#if defined(ARDUINO_PORTENTA_H7_M7)

#include "USB/PluggableUSBDevice.h"
#include <stddef.h>
#include <stdint.h>

#include "../ahsm/fido/ctaphid.h"
#include "../ahsm/platform/transport.h"

namespace ahsm {
namespace ccid {
class CcidSlot;
}
namespace otp {
class OtpHidTransport;
}
}  // namespace ahsm

namespace portenta {

class UsbDevice : public arduino::internal::PluggableUSBModule,
                  public ahsm::IHidOut,
                  public ahsm::IBulkOut,
                  public ahsm::IKeyboardOut,
                  public ahsm::fido::IHidReportSource {
public:
#if defined(MBED_CONF_TARGET_USB_SPEED) && (MBED_CONF_TARGET_USB_SPEED == USE_USB_OTG_HS)
    static const uint32_t kBulkPacketSize = 512;  ///< High-speed bulk wMaxPacketSize.
    static const uint8_t kHidInterval = 4;        ///< 2^(4-1) microframes = 1 ms.
    static const uint8_t kCcidIntInterval = 8;    ///< 2^(8-1) microframes = 16 ms.
#else
    static const uint32_t kBulkPacketSize = 64;
    static const uint8_t kHidInterval = 1;        ///< 1 frame = 1 ms.
    static const uint8_t kCcidIntInterval = 16;   ///< 16 frames = 16 ms.
#endif
#if defined(AHSM_USB_NO_CDC)
    static const bool kCcidInterrupt = true;
#else
    static const bool kCcidInterrupt = false;  ///< No TX FIFO left while the CDC port exists.
#endif
    static const size_t kKeyboardReportSize = 8;
    static const size_t kFeatureReportSize = 8;
    static const size_t kFidoRxDepth = 16;      ///< Queued FIDO OUT reports (1 KiB).
    static const size_t kFidoTxDepth = 4;
    static const size_t kCcidRxDepth = 4;       ///< Queued CCID OUT packets.
    static const size_t kMaxKeys = 160;         ///< Keys queued by typeKeys().
    static const uint32_t kTxTimeoutMs = 1000;  ///< Bound of a blocked IN transfer.

    UsbDevice();

    /** CCID slot fed by pollCcid() and cancelled on ABORT/reset (ISR). */
    void setCcidSlot(ahsm::ccid::CcidSlot* slot) { ccidSlot_ = slot; }

    /** OTP configuration transport behind the keyboard feature reports. */
    void setOtpTransport(ahsm::otp::OtpHidTransport* otp) { otp_ = otp; }

    /** @return true while the host has the device configured. */
    bool configured() const { return configured_; }

    // --- main-loop side ------------------------------------------------------
    /** ahsm::fido::IHidReportSource: next FIDO OUT report, if any. */
    bool pollReport(uint8_t report[ahsm::kHidReportSize]) override;

    /** Next CCID bulk OUT packet (raw, packet boundaries kept). */
    bool pollCcidPacket(uint8_t* out, size_t cap, size_t& len);

    /**
     * Drive the CCID slot: apply a pending reset, send the slot-change
     * notification after configuration, feed queued packets to
     * CcidSlot::onBulkOut(). Call every main-loop iteration.
     */
    void pollCcid();

    /** ahsm::IHidOut: queue one FIDO IN report. */
    bool sendReport(const uint8_t report[ahsm::kHidReportSize]) override;

    /** ahsm::IBulkOut: send one CCID message, split in packets (+ ZLP). */
    bool send(const uint8_t* data, size_t len) override;

    /** ahsm::IKeyboardOut: queue key presses; each is followed by a release. */
    bool typeKeys(const uint8_t* modifiers, const uint8_t* usages, size_t count) override;

    /** @return true while typed keys are still being sent. */
    bool typing() const { return keyHead_ != keyTail_ || kbdBusy_; }

    /** Length of the full configuration descriptor this module returns. */
    static size_t configDescriptorLength();

protected:
    // --- PluggableUSBModule (interrupt context) --------------------------------
    const uint8_t* configuration_desc(uint8_t index) override;
    void callback_state_change(USBDevice::DeviceState newState) override;
    uint32_t callback_request(const USBDevice::setup_packet_t* setup, USBDevice::RequestResult* result,
                              uint8_t** data) override;
    bool callback_request_xfer_done(const USBDevice::setup_packet_t* setup, bool aborted) override;
    bool callback_set_configuration(uint8_t configuration) override;
    void callback_set_interface(uint16_t interface, uint8_t alternate) override;
    void init(EndpointResolver& resolver) override;
    const uint8_t* string_iinterface_desc() override;
    uint8_t getProductVersion() override;
    void callback_reset() override;

private:
    bool ownsInterface(uint16_t wIndex) const;
    void dropState();
    void fidoOutIsr();
    void fidoInIsr();
    void kbdInIsr();
    void ccidOutIsr();
    void ccidInIsr();
    void ccidIntIsr();
    void kbdSendNextLocked();
    bool waitIdle(volatile bool& busy, usb_ep_t ep);

    // Endpoints chosen by the resolver in init().
    usb_ep_t epFidoIn_, epFidoOut_, epKbdIn_, epCcidIn_, epCcidOut_, epCcidInt_;
    bool endpointsValid_;
    volatile bool configured_;

    ahsm::ccid::CcidSlot* ccidSlot_;
    ahsm::otp::OtpHidTransport* otp_;

    // FIDO OUT: ring of reports filled in ISR, drained by pollReport().
    uint8_t fidoRx_[kFidoRxDepth][ahsm::kHidReportSize];
    volatile size_t fidoRxHead_, fidoRxTail_;
    uint8_t fidoRxBuf_[ahsm::kHidReportSize];
    volatile bool fidoRxPaused_;
    // FIDO IN.
    uint8_t fidoTx_[kFidoTxDepth][ahsm::kHidReportSize];
    volatile size_t fidoTxHead_, fidoTxTail_;
    volatile bool fidoTxBusy_;

    // Keyboard IN: (modifier, usage) queue, sent press/release by ISR.
    uint8_t keyMod_[kMaxKeys];
    uint8_t keyUsage_[kMaxKeys];
    volatile size_t keyHead_, keyTail_;
    volatile bool kbdBusy_;
    volatile bool kbdReleasePending_;
    uint8_t kbdReport_[kKeyboardReportSize];
    uint8_t kbdIdle_;
    uint8_t kbdProtocol_;
    uint8_t fidoIdle_;
    uint8_t featureRx_[kFeatureReportSize];
    uint8_t featureTx_[kFeatureReportSize];
    uint8_t ctrlScratch_[kFeatureReportSize];
    uint8_t hidDesc_[9];

    // CCID OUT.
    uint8_t ccidRx_[kCcidRxDepth][kBulkPacketSize];
    uint32_t ccidRxLen_[kCcidRxDepth];
    volatile size_t ccidRxHead_, ccidRxTail_;
    uint8_t ccidRxBuf_[kBulkPacketSize];
    volatile bool ccidRxPaused_;
    // CCID IN.
    uint8_t ccidTx_[kBulkPacketSize];
    volatile bool ccidTxBusy_;
    uint8_t ccidIntBuf_[2];
    volatile bool ccidIntBusy_;
    volatile bool ccidResetPending_;
    volatile bool ccidNotifyPending_;

    uint8_t configDesc_[200];
};

}  // namespace portenta

#endif  // ARDUINO_PORTENTA_H7_M7
