// SPDX-License-Identifier: MIT
/**
 * @file device.h
 * @brief Composition root: one object that wires every protocol module.
 *
 * Device owns the protocol objects (FIDO authenticator and CTAPHID, the APDU
 * dispatcher with the OATH, OpenPGP, PIV, OTP and Management applets, the
 * CCID slot and the OTP HID transport) and connects them to the platform
 * services it is given by reference. The same class runs:
 *
 *  - on the board (firmware/arduino-hsm/arduino-hsm.ino), with the SE050,
 *    the TDBStore flash storage and the composite USB device;
 *  - on the host (host/sim and tests/unit/test_device_*.cpp), with the
 *    OpenSSL secure element and RAM or file storage.
 *
 * Data flow (single-threaded; the USB driver queues OUT data in ISRs):
 *
 *     USB FIDO OUT  -> onFidoReport()  -> CtapHid -> FidoAuthenticator
 *     USB CCID OUT  -> onCcidPacket()  -> CcidSlot -> ApduDispatcher -> applet
 *     USB kbd feature reports          -> otpHid() (ISR-safe), poll()
 *     button gesture while idle        -> onButton() -> OTP slot 1 / 2
 *
 * Applets that require a touch call TouchGate::require(); the transport
 * that is executing the command installs itself as the wait observer so
 * keep-alives (CTAPHID) or time extensions (CCID) keep flowing.
 */
#pragma once

#include "../apdu/dispatcher.h"
#include "../ccid/ccid.h"
#include "../fido/ctaphid.h"
#include "../fido/fido.h"
#include "../mgmt/device_config.h"
#include "../mgmt/management_applet.h"
#include "../oath/oath_applet.h"
#include "../openpgp/openpgp_applet.h"
#include "../otp/hid_frame.h"
#include "../otp/otp_applet.h"
#include "../otp/otp_application.h"
#include "../piv/piv_applet.h"
#include "../platform/platform.h"
#include "../platform/touch_gate.h"
#include "../platform/transport.h"
#include "../storage/sealed_storage.h"
#include "identity.h"

namespace ahsm {

/** Outbound endpoints and USB parameters given to the Device. */
struct DevicePorts {
    IHidOut* fidoOut = nullptr;                    ///< FIDO HID interrupt IN (required).
    IBulkOut* ccidOut = nullptr;                   ///< CCID bulk IN (required).
    IKeyboardOut* keyboard = nullptr;              ///< Keyboard HID (OTP typing), optional.
    fido::IHidReportSource* fidoSource = nullptr;  ///< Queue drained during touch waits.
    size_t ccidPacketSize = ccid::kBulkPacketSize; ///< Bulk OUT wMaxPacketSize.
};

/** Boot result per subsystem, for diagnostics (LED, debug port, tests). */
struct BootReport {
    Status secureElement = Status::InvalidState;
    Status storage = Status::InvalidState;
    Status identity = Status::InvalidState;
    Status config = Status::InvalidState;
    Status fido = Status::InvalidState;
    Status oath = Status::Ok;  ///< OATH has no begin(); always Ok.
    Status openpgp = Status::InvalidState;
    Status piv = Status::InvalidState;
    Status otp = Status::InvalidState;
};

class Device {
public:
    Device(ISecureElement& se, IStorage& storage, IClock& clock, IUserPresence& presence, IIndicator* indicator,
           const DevicePorts& ports);

    Device(const Device&) = delete;
    Device& operator=(const Device&) = delete;

    /**
     * Bring the device up: secure element session, sealed storage (creates
     * the device master key on first boot), identity, configuration, then
     * every enabled application. A failure of the SE or of the storage is
     * fatal and returned; a failure of one applet only disables it (see
     * report()).
     */
    Status begin();

    /** One 64-byte FIDO HID OUT report from the host. */
    void onFidoReport(const uint8_t report[kHidReportSize]);

    /** Bytes received on the CCID bulk OUT endpoint (one USB packet). */
    void onCcidPacket(const uint8_t* data, size_t len);

    /**
     * Button gesture while no command is waiting for a touch: types OTP
     * slot 1 (short) or slot 2 (long) when the OTP application is enabled.
     * @return true when something was typed.
     */
    bool onButton(otp::PressKind kind);

    /** Periodic work: CTAPHID timeouts, queued OTP HID commands. */
    void poll();

    /** USB bus reset or de-configuration: drop all transport state. */
    void onUsbReset();

    /** Management asked for a re-enumeration (applications changed). */
    bool rebootRequested() const { return mgmt_.rebootRequested(); }
    void clearRebootRequest() { mgmt_.clearRebootRequest(); }

    // ---- Accessors (USB layer, simulator, tests) ----
    const BootReport& report() const { return report_; }
    const DeviceIdentity& identity() const { return identity_; }
    DeviceConfig& config() { return config_; }
    ApduDispatcher& dispatcher() { return dispatcher_; }
    ccid::CcidSlot& ccidSlot() { return ccidSlot_; }
    otp::OtpHidTransport& otpHid() { return otpHid_; }
    fido::CtapHid& ctapHid() { return ctapHid_; }
    TouchGate& touch() { return touch_; }
    bool fidoEnabled() const;

private:
    ISecureElement& se_;
    IStorage& storage_;
    IClock& clock_;
    IIndicator* indicator_;

    SealedStorage sealed_;
    TouchGate touch_;
    DeviceIdentity identity_;
    DeviceConfig config_;
    BootReport report_;
    bool started_;

    // FIDO (HID).
    fido::FidoAuthenticator fido_;
    fido::CtapHid ctapHid_;

    // Smart card (CCID).
    ApduDispatcher dispatcher_;
    ManagementApplet mgmt_;
    OathApplet oath_;
    openpgp::OpenPgpApplet openpgp_;
    PivApplet piv_;
    otp::OtpApplication otpApp_;
    otp::OtpApplet otpCard_;
    otp::OtpHidTransport otpHid_;
    ccid::CcidSlot ccidSlot_;
};

}  // namespace ahsm
