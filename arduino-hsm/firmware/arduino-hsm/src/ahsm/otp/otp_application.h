// SPDX-License-Identifier: MIT
/**
 * @file otp_application.h
 * @brief The two-slot Yubico OTP application (transport independent).
 *
 * Holds the configuration of the two "touch" slots (short press = slot 1,
 * long press = slot 2) and executes the slot commands of the YubiKey
 * configuration protocol (ykdef.h SLOT_*, yubikit yubiotp.py CONFIG_SLOT).
 * Two transports feed it:
 *
 *  - OtpApplet (otp_applet.h): CCID, AID A0 00 00 05 27 20 01, INS 01 with
 *    the slot command in P1 (ykman over PC/SC);
 *  - OtpHidTransport (hid_frame.h): 8-byte HID feature reports on the
 *    keyboard interface (ykman over the OTP interface, ykpersonalize,
 *    ykchalresp, KeePassXC).
 *
 * Slot modes: Yubico OTP (AES-128, modhex), static password (scan codes),
 * OATH-HOTP (6 or 8 digits), HMAC-SHA1 challenge-response (variable or
 * fixed 64-byte input, optional touch) and Yubico OTP challenge-response.
 *
 * Persistence:
 *  - "otp/slot1", "otp/slot2" (sealed): the 52-byte configuration record
 *    followed by a 32-bit big-endian counter (Yubico OTP usage counter or
 *    HOTP moving factor).
 *  - "otp/state" (plain): the programming sequence number.
 *
 * Programming sequence: every accepted configuration command increments
 * it; when a command leaves no valid slot it drops to 0. Hosts compare it
 * with the value seen before the command to detect a rejected write.
 */
#pragma once

#include "../mgmt/management_applet.h"
#include "../platform/touch_gate.h"
#include "../platform/transport.h"
#include "../storage/sealed_storage.h"
#include "keyboard.h"
#include "slot_config.h"
#include "yubico_otp.h"

namespace ahsm {
namespace otp {

/** Button press kinds reported by the board button driver. */
enum class PressKind : uint8_t {
    Short,  ///< Below ~1.5 s: slot 1.
    Long,   ///< 2.5 s and more: slot 2.
};

class OtpApplication {
public:
    /** Stored record: configuration plus counter. */
    static const size_t kRecordSize = kConfigSize + 4;
    /** Largest data response (device info is the largest). */
    static const size_t kMaxResponse = 258;

    /**
     * @param sealed   sealed storage for slot secrets.
     * @param se       random numbers (token random field, timestamp base).
     * @param touch    user presence for challenge-response with touch.
     * @param serial   device serial number (slot command 0x10).
     * @param keyboard keyboard interface for typed output (may be null).
     * @param mgmt     management applet for slot commands 0x13 / 0x15
     *                 (device info over the OTP HID interface; may be null).
     * @param config   device config (challenge-response touch timeout).
     */
    OtpApplication(SealedStorage& sealed, ISecureElement& se, TouchGate& touch, uint32_t serial,
                   IKeyboardOut* keyboard = nullptr, ManagementApplet* mgmt = nullptr,
                   const DeviceConfig* config = nullptr);

    /** Load the slot state. Call once at boot (idempotent). */
    Status begin();

    /** Set the serial once it is known (the Device derives it from the SE in begin()). */
    void setSerial(uint32_t serial) { serial_ = serial; }

    /** The 6 status bytes: version(3) | pgmSeq | touchLevel (LE). */
    void status(uint8_t out[kStatusSize]);
    /**
     * Same bytes from RAM only (no storage access, never blocks): safe in
     * interrupt context. Valid once begin() has run.
     */
    void statusFromRam(uint8_t out[kStatusSize]) const;
    uint8_t programmingSequence() const { return pgmSeq_; }
    uint16_t touchLevel() const;
    bool slotValid(size_t slot) const { return slot < 2 && valid_[slot]; }

    /** True for slot commands that answer with data (rather than status). */
    static bool isDataCommand(uint8_t cmd);

    /**
     * Execute one slot command.
     * @param cmd  slot command (kCmd*).
     * @param data command payload (HID frames are zero-padded to 64 bytes).
     * @param out  response data for data commands (no CRC).
     * @return Ok; InvalidArgument (bad CRC, malformed); AuthFailed (wrong
     *         access code); Denied (update not allowed, protected slot 2);
     *         InvalidState (slot not configured for this operation);
     *         NotSupported (unknown or unsupported command); Timeout or
     *         Cancelled (touch); storage errors.
     */
    Status execute(uint8_t cmd, ByteView data, ByteWriter& out);

    /**
     * The user pressed the button while no command waited for a touch:
     * type the output of slot 1 (Short) or slot 2 (Long).
     * @return true when something was typed.
     */
    bool onButton(PressKind kind);

    /**
     * Produce the key presses of a touch-triggered slot (0 or 1) without
     * sending them (onButton() = generate + flush). Advances counters.
     * @return InvalidState for empty or challenge-response slots,
     *         NotSupported for static-ticket slots.
     */
    Status generate(size_t slot, KeyboardTyper& typer);

private:
    struct Session {
        bool started = false;
        uint8_t counter = 0;
    };

    static void recordName(size_t slot, char out[12]);
    Status load(size_t slot, SlotConfig& cfg, uint32_t& counter);
    Status store(size_t slot, const SlotConfig& cfg, uint32_t counter);
    Status erase(size_t slot);
    Status checkAccess(size_t slot, ByteView accCode);
    Status bumpSequence(bool slotsChanged);
    void refreshFlags(size_t slot, const SlotConfig& cfg);

    Status writeConfig(size_t slot, ByteView data);
    Status updateConfig(size_t slot, ByteView data);
    Status swapSlots(ByteView data);
    Status writeNdef(size_t slot, ByteView data);
    Status challengeHmac(size_t slot, ByteView data, ByteWriter& out);
    Status challengeOtp(size_t slot, ByteView data, ByteWriter& out);
    Status nextToken(size_t slot, SlotConfig& cfg, uint32_t& counter, const uint8_t* uidOverride, uint8_t out[16]);
    uint32_t timestamp();

    SealedStorage& sealed_;
    ISecureElement& se_;
    TouchGate& touch_;
    uint32_t serial_;
    IKeyboardOut* keyboard_;
    ManagementApplet* mgmt_;
    const DeviceConfig* config_;

    bool begun_;
    uint8_t pgmSeq_;
    bool valid_[2];
    bool touchTriggered_[2];
    bool ledInv_[2];
    Session session_[2];
    bool tstpReady_;
    uint32_t tstpBase_;
    uint8_t record_[kRecordSize];
};

}  // namespace otp
}  // namespace ahsm
