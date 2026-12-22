// SPDX-License-Identifier: MIT
/**
 * @file management_applet.h
 * @brief Yubico-compatible Management application (device info, config).
 *
 * AID A0 00 00 05 27 47 11 17, as selected by ykman / yubikit
 * (management.py, _ManagementSmartCardBackend):
 *
 *  - SELECT: returns the version as an ASCII string ("5.7.0"), which
 *    yubikit parses with Version.from_string().
 *  - READ CONFIG (INS 1D, P1 = page): the DeviceInfo structure
 *        len(1) || TLV*        (len = number of TLV bytes)
 *    with the tags of yubikit management.py:
 *        01 USB supported capabilities (2 bytes)
 *        02 serial number (4 bytes)
 *        03 USB enabled capabilities (2 bytes)
 *        04 form factor (1 byte; 0x00 unknown: not a YubiKey model)
 *        05 version (3 bytes, kCompatVersion)
 *        06 auto-eject timeout (2 bytes)
 *        07 challenge-response timeout (1 byte)
 *        08 device flags (1 byte)
 *        0A configuration locked (1 byte, 01 when a lock code is set)
 *    No NFC tags (0x0D/0x0E) are sent: the device has no NFC interface.
 *    Only page 0 exists (no tag 0x10 "more data").
 *  - WRITE CONFIG (INS 1C): len(1) || TLV* with
 *        0C reboot (empty)            0B current lock code (16 bytes)
 *        03 USB enabled (2 bytes)     06 auto-eject timeout (2 bytes)
 *        07 chal-resp timeout (1)     08 device flags (1 byte)
 *        0A new lock code (16 bytes; all zero removes the lock)
 *        0E NFC enabled (ignored)     17 NFC restricted (ignored)
 *    The enabled mask must keep at least one application. When a lock code
 *    is set, every write must carry it in tag 0B.
 *  - SET MODE (16) and DEVICE RESET (1F, YubiKey Bio only) are not
 *    supported (6D00).
 *
 * The same device-info encoder and config writer are used by the OTP HID
 * interface (slots 0x13 and 0x15, otp/otp_application.h).
 */
#pragma once

#include "../apdu/apdu.h"
#include "../storage/sealed_storage.h"
#include "device_config.h"

namespace ahsm {

class ManagementApplet : public IApplet {
public:
    static const uint8_t kAid[8];
    /** Length of a configuration lock code. */
    static const size_t kLockCodeSize = 16;

    /**
     * @param config  device configuration (loaded by the caller).
     * @param sealed  storage for the lock code ("mgmt/lock").
     * @param serial  device serial number (DeviceIdentity::serial).
     */
    ManagementApplet(DeviceConfig& config, SealedStorage& sealed, uint32_t serial);

    const char* name() const override { return "mgmt"; }
    ByteView aid() const override { return ByteView(kAid, sizeof kAid); }
    uint16_t select(const Apdu& apdu, ByteWriter& out) override;
    uint16_t process(const Apdu& apdu, ByteWriter& out) override;

    /**
     * Write the DeviceInfo structure (length byte + TLVs) of @p page.
     * @return Ok, InvalidArgument for an unknown page, BufferTooSmall.
     */
    Status writeDeviceInfo(uint8_t page, ByteWriter& out);

    /**
     * Apply a WRITE CONFIG payload (length byte + TLVs).
     * @return Ok, InvalidArgument (malformed, empty enabled set), AuthFailed
     *         (lock code missing or wrong), or a storage error.
     */
    Status writeConfig(ByteView payload);

    /** @return true when a configuration lock code is set. */
    bool locked();

    /**
     * True once a write asked for a reboot (tag 0C). The USB layer should
     * detach and re-enumerate with the new interface set, then call
     * clearRebootRequest().
     */
    bool rebootRequested() const { return reboot_; }
    void clearRebootRequest() { reboot_ = false; }

    /** Set the serial once it is known (the Device derives it from the SE in begin()). */
    void setSerial(uint32_t serial) { serial_ = serial; }

private:
    Status loadLock(uint8_t lock[kLockCodeSize], bool& present);

    DeviceConfig& config_;
    SealedStorage& sealed_;
    uint32_t serial_;
    bool reboot_;
};

}  // namespace ahsm
