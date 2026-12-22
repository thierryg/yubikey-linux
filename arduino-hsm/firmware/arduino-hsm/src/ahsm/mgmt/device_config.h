// SPDX-License-Identifier: MIT
/**
 * @file device_config.h
 * @brief Persistent device configuration: which applications are enabled.
 *
 * Mirrors the user-configurable part of the YubiKey 5 "device info"
 * (yubikit management.py, DeviceConfig): enabled USB applications,
 * auto-eject timeout, challenge-response timeout and device flags. The
 * Management applet (management_applet.h) edits it with WRITE CONFIG; the
 * composition root reads it at boot to decide which applets and USB
 * interfaces to expose:
 *
 * @code
 *   DeviceConfig config(storage);
 *   config.load();
 *   if (config.enabled(Capability::Oath)) dispatcher.add(&oath);
 *   if (config.enabled(Capability::Fido2) || config.enabled(Capability::U2f)) ...
 * @endcode
 *
 * Stored unsealed (nothing secret) as the record "mgmt/config":
 *
 *     version(1)=1 | enabled(2, BE) | autoEject(2, BE) | chalRespTimeout(1) | flags(1)
 */
#pragma once

#include "../storage/storage.h"

namespace ahsm {

/**
 * Protocol version reported by the Yubico-compatible applets (OATH, OTP,
 * Management). Host tools (ykman, Yubico Authenticator) gate features on
 * this number (e.g. OATH RENAME needs 5.3.1, device config needs 5.0.0),
 * so the applets report the YubiKey 5.7 protocol level they implement. The
 * real firmware version is DeviceIdentity::version (device/identity.h).
 */
static const uint8_t kCompatVersion[3] = {5, 7, 0};

/** Application capability bits (yubikit management.py CAPABILITY). */
enum class Capability : uint16_t {
    Otp = 0x0001,
    U2f = 0x0002,
    OpenPgp = 0x0008,
    Piv = 0x0010,
    Oath = 0x0020,
    HsmAuth = 0x0100,  ///< YubiHSM Auth: not implemented by this device.
    Fido2 = 0x0200,
};

/** Device flags (yubikit DEVICE_FLAG). */
namespace device_flag {
static const uint8_t kRemoteWakeup = 0x40;
static const uint8_t kEject = 0x80;
}  // namespace device_flag

class DeviceConfig {
public:
    /** Every application this firmware implements over USB. */
    static const uint16_t kSupported = 0x0001 | 0x0002 | 0x0008 | 0x0010 | 0x0020 | 0x0200;
    /** Storage record name. */
    static const char kRecord[];

    explicit DeviceConfig(IStorage& storage);

    /**
     * Load the record; a missing record yields the defaults (everything
     * supported enabled). @return Ok, or Corrupted for a malformed record
     * (defaults are then in effect).
     */
    Status load();
    /** Persist the current values. */
    Status save();

    /** @return true when @p c is supported and enabled. */
    bool enabled(Capability c) const { return (enabled_ & static_cast<uint16_t>(c)) != 0; }

    uint16_t enabledMask() const { return enabled_; }
    /** Set the enabled mask (bits outside kSupported are dropped). */
    void setEnabledMask(uint16_t mask) { enabled_ = static_cast<uint16_t>(mask & kSupported); }

    uint16_t autoEjectTimeout() const { return autoEject_; }
    void setAutoEjectTimeout(uint16_t s) { autoEject_ = s; }
    /** Seconds an OTP challenge-response waits for a touch (default 15). */
    uint8_t challengeResponseTimeout() const { return chalResp_; }
    void setChallengeResponseTimeout(uint8_t s) { chalResp_ = s; }
    uint8_t deviceFlags() const { return flags_; }
    void setDeviceFlags(uint8_t f) { flags_ = f; }

    /** Restore the factory defaults in RAM (call save() to persist). */
    void setDefaults();

private:
    IStorage& storage_;
    uint16_t enabled_;
    uint16_t autoEject_;
    uint8_t chalResp_;
    uint8_t flags_;
};

}  // namespace ahsm
