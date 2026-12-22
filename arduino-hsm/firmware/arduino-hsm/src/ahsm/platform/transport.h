// SPDX-License-Identifier: MIT
/**
 * @file transport.h
 * @brief Outbound USB endpoints as seen by the protocol layers.
 *
 * The USB stack (firmware/platform/portenta/usb_device.*) or the simulator
 * (host/sim) implements these. Inbound traffic is pushed into the protocol
 * objects by the composition root (device/device.h).
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace ahsm {

/** HID report size of every HID interface of the device. */
static const size_t kHidReportSize = 64;

/** Interrupt IN endpoint of a HID interface (FIDO). */
class IHidOut {
public:
    virtual ~IHidOut() = default;
    /** Queue one 64-byte input report. @return false when the host is gone. */
    virtual bool sendReport(const uint8_t report[kHidReportSize]) = 0;
};

/** Bulk IN endpoint of the CCID interface. */
class IBulkOut {
public:
    virtual ~IBulkOut() = default;
    /** Send one complete CCID message (header + data). */
    virtual bool send(const uint8_t* data, size_t len) = 0;
};

/**
 * Keyboard HID interface used by the OTP slots to "type" a code. Keys are
 * HID usage codes (layout independent, modhex only uses layout-safe keys).
 */
class IKeyboardOut {
public:
    virtual ~IKeyboardOut() = default;
    /** Type a sequence of (modifier, usage) pairs, then release. */
    virtual bool typeKeys(const uint8_t* modifiers, const uint8_t* usages, size_t count) = 0;
};

}  // namespace ahsm
