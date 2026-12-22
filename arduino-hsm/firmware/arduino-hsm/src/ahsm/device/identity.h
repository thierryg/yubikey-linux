// SPDX-License-Identifier: MIT
/**
 * @file identity.h
 * @brief Identity of the device as reported by every interface.
 *
 * The serial number is derived from the SE050 unique identifier, so it is
 * stable across firmware updates and differs between boards. The AAGUID
 * identifies the authenticator model (not the unit) in FIDO2 attestation.
 *
 * USB identity: VID 0x1209 is the pid.codes open-source vendor ID. During
 * development the firmware uses a pid.codes *test* PID; a released build
 * must use a PID allocated to this project. The firmware never uses the
 * Yubico vendor ID or name: compatibility is at the protocol level only.
 */
#pragma once

#include <stdint.h>

#include "../se/secure_element.h"

namespace ahsm {

static const uint8_t kFirmwareMajor = 0;
static const uint8_t kFirmwareMinor = 1;
static const uint8_t kFirmwarePatch = 0;

/** USB identity (see docs/usb.md). */
static const uint16_t kUsbVendorId = 0x1209;
static const uint16_t kUsbProductId = 0x0001;  ///< pid.codes test PID: development only.
static const char kUsbManufacturer[] = "arduino-hsm";
/** Contains "SE050" so that yubikey-linux matches it (product regex). */
static const char kUsbProduct[] = "arduino-hsm Portenta H7 SE050 FIDO+CCID";

/** AAGUID of this authenticator model: f5d0dff2-8616-4a63-bc4e-49c3fef82f39. */
static const uint8_t kAaguid[16] = {0xf5, 0xd0, 0xdf, 0xf2, 0x86, 0x16, 0x4a, 0x63,
                                    0xbc, 0x4e, 0x49, 0xc3, 0xfe, 0xf8, 0x2f, 0x39};

struct DeviceIdentity {
    /** 32-bit serial number (decimal on labels, like other tokens). */
    uint32_t serial = 0;
    uint8_t version[3] = {kFirmwareMajor, kFirmwareMinor, kFirmwarePatch};

    /**
     * Derive the identity from the SE unique id: serial = first 4 bytes of
     * SHA-256("ahsm/serial" || uid) with the top bit cleared (so it prints
     * as a positive 31-bit decimal number and is never 0).
     */
    static Status fromSecureElement(ISecureElement& se, DeviceIdentity& out);
};

}  // namespace ahsm
