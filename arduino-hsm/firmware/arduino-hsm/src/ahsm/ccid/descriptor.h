// SPDX-License-Identifier: MIT
/**
 * @file descriptor.h
 * @brief USB CCID class descriptor and the reader's fixed parameters.
 *
 * Implements the "Smart Card Device Class Descriptor" of the USB CCID
 * specification rev 1.1, section 5.1 (table 5.1-1). The USB layer copies
 * kCcidClassDescriptor verbatim into the configuration descriptor, right
 * after the CCID interface descriptor (bInterfaceClass 0x0B, subclass 0,
 * protocol 0) and before the endpoint descriptors (bulk OUT, bulk IN,
 * optional interrupt IN).
 *
 * Design choices (see docs and ccid.h):
 *  - One slot (bMaxSlotIndex 0), T=1 only, APDU level exchange with
 *    extended APDUs (dwFeatures bit 0x00040000): the host sends whole
 *    APDUs in PC_to_RDR_XfrBlock, never TPDUs.
 *  - dwMaxCCIDMessageLength = 10 + 4106: the largest extended case-4 APDU
 *    the dispatcher accepts (4 header + 3 Lc + 4096 data + 2 Le = 4105,
 *    rounded to 4106) fits in one message, as does the largest response
 *    (4096 data + SW). Hosts therefore never need the wLevelParameter
 *    chaining of section 6.1.4, which this reader does not implement.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace ahsm {
namespace ccid {

/** Size of the CCID message header (all messages, both directions). */
static const size_t kHeaderSize = 10;
/** Largest abData the reader accepts or produces. */
static const size_t kMaxDataSize = 4106;
/** dwMaxCCIDMessageLength. */
static const size_t kMaxMessageSize = kHeaderSize + kMaxDataSize;
/** Full-speed bulk endpoint packet size (default; high speed uses 512). */
static const size_t kBulkPacketSize = 64;

/** dwFeatures: automatic everything + short and extended APDU level. */
static const uint32_t kFeatures = 0x000400FEu;
/** T=1 IFSD advertised to the host. */
static const uint8_t kMaxIfsd = 254;

/** Little-endian 32-bit helper for constexpr descriptor arrays. */
#define AHSM_CCID_LE32(v)                                                                                  \
    static_cast<uint8_t>((v) & 0xFF), static_cast<uint8_t>(((v) >> 8) & 0xFF),                             \
        static_cast<uint8_t>(((v) >> 16) & 0xFF), static_cast<uint8_t>(((v) >> 24) & 0xFF)

/** Length of the class descriptor. */
static const size_t kClassDescriptorSize = 0x36;

/**
 * The 54-byte CCID class descriptor (bDescriptorType 0x21).
 * Field comments follow the order of CCID rev 1.1 table 5.1-1.
 */
static const uint8_t kCcidClassDescriptor[kClassDescriptorSize] = {
    0x36,                        // bLength
    0x21,                        // bDescriptorType: CCID functional
    0x10, 0x01,                  // bcdCCID 1.10
    0x00,                        // bMaxSlotIndex: one slot
    0x01,                        // bVoltageSupport: 5.0 V
    AHSM_CCID_LE32(0x00000002),  // dwProtocols: T=1
    AHSM_CCID_LE32(4000),        // dwDefaultClock (kHz)
    AHSM_CCID_LE32(4000),        // dwMaximumClock (kHz)
    0x00,                        // bNumClockSupported
    AHSM_CCID_LE32(10752),       // dwDataRate (bps)
    AHSM_CCID_LE32(10752),       // dwMaxDataRate (bps)
    0x00,                        // bNumDataRatesSupported
    AHSM_CCID_LE32(kMaxIfsd),    // dwMaxIFSD
    AHSM_CCID_LE32(0),           // dwSynchProtocols
    AHSM_CCID_LE32(0),           // dwMechanical
    AHSM_CCID_LE32(kFeatures),   // dwFeatures
    AHSM_CCID_LE32(kMaxMessageSize),  // dwMaxCCIDMessageLength
    0xFF,                        // bClassGetResponse: echo the APDU class
    0xFF,                        // bClassEnvelope: echo the APDU class
    0x00, 0x00,                  // wLcdLayout: none
    0x00,                        // bPINSupport: none
    0x01,                        // bMaxCCIDBusySlots
};

#undef AHSM_CCID_LE32

/**
 * Answer To Reset (ISO/IEC 7816-3 section 8.2), T=1 only:
 *
 *     3B        TS  direct convention
 *     8D        T0  TD1 present, 13 historical bytes
 *     81        TD1 TD2 present, T=1
 *     31        TD2 TA3 and TB3 present, T=1
 *     FE        TA3 IFSC = 254
 *     15        TB3 BWI = 1, CWI = 5
 *     80        category indicator: COMPACT-TLV follows
 *     73 C0 21 C0   card capabilities (selection by full/partial DF name,
 *                   command chaining, extended Lc and Le)
 *     57 "ArduHSM"  card issuer's data (tag 5, length 7)
 *     xx        TCK (XOR of T0..last historical byte)
 *
 * The historical bytes name this project, never another vendor.
 */
static const size_t kAtrSize = 20;
extern const uint8_t kAtr[kAtrSize];

/** XOR of bytes 1..n-2 of an ATR (the expected TCK value). */
uint8_t atrChecksum(const uint8_t* atr, size_t len);

}  // namespace ccid
}  // namespace ahsm
