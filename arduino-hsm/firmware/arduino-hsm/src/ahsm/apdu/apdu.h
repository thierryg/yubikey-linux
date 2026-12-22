// SPDX-License-Identifier: MIT
/**
 * @file apdu.h
 * @brief ISO/IEC 7816-4 command APDUs, status words and the applet model.
 *
 * Smart-card applets (OATH, OpenPGP, PIV, OTP, Management) implement
 * IApplet. The ApduDispatcher (dispatcher.h) owns SELECT routing, command
 * chaining and response chaining, so applets only see complete commands
 * and write complete responses.
 */
#pragma once

#include "../common/bytes.h"
#include "../common/status.h"

namespace ahsm {

/** Largest command data field after command chaining is reassembled. */
static const size_t kMaxApduData = 4096;
/** Largest response an applet may produce (before response chaining). */
static const size_t kMaxApduResponse = 4096;

/** A parsed command APDU. data points into the caller's buffer. */
struct Apdu {
    uint8_t cla = 0;
    uint8_t ins = 0;
    uint8_t p1 = 0;
    uint8_t p2 = 0;
    ByteView data;
    /** Expected response length; 256 or 65536 encode "as much as possible". */
    uint32_t le = 0;
    bool hasLe = false;
    bool extended = false;

    /** @return true when CLA has the command chaining bit (b5) set. */
    bool chained() const { return (cla & 0x10) != 0; }
};

/**
 * Parse a raw command APDU (cases 1, 2S, 3S, 4S, 2E, 3E, 4E).
 * @return InvalidArgument when the length fields are inconsistent.
 */
Status parseApdu(ByteView raw, Apdu& out);

/** ISO 7816-4 status words used by the applets. */
namespace sw {
static const uint16_t kOk = 0x9000;
static const uint16_t kWarningNvUnchanged = 0x6200;
static const uint16_t kMemoryFailure = 0x6581;
static const uint16_t kWrongLength = 0x6700;
static const uint16_t kLogicalChannelNotSupported = 0x6881;
static const uint16_t kSecureMessagingNotSupported = 0x6882;
static const uint16_t kLastCommandOfChainExpected = 0x6883;
static const uint16_t kChainingNotSupported = 0x6884;
static const uint16_t kSecurityNotSatisfied = 0x6982;
static const uint16_t kAuthMethodBlocked = 0x6983;
static const uint16_t kReferenceDataNotUsable = 0x6984;
static const uint16_t kConditionsNotSatisfied = 0x6985;
static const uint16_t kCommandNotAllowed = 0x6986;
static const uint16_t kIncorrectData = 0x6A80;
static const uint16_t kFunctionNotSupported = 0x6A81;
static const uint16_t kFileNotFound = 0x6A82;
static const uint16_t kRecordNotFound = 0x6A83;
static const uint16_t kNotEnoughMemory = 0x6A84;
static const uint16_t kIncorrectP1P2 = 0x6A86;
static const uint16_t kReferenceNotFound = 0x6A88;
static const uint16_t kWrongP1P2 = 0x6B00;
static const uint16_t kInsNotSupported = 0x6D00;
static const uint16_t kClaNotSupported = 0x6E00;
static const uint16_t kUnknown = 0x6F00;
/** 61xx: more data available, xx bytes (00 = 256 or more). */
inline uint16_t moreData(size_t n) { return static_cast<uint16_t>(0x6100 | (n > 0xFF ? 0 : n)); }
/** 63Cx: verification failed, x retries left. */
inline uint16_t verifyFailed(uint8_t retries) { return static_cast<uint16_t>(0x63C0 | (retries & 0x0F)); }
/** Map an internal Status to the closest status word. */
uint16_t fromStatus(Status s);
}  // namespace sw

/**
 * A smart-card application selected by AID.
 *
 * process() and select() write the response data (without SW) to @p out
 * and return the status word. Writing past @p out sets its error flag; the
 * dispatcher then answers 6F00 instead of a truncated response.
 */
class IApplet {
public:
    virtual ~IApplet() = default;

    /** Short name used in logs ("oath", "openpgp", ...). */
    virtual const char* name() const = 0;

    /** Application identifier (RID + PIX). */
    virtual ByteView aid() const = 0;

    /**
     * SELECT matches when the command AID is a prefix of aid() at least
     * five bytes long (partial selection), or equals it.
     */
    virtual uint16_t select(const Apdu& apdu, ByteWriter& out) = 0;

    /** Called when another applet is selected or the card powers off. */
    virtual void deselect() {}

    /** Handle any command except SELECT and response chaining. */
    virtual uint16_t process(const Apdu& apdu, ByteWriter& out) = 0;

    /**
     * Extra instruction that the applet uses to fetch the rest of a
     * chained response, besides ISO GET RESPONSE (C0). YKOATH uses A5
     * (SEND REMAINING). 0 means none.
     */
    virtual uint8_t sendRemainingIns() const { return 0; }

    /**
     * Largest chunk the dispatcher returns per response when the applet
     * wants smaller chunks than Le allows (0 = no limit).
     */
    virtual size_t maxChunk() const { return 0; }
};

}  // namespace ahsm
