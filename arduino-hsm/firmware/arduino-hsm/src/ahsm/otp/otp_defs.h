// SPDX-License-Identifier: MIT
/**
 * @file otp_defs.h
 * @brief Constants of the Yubico OTP application, CRC-16 and modhex.
 *
 * Values follow the public yubikey-personalization header ykdef.h and the
 * yubikit Python package (yubiotp.py, core/otp.py), which define the slot
 * configuration protocol used by ykman, ykpersonalize and ykchalresp.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "../common/bytes.h"

namespace ahsm {
namespace otp {

// ---- Slot commands (the "slot" byte of a HID frame, P1 over CCID) --------
static const uint8_t kCmdConfig1 = 0x01;
static const uint8_t kCmdNav = 0x02;  ///< YubiKey 1 only: unsupported.
static const uint8_t kCmdConfig2 = 0x03;
static const uint8_t kCmdUpdate1 = 0x04;
static const uint8_t kCmdUpdate2 = 0x05;
static const uint8_t kCmdSwap = 0x06;
static const uint8_t kCmdNdef1 = 0x08;
static const uint8_t kCmdNdef2 = 0x09;
static const uint8_t kCmdDeviceSerial = 0x10;
static const uint8_t kCmdDeviceConfig = 0x11;
static const uint8_t kCmdScanMap = 0x12;
static const uint8_t kCmdYk4Capabilities = 0x13;
static const uint8_t kCmdYk4SetDeviceInfo = 0x15;
static const uint8_t kCmdChalOtp1 = 0x20;
static const uint8_t kCmdChalOtp2 = 0x28;
static const uint8_t kCmdChalHmac1 = 0x30;
static const uint8_t kCmdChalHmac2 = 0x38;

// ---- Ticket flags (tktFlags) ---------------------------------------------
static const uint8_t kTktTabFirst = 0x01;
static const uint8_t kTktAppendTab1 = 0x02;
static const uint8_t kTktAppendTab2 = 0x04;
static const uint8_t kTktAppendDelay1 = 0x08;
static const uint8_t kTktAppendDelay2 = 0x10;
static const uint8_t kTktAppendCr = 0x20;
static const uint8_t kTktOathHotp = 0x40;  ///< Same bit as kTktChalResp.
static const uint8_t kTktChalResp = 0x40;
static const uint8_t kTktProtectCfg2 = 0x80;
static const uint8_t kTktUpdateMask = 0x3F;

// ---- Configuration flags (cfgFlags) --------------------------------------
static const uint8_t kCfgSendRef = 0x01;
static const uint8_t kCfgShortTicket = 0x02;
static const uint8_t kCfgOathHotp8 = 0x02;
static const uint8_t kCfgPacing10ms = 0x04;
static const uint8_t kCfgHmacLt64 = 0x04;
static const uint8_t kCfgPacing20ms = 0x08;
static const uint8_t kCfgChalBtnTrig = 0x08;
static const uint8_t kCfgOathFixedModhex1 = 0x10;
static const uint8_t kCfgStrongPw1 = 0x10;
static const uint8_t kCfgStaticTicket = 0x20;
static const uint8_t kCfgChalYubico = 0x20;
static const uint8_t kCfgChalHmac = 0x22;
static const uint8_t kCfgOathFixedModhex2 = 0x40;
static const uint8_t kCfgOathFixedModhex = 0x50;
static const uint8_t kCfgStrongPw2 = 0x40;
static const uint8_t kCfgManUpdate = 0x80;
static const uint8_t kCfgUpdateMask = 0x0C;

// ---- Extended flags (extFlags) -------------------------------------------
static const uint8_t kExtSerialBtnVisible = 0x01;
static const uint8_t kExtSerialUsbVisible = 0x02;
static const uint8_t kExtSerialApiVisible = 0x04;
static const uint8_t kExtUseNumericKeypad = 0x08;
static const uint8_t kExtFastTrig = 0x10;
static const uint8_t kExtAllowUpdate = 0x20;
static const uint8_t kExtDormant = 0x40;
static const uint8_t kExtLedInv = 0x80;
static const uint8_t kExtUpdateMask = 0xFF;

// ---- Status "touch level" bits (CFGSTATE) --------------------------------
static const uint16_t kStateSlot1Valid = 0x01;
static const uint16_t kStateSlot2Valid = 0x02;
static const uint16_t kStateSlot1Touch = 0x04;
static const uint16_t kStateSlot2Touch = 0x08;
static const uint16_t kStateLedInv = 0x10;

// ---- Sizes ----------------------------------------------------------------
static const size_t kFixedSize = 16;
static const size_t kUidSize = 6;
static const size_t kKeySize = 16;
static const size_t kAccCodeSize = 6;
static const size_t kConfigSize = 52;
static const size_t kHmacKeySize = 20;
static const size_t kHmacChallengeSize = 64;
static const size_t kHmacResponseSize = 20;
static const size_t kOtpChallengeSize = 6;
static const size_t kStatusSize = 6;  ///< version(3) pgmSeq(1) touchLevel(2, LE)

/** Residual of crc16() over data followed by its complemented CRC (LE). */
static const uint16_t kCrcOkResidual = 0xF0B8;

/**
 * ISO 13239 CRC-16 as used by every Yubico OTP structure: init 0xFFFF,
 * reflected polynomial 0x8408, no final XOR. Transmitted structures carry
 * the one's complement of the value, little-endian, so that the CRC over
 * the whole structure equals kCrcOkResidual.
 */
uint16_t crc16(ByteView data);

/** @return true when crc16(@p data) is the OK residual. */
inline bool crcOk(ByteView data) { return crc16(data) == kCrcOkResidual; }

/** The modhex alphabet "cbdefghijklnrtuv" (nibble -> character). */
extern const char kModhexAlphabet[17];

/**
 * Modhex-encode @p data into @p out (2 * size characters, no NUL).
 * @return false when @p cap is too small.
 */
bool modhexEncode(ByteView data, char* out, size_t cap);

/**
 * Decode a modhex string of even length into @p out.
 * @return false on an odd length, a foreign character or a short buffer.
 */
bool modhexDecode(const char* s, size_t len, uint8_t* out, size_t cap);

}  // namespace otp
}  // namespace ahsm
