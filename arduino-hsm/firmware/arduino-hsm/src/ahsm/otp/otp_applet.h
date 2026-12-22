// SPDX-License-Identifier: MIT
/**
 * @file otp_applet.h
 * @brief CCID front end of the OTP application (AID A0 00 00 05 27 20 01).
 *
 * As used by yubikit yubiotp.py (_YubiOtpSmartCardBackend):
 *
 *  - SELECT returns the 6 status bytes: version(3) | pgmSeq | touchLevel
 *    (little-endian).
 *  - INS 01, P1 = slot command (otp_defs.h kCmd*), data = payload:
 *      configuration commands answer the updated status bytes;
 *      data commands (serial, challenge-response, device info) answer the
 *      raw response without CRC.
 *  - INS 03 (YK2 STATUS) returns the status bytes.
 *
 * Errors map through sw::fromStatus(): wrong access code 6982, bad CRC or
 * format 6A80, unsupported command 6A81, slot not configured / update not
 * allowed / touch timeout 6985.
 */
#pragma once

#include "../apdu/apdu.h"
#include "otp_application.h"

namespace ahsm {
namespace otp {

class OtpApplet : public IApplet {
public:
    static const uint8_t kAid[7];

    explicit OtpApplet(OtpApplication& app) : app_(app) {}

    const char* name() const override { return "otp"; }
    ByteView aid() const override { return ByteView(kAid, sizeof kAid); }
    uint16_t select(const Apdu& apdu, ByteWriter& out) override;
    uint16_t process(const Apdu& apdu, ByteWriter& out) override;

private:
    OtpApplication& app_;
};

}  // namespace otp
}  // namespace ahsm
