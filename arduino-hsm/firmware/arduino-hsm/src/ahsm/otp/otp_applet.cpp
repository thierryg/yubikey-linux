// SPDX-License-Identifier: MIT
#include "otp_applet.h"

namespace ahsm {
namespace otp {

const uint8_t OtpApplet::kAid[7] = {0xA0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01};

namespace {
const uint8_t kInsConfig = 0x01;
const uint8_t kInsYk2Status = 0x03;
}  // namespace

uint16_t OtpApplet::select(const Apdu&, ByteWriter& out) {
    uint8_t st[kStatusSize];
    app_.status(st);
    out.bytes(st, sizeof st);
    return sw::kOk;
}

uint16_t OtpApplet::process(const Apdu& apdu, ByteWriter& out) {
    if ((apdu.cla & 0x80) != 0) return sw::kClaNotSupported;
    if (apdu.ins == kInsYk2Status) {
        return select(apdu, out);
    }
    if (apdu.ins != kInsConfig) return sw::kInsNotSupported;
    Status s = app_.execute(apdu.p1, apdu.data, out);
    if (s != Status::Ok) {
        return sw::fromStatus(s);
    }
    if (!OtpApplication::isDataCommand(apdu.p1)) {
        uint8_t st[kStatusSize];
        app_.status(st);
        out.bytes(st, sizeof st);
    }
    return sw::kOk;
}

}  // namespace otp
}  // namespace ahsm
