// SPDX-License-Identifier: MIT
#include "slot_config.h"

#include <string.h>

#include "../common/secure.h"

namespace ahsm {
namespace otp {

bool allZero(const uint8_t* p, size_t n) {
    uint8_t acc = 0;
    for (size_t i = 0; i < n; ++i) acc = static_cast<uint8_t>(acc | p[i]);
    return acc == 0;
}

Status SlotConfig::parse(ByteView raw, SlotConfig& out) {
    if (raw.size() != kConfigSize || !crcOk(raw)) return Status::InvalidArgument;
    ByteReader r(raw);
    r.copy(out.fixed, kFixedSize);
    r.copy(out.uid, kUidSize);
    r.copy(out.key, kKeySize);
    r.copy(out.accCode, kAccCodeSize);
    out.fixedSize = r.u8();
    out.extFlags = r.u8();
    out.tktFlags = r.u8();
    out.cfgFlags = r.u8();
    if (!r.ok() || out.fixedSize > kFixedSize) {
        out.wipe();
        return Status::InvalidArgument;
    }
    return Status::Ok;
}

void SlotConfig::serialize(uint8_t out[kConfigSize]) const {
    ByteWriter w(out, kConfigSize);
    w.bytes(fixed, kFixedSize);
    w.bytes(uid, kUidSize);
    w.bytes(key, kKeySize);
    w.bytes(accCode, kAccCodeSize);
    w.u8(fixedSize);
    w.u8(extFlags);
    w.u8(tktFlags);
    w.u8(cfgFlags);
    w.u16(0);
    uint16_t crc = static_cast<uint16_t>(~crc16(w.view()));
    w.u8(static_cast<uint8_t>(crc));
    w.u8(static_cast<uint8_t>(crc >> 8));
}

SlotMode SlotConfig::mode() const {
    if ((tktFlags & kTktChalResp) != 0) {
        if ((cfgFlags & kCfgChalHmac) == kCfgChalHmac) return SlotMode::ChalRespHmac;
        if ((cfgFlags & kCfgChalYubico) != 0) return SlotMode::ChalRespYubico;
        return SlotMode::OathHotp;
    }
    if ((cfgFlags & kCfgStaticTicket) != 0) return SlotMode::StaticTicket;
    if ((cfgFlags & kCfgShortTicket) != 0) return SlotMode::StaticPassword;
    return SlotMode::YubicoOtp;
}

bool SlotConfig::touchTriggered() const {
    SlotMode m = mode();
    return m != SlotMode::ChalRespHmac && m != SlotMode::ChalRespYubico;
}

bool SlotConfig::hasAccessCode() const { return !allZero(accCode, kAccCodeSize); }

void SlotConfig::wipe() { secureZero(this, sizeof *this); }

}  // namespace otp
}  // namespace ahsm
