// SPDX-License-Identifier: MIT
#include "vpcd_codec.h"

namespace ahsm {
namespace host {

void VpcdDecoder::feed(const uint8_t* data, size_t len) { buf_.insert(buf_.end(), data, data + len); }

bool VpcdDecoder::next(std::vector<uint8_t>& payload) {
    if (buf_.size() < 2) return false;
    size_t n = static_cast<size_t>(buf_[0]) << 8 | buf_[1];
    if (buf_.size() < 2 + n) return false;
    payload.assign(buf_.begin() + 2, buf_.begin() + 2 + static_cast<long>(n));
    buf_.erase(buf_.begin(), buf_.begin() + 2 + static_cast<long>(n));
    return true;
}

VpcdKind vpcdClassify(const std::vector<uint8_t>& p) {
    if (p.size() == 1) {
        switch (p[0]) {
            case 0x00: return VpcdKind::PowerOff;
            case 0x01: return VpcdKind::PowerOn;
            case 0x02: return VpcdKind::Reset;
            case 0x04: return VpcdKind::GetAtr;
            default: return VpcdKind::Invalid;
        }
    }
    return p.size() >= 4 ? VpcdKind::Apdu : VpcdKind::Invalid;
}

std::vector<uint8_t> vpcdEncode(const uint8_t* data, size_t len) {
    if (len > 0xFFFF) len = 0;
    std::vector<uint8_t> out;
    out.reserve(len + 2);
    out.push_back(static_cast<uint8_t>(len >> 8));
    out.push_back(static_cast<uint8_t>(len));
    out.insert(out.end(), data, data + len);
    return out;
}

}  // namespace host
}  // namespace ahsm
