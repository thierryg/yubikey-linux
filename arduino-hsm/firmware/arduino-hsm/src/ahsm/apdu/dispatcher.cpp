// SPDX-License-Identifier: MIT
#include "dispatcher.h"

#include "../common/secure.h"

namespace ahsm {

namespace {
const uint8_t kInsSelect = 0xA4;
const uint8_t kInsGetResponse = 0xC0;
}  // namespace

ApduDispatcher::ApduDispatcher()
    : applets_(), count_(0), selected_(nullptr), chainHeader_(), chaining_(false), chainLen_(0), responseLen_(0),
      responseOff_(0), responseSw_(sw::kOk) {}

bool ApduDispatcher::add(IApplet* applet) {
    if (applet == nullptr || count_ >= kMaxApplets) {
        return false;
    }
    applets_[count_++] = applet;
    return true;
}

void ApduDispatcher::clearChains() {
    chaining_ = false;
    secureZero(chainData_, chainLen_);
    chainLen_ = 0;
    secureZero(response_, responseLen_);
    responseLen_ = 0;
    responseOff_ = 0;
}

void ApduDispatcher::reset() {
    if (selected_ != nullptr) {
        selected_->deselect();
    }
    selected_ = nullptr;
    clearChains();
}

size_t ApduDispatcher::status(uint16_t s, uint8_t* out, size_t cap) {
    if (cap < 2) return 0;
    out[0] = static_cast<uint8_t>(s >> 8);
    out[1] = static_cast<uint8_t>(s);
    return 2;
}

size_t ApduDispatcher::sendPending(uint32_t le, uint8_t* out, size_t cap) {
    size_t remaining = responseLen_ - responseOff_;
    size_t chunk = remaining;
    size_t limit = le == 0 ? 256 : le;
    size_t appletLimit = selected_ != nullptr ? selected_->maxChunk() : 0;
    if (appletLimit != 0 && appletLimit < limit) limit = appletLimit;
    if (cap < 2) return 0;
    if (cap - 2 < limit) limit = cap - 2;
    if (chunk > limit) chunk = limit;
    memcpy(out, response_ + responseOff_, chunk);
    responseOff_ += chunk;
    size_t left = responseLen_ - responseOff_;
    uint16_t s = left > 0 ? sw::moreData(left) : responseSw_;
    if (left == 0) {
        secureZero(response_, responseLen_);
        responseLen_ = responseOff_ = 0;
    }
    return chunk + status(s, out + chunk, cap - chunk);
}

size_t ApduDispatcher::finish(uint16_t s, const uint8_t* data, size_t len, uint32_t le, uint8_t* out, size_t cap) {
    if (data != response_) {
        memmove(response_, data, len);
    }
    responseLen_ = len;
    responseOff_ = 0;
    responseSw_ = s;
    // Error status words carry no data.
    if ((s >> 8) != 0x90 && (s >> 8) != 0x61 && (s >> 8) != 0x62 && (s >> 8) != 0x63) {
        responseLen_ = 0;
    }
    return sendPending(le, out, cap);
}

uint16_t ApduDispatcher::handleSelect(const Apdu& apdu, ByteWriter& w) {
    if (apdu.p1 != 0x04) {
        return sw::kIncorrectP1P2;
    }
    if (apdu.data.size() < 5) {
        return sw::kFileNotFound;
    }
    for (size_t i = 0; i < count_; ++i) {
        IApplet* a = applets_[i];
        if (a->aid().startsWith(apdu.data)) {
            if (selected_ != nullptr && selected_ != a) {
                selected_->deselect();
            }
            selected_ = a;
            return a->select(apdu, w);
        }
    }
    return sw::kFileNotFound;
}

size_t ApduDispatcher::transmit(ByteView command, uint8_t* out, size_t cap) {
    Apdu apdu;
    if (!ok(parseApdu(command, apdu))) {
        clearChains();
        return status(sw::kWrongLength, out, cap);
    }
    if ((apdu.cla & 0x03) != 0) {
        return status(sw::kLogicalChannelNotSupported, out, cap);
    }
    if ((apdu.cla & 0x0C) != 0 && apdu.cla != 0x84) {
        return status(sw::kSecureMessagingNotSupported, out, cap);
    }

    // Response chaining: GET RESPONSE or the applet's own instruction.
    bool fetch = apdu.ins == kInsGetResponse ||
                 (selected_ != nullptr && selected_->sendRemainingIns() != 0 && apdu.ins == selected_->sendRemainingIns());
    if (fetch) {
        if (responseOff_ < responseLen_) {
            return sendPending(apdu.hasLe ? apdu.le : 0, out, cap);
        }
        if (apdu.ins == kInsGetResponse) {
            return status(sw::kConditionsNotSatisfied, out, cap);
        }
        // Not a pending response: let the applet handle the instruction.
    }
    // Any other command abandons an unfinished response.
    if (!fetch && responseLen_ != 0) {
        secureZero(response_, responseLen_);
        responseLen_ = responseOff_ = 0;
    }

    // Command chaining.
    if (chaining_) {
        bool sameCommand = (apdu.cla & ~0x10) == (chainHeader_[0] & ~0x10) && apdu.ins == chainHeader_[1] &&
                           apdu.p1 == chainHeader_[2] && apdu.p2 == chainHeader_[3];
        if (!sameCommand) {
            clearChains();
            if (apdu.chained()) {
                return status(sw::kLastCommandOfChainExpected, out, cap);
            }
        }
    }
    if (apdu.chained() || chaining_) {
        if (chainLen_ + apdu.data.size() > sizeof chainData_) {
            clearChains();
            return status(sw::kWrongLength, out, cap);
        }
        memcpy(chainData_ + chainLen_, apdu.data.data(), apdu.data.size());
        chainLen_ += apdu.data.size();
        if (apdu.chained()) {
            if (!chaining_) {
                chainHeader_[0] = apdu.cla;
                chainHeader_[1] = apdu.ins;
                chainHeader_[2] = apdu.p1;
                chainHeader_[3] = apdu.p2;
                chaining_ = true;
            }
            return status(sw::kOk, out, cap);
        }
        apdu.data = ByteView(chainData_, chainLen_);
        apdu.cla = static_cast<uint8_t>(apdu.cla & ~0x10);
        chaining_ = false;
    }

    ByteWriter w(response_, sizeof response_);
    uint16_t s;
    // SELECT by DF name is INS A4 with P1 04. Some applets reuse INS A4 for
    // their own command once selected (YKOATH CALCULATE ALL: P1 00), so an
    // A4 with another P1 goes to the selected applet when there is one.
    if (apdu.ins == kInsSelect && (apdu.cla & 0x80) == 0 && (apdu.p1 == 0x04 || selected_ == nullptr)) {
        s = handleSelect(apdu, w);
    } else if (selected_ == nullptr) {
        s = sw::kConditionsNotSatisfied;
    } else {
        s = selected_->process(apdu, w);
    }
    // Wipe the reassembled command (may hold a PIN or key material).
    if (chainLen_ != 0) {
        secureZero(chainData_, chainLen_);
        chainLen_ = 0;
    }
    if (!w.ok()) {
        secureZero(response_, sizeof response_);
        return status(sw::kUnknown, out, cap);
    }
    uint32_t le = apdu.hasLe ? apdu.le : (apdu.extended ? 65536 : 256);
    return finish(s, response_, w.size(), le, out, cap);
}

}  // namespace ahsm
