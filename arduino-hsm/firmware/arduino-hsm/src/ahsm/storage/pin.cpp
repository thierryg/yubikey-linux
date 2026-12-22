// SPDX-License-Identifier: MIT
/**
 * @file pin.cpp
 * @brief PIN slots with a power-loss-safe retry counter (see pin.h).
 */
#include "pin.h"

#include "../common/secure.h"
#include "../crypto/hmac.h"

namespace ahsm {

namespace {

const uint8_t kPinVersion = 0x01;
const size_t kRecordSize = 4 + 16 + 32;
const size_t kMaxName = 16;
/** Longest PIN / passphrase accepted (OpenPGP PW3 may be up to 127). */
const size_t kMaxPin = 255;

uint8_t clampRetries(uint8_t r) { return r < 1 ? 1 : (r > 15 ? 15 : r); }

}  // namespace

PinSlot::PinSlot(SealedStorage& storage, ISecureElement& se, const char* name, uint8_t maxRetries)
    : storage_(storage), se_(se), key_(), defaultMax_(clampRetries(maxRetries)), set_(false),
      maxRetries_(defaultMax_), retries_(defaultMax_), flags_(0), salt_(), hash_() {
    size_t n = name != nullptr ? strlen(name) : 0;
    if (n == 0 || n > kMaxName) {
        key_[0] = '\0';  // Invalid name: every operation returns InvalidArgument.
        return;
    }
    memcpy(key_, "pin/", 4);
    memcpy(key_ + 4, name, n);
    key_[4 + n] = '\0';
}

PinSlot::~PinSlot() {
    secureZero(salt_, sizeof salt_);
    secureZero(hash_, sizeof hash_);
}

Status PinSlot::load() {
    if (key_[0] == '\0') return Status::InvalidArgument;
    uint8_t rec[kRecordSize + 1];
    Wipe wipe(rec, sizeof rec);
    size_t len = 0;
    Status s = storage_.get(key_, rec, sizeof rec, len);
    if (s == Status::NotFound) {
        set_ = false;
        maxRetries_ = retries_ = defaultMax_;
        flags_ = 0;
        secureZero(salt_, sizeof salt_);
        secureZero(hash_, sizeof hash_);
        return Status::Ok;
    }
    if (s == Status::BufferTooSmall) return Status::Corrupted;
    AHSM_TRY(s);
    if (len != kRecordSize || rec[0] != kPinVersion || rec[1] < 1 || rec[1] > 15 || rec[2] > rec[1]) {
        return Status::Corrupted;
    }
    maxRetries_ = rec[1];
    retries_ = rec[2];
    flags_ = rec[3];
    memcpy(salt_, rec + 4, 16);
    memcpy(hash_, rec + 20, 32);
    set_ = true;
    return Status::Ok;
}

Status PinSlot::save() {
    uint8_t rec[kRecordSize];
    Wipe wipe(rec, sizeof rec);
    rec[0] = kPinVersion;
    rec[1] = maxRetries_;
    rec[2] = retries_;
    rec[3] = flags_;
    memcpy(rec + 4, salt_, 16);
    memcpy(rec + 20, hash_, 32);
    return storage_.put(key_, ByteView(rec, sizeof rec));
}

namespace {

/** hash = HMAC-SHA256(deviceDerive("pin", salt), pin). */
Status pinHash(ISecureElement& se, const uint8_t salt[16], ByteView pin, uint8_t out[32]) {
    uint8_t k[32];
    Wipe wipe(k, sizeof k);
    AHSM_TRY(deviceDerive(se, "pin", ByteView(salt, 16), k));
    hmac(HashAlg::Sha256, ByteView(k, sizeof k), pin, out);
    return Status::Ok;
}

}  // namespace

Status PinSlot::set(ByteView pin, uint8_t flags) {
    if (key_[0] == '\0' || pin.size() > kMaxPin) return Status::InvalidArgument;
    uint8_t salt[16];
    uint8_t hash[32];
    Wipe w1(salt, sizeof salt);
    Wipe w2(hash, sizeof hash);
    AHSM_TRY(se_.random(salt, sizeof salt));
    AHSM_TRY(pinHash(se_, salt, pin, hash));

    // Stage the new state, roll back if it cannot be persisted.
    uint8_t oldSalt[16], oldHash[32];
    Wipe w3(oldSalt, sizeof oldSalt);
    Wipe w4(oldHash, sizeof oldHash);
    memcpy(oldSalt, salt_, 16);
    memcpy(oldHash, hash_, 32);
    const bool oldSet = set_;
    const uint8_t oldRetries = retries_, oldFlags = flags_;

    memcpy(salt_, salt, 16);
    memcpy(hash_, hash, 32);
    set_ = true;
    retries_ = maxRetries_;
    flags_ = flags;
    Status s = save();
    if (!ok(s)) {
        memcpy(salt_, oldSalt, 16);
        memcpy(hash_, oldHash, 32);
        set_ = oldSet;
        retries_ = oldRetries;
        flags_ = oldFlags;
    }
    return s;
}

Status PinSlot::verify(ByteView pin) {
    if (key_[0] == '\0') return Status::InvalidArgument;
    if (!set_) return Status::InvalidState;
    if (retries_ == 0) return Status::Blocked;

    // Consume one attempt durably *before* comparing.
    retries_ = static_cast<uint8_t>(retries_ - 1);
    Status s = save();
    if (!ok(s)) {
        retries_ = static_cast<uint8_t>(retries_ + 1);
        return s;
    }

    uint8_t candidate[32];
    Wipe wipe(candidate, sizeof candidate);
    s = pinHash(se_, salt_, pin, candidate);
    if (!ok(s)) return s;  // The attempt stays consumed.
    if (pin.size() > kMaxPin || !ctEqual(candidate, hash_, sizeof hash_)) {
        return Status::AuthFailed;
    }
    retries_ = maxRetries_;
    return save();
}

Status PinSlot::setMaxRetries(uint8_t maxRetries) {
    if (key_[0] == '\0' || maxRetries < 1 || maxRetries > 15) return Status::InvalidArgument;
    if (!set_) {
        // Nothing persisted yet: the budget applies to the next set().
        defaultMax_ = maxRetries_ = retries_ = maxRetries;
        return Status::Ok;
    }
    const uint8_t oldMax = maxRetries_, oldRetries = retries_;
    maxRetries_ = retries_ = maxRetries;
    Status s = save();
    if (!ok(s)) {
        maxRetries_ = oldMax;
        retries_ = oldRetries;
    }
    return s;
}

Status PinSlot::resetRetries() {
    if (key_[0] == '\0') return Status::InvalidArgument;
    if (!set_) return Status::InvalidState;
    const uint8_t old = retries_;
    retries_ = maxRetries_;
    Status s = save();
    if (!ok(s)) retries_ = old;
    return s;
}

Status PinSlot::setFlags(uint8_t flags) {
    if (key_[0] == '\0') return Status::InvalidArgument;
    if (!set_) return Status::InvalidState;
    const uint8_t old = flags_;
    flags_ = flags;
    Status s = save();
    if (!ok(s)) flags_ = old;
    return s;
}

Status PinSlot::erase() {
    if (key_[0] == '\0') return Status::InvalidArgument;
    Status s = storage_.remove(key_);
    if (s != Status::Ok && s != Status::NotFound) return s;
    set_ = false;
    maxRetries_ = retries_ = defaultMax_;
    flags_ = 0;
    secureZero(salt_, sizeof salt_);
    secureZero(hash_, sizeof hash_);
    return Status::Ok;
}

}  // namespace ahsm
