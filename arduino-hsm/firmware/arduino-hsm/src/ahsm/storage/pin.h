// SPDX-License-Identifier: MIT
/**
 * @file pin.h
 * @brief PIN / password slots with persistent retry counters.
 *
 * Shared by FIDO2 (clientPin), OpenPGP (PW1, PW3, resetting code) and PIV
 * (PIN, PUK). Each slot is one sealed record "pin/<name>" holding:
 *
 *     version(1) | maxRetries(1) | retries(1) | flags(1) | salt(16) | hash(32)
 *
 * hash = HMAC-SHA256(deviceDerive("pin", salt), pin). The retry counter is
 * decremented and persisted *before* the comparison, and restored only on
 * success, so cutting the power during verification cannot be used to
 * get unlimited attempts.
 */
#pragma once

#include "sealed_storage.h"

namespace ahsm {

class PinSlot {
public:
    /**
     * @param name       record name (at most 16 characters).
     * @param maxRetries default retry budget for a fresh slot (1-15).
     */
    PinSlot(SealedStorage& storage, ISecureElement& se, const char* name, uint8_t maxRetries);
    /** Wipes the cached salt and hash. */
    ~PinSlot();

    /** Load state from storage. Absent record = PIN not set. */
    Status load();

    bool isSet() const { return set_; }
    uint8_t retries() const { return retries_; }
    uint8_t maxRetries() const { return maxRetries_; }
    bool blocked() const { return set_ && retries_ == 0; }
    /** Application flags stored with the PIN (e.g. "default PIN not changed"). */
    uint8_t flags() const { return flags_; }

    /** Set or replace the PIN and reset the retry counter to the maximum. */
    Status set(ByteView pin, uint8_t flags = 0);

    /**
     * Compare @p pin with the stored one.
     * @return Ok, AuthFailed (one retry consumed), Blocked (no retries left,
     *         nothing compared) or InvalidState (no PIN set).
     */
    Status verify(ByteView pin);

    /**
     * Change the retry budget and reset the counter (PIV SET PIN RETRIES).
     * On a slot without a PIN the budget is kept for the next set().
     * @return InvalidArgument unless 1 <= maxRetries <= 15.
     */
    Status setMaxRetries(uint8_t maxRetries);

    /** Reset the counter to the maximum without changing the PIN. */
    Status resetRetries();

    /** Update the application flags. */
    Status setFlags(uint8_t flags);

    /** Delete the slot (factory reset of the owning applet). */
    Status erase();

private:
    Status save();

    SealedStorage& storage_;
    ISecureElement& se_;
    char key_[24];
    uint8_t defaultMax_;
    bool set_;
    uint8_t maxRetries_;
    uint8_t retries_;
    uint8_t flags_;
    uint8_t salt_[16];
    uint8_t hash_[32];
};

}  // namespace ahsm
