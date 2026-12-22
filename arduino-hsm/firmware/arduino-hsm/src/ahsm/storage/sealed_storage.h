// SPDX-License-Identifier: MIT
/**
 * @file sealed_storage.h
 * @brief Authenticated encryption of records kept in flash.
 *
 * Record format (version 1):
 *
 *     01 || nonce(16) || AES-256-CBC(encKey, nonce, pad(value)) || tag(16)
 *
 * with PKCS#7 padding and tag = first 16 bytes of
 * HMAC-SHA256(macKey, 01 || key-name || nonce || ciphertext), so a record
 * cannot be moved to another key name. encKey and macKey are derived by
 * HMAC-SHA256 inside the secure element (object oid::kDeviceMaster) from a
 * fixed label; they exist in MCU RAM only while a record is processed.
 *
 * This protects secrets at rest in the STM32 flash (OATH seeds, OTP AES
 * keys, discoverable credential metadata, PIN hashes) against an attacker
 * who dumps the flash but cannot query the SE050 through the firmware.
 */
#pragma once

#include "../se/secure_element.h"
#include "storage.h"

namespace ahsm {

class SealedStorage {
public:
    /** Bytes added to a value by sealing (version, nonce, padding, tag). */
    static const size_t kOverhead = 1 + 16 + 16 + 16;
    /** Largest value that can be sealed. */
    static const size_t kMaxValue = kMaxStorageValue - kOverhead;

    SealedStorage(IStorage& storage, ISecureElement& se);

    /** Create the device master key in the SE if missing. */
    Status begin();

    Status get(const char* key, uint8_t* out, size_t cap, size_t& len);
    Status put(const char* key, ByteView value);
    Status remove(const char* key) { return storage_.remove(key); }
    bool exists(const char* key) { return storage_.exists(key); }
    IStorage& raw() { return storage_; }

private:
    Status deriveKeys(uint8_t encKey[32], uint8_t macKey[32]);

    IStorage& storage_;
    ISecureElement& se_;
};

/**
 * Derive a 32-byte secret bound to the device: HMAC-SHA256 in the SE
 * (oid::kDeviceMaster) over "ahsm/" || label || context. Used for FIDO
 * credential key derivation and wrapping.
 */
Status deviceDerive(ISecureElement& se, const char* label, ByteView context, uint8_t out[32]);

}  // namespace ahsm
