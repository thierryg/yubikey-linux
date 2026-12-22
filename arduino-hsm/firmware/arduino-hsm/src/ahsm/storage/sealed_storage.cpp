// SPDX-License-Identifier: MIT
/**
 * @file sealed_storage.cpp
 * @brief Encrypt-then-MAC records (AES-256-CBC + truncated HMAC-SHA256).
 *
 * See sealed_storage.h for the record format. The working buffer is a
 * file-scope static (the M7 stack is small and kMaxStorageValue is 3 KiB);
 * SealedStorage is therefore not reentrant, like the rest of the firmware.
 */
#include "sealed_storage.h"

#include "../common/secure.h"
#include "../crypto/cipher.h"
#include "../crypto/hmac.h"

namespace ahsm {

namespace {

const uint8_t kVersion = 0x01;
const size_t kNonceSize = 16;
const size_t kTagSize = 16;
const size_t kHeaderSize = 1 + kNonceSize;

/** Raw record being sealed or opened. */
uint8_t g_record[kMaxStorageValue];

/** Largest label + context accepted by deviceDerive(). */
const size_t kMaxDeriveInput = 512;
uint8_t g_derive[kMaxDeriveInput];

void computeTag(const uint8_t macKey[32], const char* key, ByteView nonceAndCt, uint8_t tag[kTagSize]) {
    uint8_t full[32];
    Hmac h(HashAlg::Sha256, ByteView(macKey, 32));
    h.update(ByteView(&kVersion, 1));
    h.update(ByteView::fromString(key));
    h.update(nonceAndCt);
    h.finish(full);
    memcpy(tag, full, kTagSize);
    secureZero(full, sizeof full);
}

}  // namespace

Status deviceDerive(ISecureElement& se, const char* label, ByteView context, uint8_t out[32]) {
    ByteWriter w(g_derive, sizeof g_derive);
    w.bytes(ByteView::fromString("ahsm/"));
    w.bytes(ByteView::fromString(label));
    w.bytes(context);
    if (!w.ok()) {
        return Status::InvalidArgument;
    }
    Status s = se.hmacSha256(oid::kDeviceMaster, w.view(), out);
    secureZero(g_derive, w.size());
    return s;
}

SealedStorage::SealedStorage(IStorage& storage, ISecureElement& se) : storage_(storage), se_(se) {}

Status SealedStorage::begin() {
    if (se_.exists(oid::kDeviceMaster)) {
        return se_.typeOf(oid::kDeviceMaster) == KeyType::HmacKey ? Status::Ok : Status::Corrupted;
    }
    return se_.generate(oid::kDeviceMaster, KeyType::HmacKey);
}

Status SealedStorage::deriveKeys(uint8_t encKey[32], uint8_t macKey[32]) {
    Status s = deviceDerive(se_, "sealed/enc", ByteView(), encKey);
    if (ok(s)) s = deviceDerive(se_, "sealed/mac", ByteView(), macKey);
    if (!ok(s)) {
        secureZero(encKey, 32);
        secureZero(macKey, 32);
    }
    return s;
}

Status SealedStorage::put(const char* key, ByteView value) {
    if (key == nullptr || value.size() > kMaxValue) {
        return Status::InvalidArgument;
    }
    uint8_t encKey[32];
    uint8_t macKey[32];
    Wipe wipeEnc(encKey, sizeof encKey);
    Wipe wipeMac(macKey, sizeof macKey);

    const size_t pad = 16 - (value.size() % 16);
    const size_t ctLen = value.size() + pad;
    const size_t total = kHeaderSize + ctLen + kTagSize;

    g_record[0] = kVersion;
    uint8_t* nonce = g_record + 1;
    uint8_t* ct = g_record + kHeaderSize;
    AHSM_TRY(se_.random(nonce, kNonceSize));
    AHSM_TRY(deriveKeys(encKey, macKey));

    if (!value.empty()) memmove(ct, value.data(), value.size());
    memset(ct + value.size(), static_cast<int>(pad), pad);  // PKCS#7.
    Status s = cbc(CipherAlg::Aes256, ByteView(encKey, 32), true, nonce, ct, ct, ctLen);
    if (ok(s)) {
        computeTag(macKey, key, ByteView(nonce, kNonceSize + ctLen), ct + ctLen);
        s = storage_.put(key, ByteView(g_record, total));
    }
    secureZero(g_record, total);
    return s;
}

Status SealedStorage::get(const char* key, uint8_t* out, size_t cap, size_t& len) {
    if (key == nullptr) {
        return Status::InvalidArgument;
    }
    size_t rawLen = 0;
    Status s = storage_.get(key, g_record, sizeof g_record, rawLen);
    if (s == Status::BufferTooSmall) {
        return Status::Corrupted;  // Larger than anything put() writes.
    }
    AHSM_TRY(s);
    if (rawLen < kHeaderSize + 16 + kTagSize || (rawLen - kHeaderSize - kTagSize) % 16 != 0 ||
        g_record[0] != kVersion) {
        secureZero(g_record, rawLen);
        return Status::Corrupted;
    }
    const size_t ctLen = rawLen - kHeaderSize - kTagSize;
    uint8_t* nonce = g_record + 1;
    uint8_t* ct = g_record + kHeaderSize;

    uint8_t encKey[32];
    uint8_t macKey[32];
    Wipe wipeEnc(encKey, sizeof encKey);
    Wipe wipeMac(macKey, sizeof macKey);
    s = deriveKeys(encKey, macKey);
    if (!ok(s)) {
        secureZero(g_record, rawLen);
        return s;
    }

    uint8_t tag[kTagSize];
    computeTag(macKey, key, ByteView(nonce, kNonceSize + ctLen), tag);
    if (!ctEqual(tag, ct + ctLen, kTagSize)) {
        secureZero(g_record, rawLen);
        return Status::Corrupted;
    }
    // The IV is copied because decryption happens in place right after it.
    uint8_t iv[16];
    memcpy(iv, nonce, sizeof iv);
    s = cbc(CipherAlg::Aes256, ByteView(encKey, 32), false, iv, ct, ct, ctLen);
    if (ok(s)) {
        uint8_t pad = ct[ctLen - 1];
        bool padOk = pad >= 1 && pad <= 16;
        for (size_t i = 0; padOk && i < pad; ++i) padOk = ct[ctLen - 1 - i] == pad;
        if (!padOk) {
            s = Status::Corrupted;  // Authentic but malformed: a bug, not an attack.
        } else {
            len = ctLen - pad;
            if (cap < len) {
                s = Status::BufferTooSmall;
            } else if (len != 0) {
                memcpy(out, ct, len);
            }
        }
    }
    secureZero(g_record, rawLen);
    return s;
}

}  // namespace ahsm
