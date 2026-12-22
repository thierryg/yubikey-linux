// SPDX-License-Identifier: MIT
/**
 * @file ctap2_util.h
 * @brief Small parsing helpers shared by the CTAP2 command handlers.
 */
#pragma once

#include "cbor.h"
#include "ctap_defs.h"

namespace ahsm {
namespace fido {

/** Require a byte string. @return err::kOk or kCborUnexpectedType. */
inline uint8_t getBytes(const CborItem& item, ByteView& out) {
    if (item.type != CborType::Bytes) return err::kCborUnexpectedType;
    out = item.data;
    return err::kOk;
}

/** Cut UTF-8 text to at most @p max bytes without splitting a code point. */
inline ByteView truncateUtf8(ByteView s, size_t max) {
    if (s.size() <= max) return s;
    size_t n = max;
    while (n > 0 && (s[n] & 0xC0) == 0x80) --n;  // s[n] is the first byte dropped.
    return s.sub(0, n);
}

/** The "options" map of makeCredential / getAssertion. */
struct Options {
    bool rk = false;
    bool hasRk = false;
    bool up = true;
    bool hasUp = false;
    bool uv = false;
    bool hasUv = false;
};

/**
 * Parse an options map; unknown options are ignored, known ones must be
 * booleans. @return err::kOk or kCborUnexpectedType.
 */
inline uint8_t parseOptions(const CborItem& map, Options& o) {
    if (map.type != CborType::Map) return err::kCborUnexpectedType;
    CborIterator it(map);
    CborItem k, v;
    while (it.nextPair(k, v)) {
        bool* value = nullptr;
        bool* has = nullptr;
        if (k.textEquals("rk")) {
            value = &o.rk;
            has = &o.hasRk;
        } else if (k.textEquals("up")) {
            value = &o.up;
            has = &o.hasUp;
        } else if (k.textEquals("uv")) {
            value = &o.uv;
            has = &o.hasUv;
        } else {
            continue;
        }
        if (!v.isBool()) return err::kCborUnexpectedType;
        *value = v.boolValue();
        *has = true;
    }
    return err::kOk;
}

/**
 * Parse a PublicKeyCredentialDescriptor {"id": bytes, "type": text}.
 * @param isPublicKey false for other credential types (to be ignored).
 */
inline uint8_t parseDescriptor(const CborItem& d, ByteView& id, bool& isPublicKey) {
    if (d.type != CborType::Map) return err::kCborUnexpectedType;
    CborItem idItem, typeItem;
    if (cborMapGet(d, "id", idItem) != Status::Ok || cborMapGet(d, "type", typeItem) != Status::Ok) {
        return err::kMissingParameter;
    }
    if (idItem.type != CborType::Bytes || typeItem.type != CborType::Text) return err::kCborUnexpectedType;
    id = idItem.data;
    isPublicKey = typeItem.textEquals("public-key");
    return err::kOk;
}

}  // namespace fido
}  // namespace ahsm
