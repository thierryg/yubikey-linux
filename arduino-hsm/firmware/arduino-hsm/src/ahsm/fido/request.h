// SPDX-License-Identifier: MIT
/**
 * @file request.h
 * @brief Helpers to read CTAP2 request maps (integer keys 1..N).
 *
 * Unknown keys are ignored (CTAP 2.1 §6: "authenticators MUST ignore
 * unknown keys"), duplicate keys are rejected as invalid CBOR.
 */
#pragma once

#include "cbor.h"
#include "ctap_defs.h"

namespace ahsm {
namespace fido {

/** Decoded top-level request map with integer keys 1..N. */
template <size_t N>
class RequestMap {
public:
    RequestMap() {
        for (size_t i = 0; i <= N; ++i) present_[i] = false;
    }

    /** @return err::kOk, kCborUnexpectedType (not a map) or kInvalidCbor (duplicates). */
    uint8_t parse(const CborItem& map) {
        if (map.type != CborType::Map) return err::kCborUnexpectedType;
        CborIterator it(map);
        CborItem k, v;
        while (it.nextPair(k, v)) {
            int64_t key = 0;
            if (!k.toInt(key) || key < 1 || key > static_cast<int64_t>(N)) continue;
            size_t i = static_cast<size_t>(key);
            if (present_[i]) return err::kInvalidCbor;
            present_[i] = true;
            items_[i] = v;
        }
        return err::kOk;
    }

    bool has(size_t key) const { return key <= N && present_[key]; }
    const CborItem& get(size_t key) const { return items_[key]; }
    /** Pointer to the item, or nullptr when absent. */
    const CborItem* find(size_t key) const { return has(key) ? &items_[key] : nullptr; }

private:
    CborItem items_[N + 1];
    bool present_[N + 1];
};

/** Decode a whole request buffer into @p out. @return err::kOk or kInvalidCbor. */
inline uint8_t decodeRequest(ByteView in, CborItem& out) {
    return cborDecode(in, out) == Status::Ok ? err::kOk : err::kInvalidCbor;
}

/** Map an internal Status from storage / SE to a CTAP status code. */
inline uint8_t ctapError(Status s) {
    switch (s) {
        case Status::Ok:
            return err::kOk;
        case Status::NoSpace:
            return err::kKeyStoreFull;
        case Status::Timeout:
            return err::kUserActionTimeout;
        case Status::Cancelled:
            return err::kKeepaliveCancel;
        case Status::InvalidArgument:
            return err::kInvalidParameter;
        case Status::NotSupported:
            return err::kUnsupportedAlgorithm;
        default:
            return err::kOther;
    }
}

}  // namespace fido
}  // namespace ahsm
