// SPDX-License-Identifier: MIT
/**
 * @file kv_storage.cpp
 * @brief TDBStore-backed ahsm::IStorage (see kv_storage.h for the flash map).
 */
#if defined(ARDUINO_PORTENTA_H7_M7)

#include "kv_storage.h"

#include <mbed_error.h>
#include <stdint.h>
#include <string.h>

#include "../ahsm/common/secure.h"
#include "board_config.h"

using ahsm::ByteView;
using ahsm::Status;

// Linker symbols of the Portenta M7 linker script (__etext, __data_start__,
// __data_end__) are declared by mbed's drivers/FlashIAP.h, included through
// FlashIAPBlockDevice.h.

namespace portenta {

namespace {

/**
 * Slack after __etext + .data for the other load images placed in flash
 * after them (.dtcm and the RAM_D2 sections, "AT> FLASH").
 */
const uint32_t kImageTailMargin = 16 * 1024;
/** Keys removed per iterator pass in removePrefix(). */
const size_t kRemoveBatch = 16;

char g_keys[kRemoveBatch][ahsm::kMaxStorageKey];

}  // namespace

KvStoreStorage::KvStoreStorage()
    : bd_(config::kKvFlashStart, config::kKvFlashSize), store_(&bd_), ready_(false) {}

Status KvStoreStorage::mapError(int err) {
    if (err == MBED_SUCCESS) return Status::Ok;
    switch (MBED_GET_ERROR_CODE(err)) {
        case MBED_ERROR_CODE_ITEM_NOT_FOUND: return Status::NotFound;
        case MBED_ERROR_CODE_MEDIA_FULL: return Status::NoSpace;
        case MBED_ERROR_CODE_INVALID_ARGUMENT:
        case MBED_ERROR_CODE_INVALID_SIZE: return Status::InvalidArgument;
        case MBED_ERROR_CODE_INVALID_DATA_DETECTED: return Status::Corrupted;
        case MBED_ERROR_CODE_WRITE_PROTECTED: return Status::Denied;
        default: return Status::IoError;
    }
}

bool KvStoreStorage::validKey(const char* key) {
    if (key == nullptr) return false;
    size_t n = strnlen(key, ahsm::kMaxStorageKey);
    // KVStore::is_valid_key forbids these characters; also enforce the ahsm limit.
    return n > 0 && n < ahsm::kMaxStorageKey && strpbrk(key, " */?:;\"|<>\\") == nullptr;
}

Status KvStoreStorage::begin() {
    if (ready_) return Status::Ok;
    const uintptr_t etext = reinterpret_cast<uintptr_t>(&__etext);
    const uintptr_t dataSize = reinterpret_cast<uintptr_t>(&__data_end__) - reinterpret_cast<uintptr_t>(&__data_start__);
    if (etext + dataSize + kImageTailMargin > config::kKvFlashStart) {
        return Status::InvalidState;  // the sketch would be erased by the store (wrong split?)
    }
    if (bd_.init() != 0) return Status::IoError;
    int err = store_.init();
    if (err != MBED_SUCCESS) {
        // Unformatted or unrecoverable area: start from an empty store.
        err = store_.reset();
        if (err == MBED_SUCCESS) err = store_.init();
    }
    if (err != MBED_SUCCESS) return mapError(err);
    ready_ = true;
    return Status::Ok;
}

Status KvStoreStorage::format() {
    if (!ready_) return Status::InvalidState;
    return mapError(store_.reset());
}

Status KvStoreStorage::get(const char* key, uint8_t* out, size_t cap, size_t& len) {
    if (!ready_) return Status::InvalidState;
    if (!validKey(key)) return Status::InvalidArgument;
    mbed::KVStore::info_t info;
    AHSM_TRY(mapError(store_.get_info(key, &info)));
    if (info.size > cap) return Status::BufferTooSmall;
    size_t actual = 0;
    Status s = mapError(store_.get(key, out, cap, &actual));
    if (s != Status::Ok) {
        ahsm::secureZero(out, cap);
        return s;
    }
    if (actual != info.size) {
        ahsm::secureZero(out, cap);
        return Status::Corrupted;
    }
    len = actual;
    return Status::Ok;
}

Status KvStoreStorage::put(const char* key, ByteView value) {
    if (!ready_) return Status::InvalidState;
    if (!validKey(key) || value.size() > ahsm::kMaxStorageValue) return Status::InvalidArgument;
    // TDBStore::set is atomic: the new record becomes visible only once
    // fully written (old one kept on power loss).
    return mapError(store_.set(key, value.data(), value.size(), 0));
}

Status KvStoreStorage::remove(const char* key) {
    if (!ready_) return Status::InvalidState;
    if (!validKey(key)) return Status::InvalidArgument;
    return mapError(store_.remove(key));
}

bool KvStoreStorage::exists(const char* key) {
    if (!ready_ || !validKey(key)) return false;
    mbed::KVStore::info_t info;
    return store_.get_info(key, &info) == MBED_SUCCESS;
}

Status KvStoreStorage::list(const char* prefix, ahsm::StorageVisitor visitor, void* context) {
    if (!ready_) return Status::InvalidState;
    if (visitor == nullptr) return Status::InvalidArgument;
    mbed::KVStore::iterator_t it;
    const char* pfx = (prefix != nullptr && prefix[0] != '\0') ? prefix : nullptr;
    AHSM_TRY(mapError(store_.iterator_open(&it, pfx)));
    char key[ahsm::kMaxStorageKey + 1];
    Status result = Status::Ok;
    for (;;) {
        int err = store_.iterator_next(it, key, sizeof(key));
        if (err != MBED_SUCCESS) {
            Status s = mapError(err);
            if (s != Status::NotFound) result = s;  // NotFound = end of iteration
            break;
        }
        if (!visitor(key, context)) break;
    }
    store_.iterator_close(it);
    return result;
}

Status KvStoreStorage::removePrefix(const char* prefix) {
    if (!ready_) return Status::InvalidState;
    const char* pfx = (prefix != nullptr && prefix[0] != '\0') ? prefix : nullptr;
    // Collect a batch with the iterator closed before removing, so removal
    // never races an open iterator; repeat until nothing matches.
    for (;;) {
        size_t n = 0;
        mbed::KVStore::iterator_t it;
        AHSM_TRY(mapError(store_.iterator_open(&it, pfx)));
        while (n < kRemoveBatch) {
            int err = store_.iterator_next(it, g_keys[n], sizeof(g_keys[n]));
            if (err != MBED_SUCCESS) break;
            ++n;
        }
        store_.iterator_close(it);
        if (n == 0) return Status::Ok;
        for (size_t i = 0; i < n; ++i) {
            Status s = mapError(store_.remove(g_keys[i]));
            if (s != Status::Ok && s != Status::NotFound) return s;
        }
    }
}

}  // namespace portenta

#endif  // ARDUINO_PORTENTA_H7_M7
