// SPDX-License-Identifier: MIT
/**
 * @file ram_storage.cpp
 * @brief Volatile IStorage over a fixed arena, compacted on removal.
 */
#include "ram_storage.h"

#include "../common/secure.h"

namespace ahsm {

namespace {

/** @return true when @p key is non-empty and fits kMaxStorageKey with its NUL. */
bool validKey(const char* key) {
    if (key == nullptr || key[0] == '\0') return false;
    size_t n = 0;
    while (key[n] != '\0') {
        if (++n >= kMaxStorageKey) return false;
    }
    return true;
}

bool hasPrefix(const char* key, const char* prefix) {
    if (prefix == nullptr) return true;
    return strncmp(key, prefix, strlen(prefix)) == 0;
}

}  // namespace

RamStorage::RamStorage() : entries_(), arena_(), used_(0), failPutAfter_(0) {}

RamStorage::~RamStorage() {
    secureZero(arena_, sizeof arena_);
    secureZero(entries_, sizeof entries_);
}

int RamStorage::find(const char* key) const {
    if (!validKey(key)) return -1;
    for (size_t i = 0; i < kMaxEntries; ++i) {
        if (entries_[i].used && strcmp(entries_[i].key, key) == 0) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

void RamStorage::erase(int index) {
    Entry& e = entries_[index];
    const size_t off = e.offset;
    const size_t len = e.length;
    // Compact: slide everything stored after this value down.
    const size_t tail = used_ - (off + len);
    if (tail != 0) memmove(arena_ + off, arena_ + off + len, tail);
    secureZero(arena_ + used_ - len, len);
    used_ -= len;
    for (size_t i = 0; i < kMaxEntries; ++i) {
        if (entries_[i].used && entries_[i].offset > off) entries_[i].offset -= len;
    }
    secureZero(&e, sizeof e);
}

Status RamStorage::get(const char* key, uint8_t* out, size_t cap, size_t& len) {
    int i = find(key);
    if (i < 0) {
        return validKey(key) ? Status::NotFound : Status::InvalidArgument;
    }
    const Entry& e = entries_[i];
    len = e.length;
    if (cap < e.length) {
        return Status::BufferTooSmall;
    }
    if (e.length != 0) memcpy(out, arena_ + e.offset, e.length);
    return Status::Ok;
}

Status RamStorage::put(const char* key, ByteView value) {
    if (!validKey(key) || value.size() > kMaxStorageValue) {
        return Status::InvalidArgument;
    }
    if (failPutAfter_ > 0 && --failPutAfter_ == 0) {
        return Status::IoError;
    }
    int existing = find(key);
    size_t freeBytes = kCapacity - used_ + (existing >= 0 ? entries_[existing].length : 0);
    if (value.size() > freeBytes) {
        return Status::NoSpace;
    }
    int slot = existing;
    if (slot < 0) {
        for (size_t i = 0; i < kMaxEntries; ++i) {
            if (!entries_[i].used) {
                slot = static_cast<int>(i);
                break;
            }
        }
        if (slot < 0) return Status::NoSpace;
    } else {
        // Replace: wipe and drop the old value (the new one goes at the end).
        erase(slot);
    }
    Entry& e = entries_[slot];
    strncpy(e.key, key, kMaxStorageKey - 1);
    e.key[kMaxStorageKey - 1] = '\0';
    e.offset = used_;
    e.length = value.size();
    e.used = true;
    if (!value.empty()) memmove(arena_ + used_, value.data(), value.size());
    used_ += value.size();
    return Status::Ok;
}

Status RamStorage::remove(const char* key) {
    int i = find(key);
    if (i < 0) return validKey(key) ? Status::NotFound : Status::InvalidArgument;
    erase(i);
    return Status::Ok;
}

bool RamStorage::exists(const char* key) { return find(key) >= 0; }

Status RamStorage::list(const char* prefix, StorageVisitor visitor, void* context) {
    if (visitor == nullptr) return Status::InvalidArgument;
    // Copy the key first: the visitor may remove the entry it is shown.
    char key[kMaxStorageKey];
    for (size_t i = 0; i < kMaxEntries; ++i) {
        if (!entries_[i].used || !hasPrefix(entries_[i].key, prefix)) continue;
        memcpy(key, entries_[i].key, sizeof key);
        if (!visitor(key, context)) break;
    }
    return Status::Ok;
}

Status RamStorage::removePrefix(const char* prefix) {
    for (size_t i = 0; i < kMaxEntries; ++i) {
        if (entries_[i].used && hasPrefix(entries_[i].key, prefix)) {
            erase(static_cast<int>(i));
        }
    }
    return Status::Ok;
}

size_t RamStorage::count() const {
    size_t n = 0;
    for (size_t i = 0; i < kMaxEntries; ++i) n += entries_[i].used ? 1 : 0;
    return n;
}

}  // namespace ahsm
