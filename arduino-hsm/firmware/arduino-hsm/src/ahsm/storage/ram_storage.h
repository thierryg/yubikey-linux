// SPDX-License-Identifier: MIT
/**
 * @file ram_storage.h
 * @brief Volatile IStorage with a fixed arena (tests, simulator, fallback).
 *
 * No heap: entries live in a static arena of kCapacity bytes. Values are
 * wiped when removed or replaced.
 */
#pragma once

#include "storage.h"

namespace ahsm {

class RamStorage : public IStorage {
public:
    static const size_t kMaxEntries = 256;
    static const size_t kCapacity = 192 * 1024;

    RamStorage();
    ~RamStorage() override;

    Status get(const char* key, uint8_t* out, size_t cap, size_t& len) override;
    Status put(const char* key, ByteView value) override;
    Status remove(const char* key) override;
    bool exists(const char* key) override;
    Status list(const char* prefix, StorageVisitor visitor, void* context) override;
    Status removePrefix(const char* prefix) override;

    /** Number of stored entries. */
    size_t count() const;
    /** Bytes used in the arena (after compaction). */
    size_t used() const { return used_; }

    /** Test hook: when > 0, the n-th next put() fails with IoError. */
    void failPutAfter(int n) { failPutAfter_ = n; }

private:
    struct Entry {
        char key[kMaxStorageKey];
        size_t offset;
        size_t length;
        bool used;
    };
    int find(const char* key) const;
    void erase(int index);

    Entry entries_[kMaxEntries];
    uint8_t arena_[kCapacity];
    size_t used_;
    int failPutAfter_;
};

}  // namespace ahsm
