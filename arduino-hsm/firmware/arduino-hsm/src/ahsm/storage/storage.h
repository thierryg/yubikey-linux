// SPDX-License-Identifier: MIT
/**
 * @file storage.h
 * @brief Persistent key-value storage for applet state.
 *
 * Keys are short ASCII paths such as "oath/c/03" or "pgp/do/5F50". Values
 * are small binary records (at most kMaxValue bytes). Secret records are
 * never written in clear: applets store them through SealedStorage
 * (sealed_storage.h), which encrypts and authenticates each record with a
 * key derived inside the secure element.
 *
 * Implementations:
 *  - RamStorage (storage/ram_storage.h): tests and the simulator.
 *  - FileStorage (host/): simulator persistence in a directory.
 *  - KvStoreStorage (firmware/platform/portenta): mbed TDBStore on the
 *    STM32H747 internal flash.
 */
#pragma once

#include "../common/bytes.h"
#include "../common/status.h"

namespace ahsm {

/** Longest key, including the terminating NUL. */
static const size_t kMaxStorageKey = 32;
/** Largest value; a PIV certificate object (3 KiB) plus framing fits. */
static const size_t kMaxStorageValue = 3200;

/** Callback for IStorage::list(); return false to stop iterating. */
typedef bool (*StorageVisitor)(const char* key, void* context);

/** Abstract persistent key-value store. */
class IStorage {
public:
    virtual ~IStorage() = default;

    /**
     * Read @p key into @p out (capacity @p cap), setting @p len.
     * @return NotFound when absent, BufferTooSmall when cap is too small.
     */
    virtual Status get(const char* key, uint8_t* out, size_t cap, size_t& len) = 0;

    /** Create or replace @p key. Must be atomic with respect to power loss. */
    virtual Status put(const char* key, ByteView value) = 0;

    /** Remove @p key. Removing a missing key returns NotFound. */
    virtual Status remove(const char* key) = 0;

    /** @return true when @p key exists. */
    virtual bool exists(const char* key) = 0;

    /** Visit every key starting with @p prefix, in unspecified order. */
    virtual Status list(const char* prefix, StorageVisitor visitor, void* context) = 0;

    /** Remove every key starting with @p prefix ("" wipes everything). */
    virtual Status removePrefix(const char* prefix) = 0;
};

}  // namespace ahsm
