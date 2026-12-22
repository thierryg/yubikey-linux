/*
 * API STUB FOR HOST SYNTAX CHECKING ONLY -- never linked, never run.
 * Signatures copied from mbed-os storage/kvstore/include/kvstore/KVStore.h
 * and storage/kvstore/tdbstore/include/tdbstore/TDBStore.h (ArduinoCore-mbed
 * copy), reduced to what kv_storage uses.
 */
#pragma once
#include <stddef.h>
#include <stdint.h>

#include "FlashIAPBlockDevice.h"
#include "mbed_error.h"

namespace mbed {
class KVStore {
public:
    enum create_flags {
        WRITE_ONCE_FLAG = (1 << 0),
        REQUIRE_CONFIDENTIALITY_FLAG = (1 << 1),
        RESERVED_FLAG = (1 << 2),
        REQUIRE_REPLAY_PROTECTION_FLAG = (1 << 3),
    };
    static const uint32_t MAX_KEY_SIZE = 128;
    typedef struct _opaque_key_iterator *iterator_t;
    typedef struct info {
        size_t size;
        uint32_t flags;
    } info_t;
    virtual ~KVStore() {}
    virtual int init() = 0;
    virtual int deinit() = 0;
    virtual int reset() = 0;
    virtual int set(const char *key, const void *buffer, size_t size, uint32_t create_flags) = 0;
    virtual int get(const char *key, void *buffer, size_t buffer_size, size_t *actual_size = NULL,
                    size_t offset = 0) = 0;
    virtual int get_info(const char *key, info_t *info = NULL) = 0;
    virtual int remove(const char *key) = 0;
    virtual int iterator_open(iterator_t *it, const char *prefix = NULL) = 0;
    virtual int iterator_next(iterator_t it, char *key, size_t key_size) = 0;
    virtual int iterator_close(iterator_t it) = 0;
};

class TDBStore : public KVStore {
public:
    TDBStore(BlockDevice *bd);
    virtual ~TDBStore();
    virtual int init();
    virtual int deinit();
    virtual int reset();
    virtual int set(const char *key, const void *buffer, size_t size, uint32_t create_flags);
    virtual int get(const char *key, void *buffer, size_t buffer_size, size_t *actual_size = NULL,
                    size_t offset = 0);
    virtual int get_info(const char *key, info_t *info);
    virtual int remove(const char *key);
    virtual int iterator_open(iterator_t *it, const char *prefix = NULL);
    virtual int iterator_next(iterator_t it, char *key, size_t key_size);
    virtual int iterator_close(iterator_t it);
};
}  // namespace mbed
