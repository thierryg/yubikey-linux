// SPDX-License-Identifier: MIT
/**
 * @file file_storage.h
 * @brief IStorage backed by a directory: one file per key (simulator).
 *
 * Each key is stored in `<dir>/<hex(key)>`; hex encoding keeps keys such
 * as "oath/c/03" valid as file names. put() writes `<dir>/.tmp-<hex>`,
 * flushes it with fsync() and renames it over the final name, so a record
 * is either the old or the new value after a crash (POSIX rename is
 * atomic). Values are stored as-is: secret records must go through
 * SealedStorage like on the device.
 */
#pragma once

#include <string>

#include "ahsm/storage/storage.h"

namespace ahsm {
namespace host {

class FileStorage : public IStorage {
public:
    /** Use (and create if needed, one level) directory @p dir. */
    explicit FileStorage(const std::string& dir);

    /** @return true when the directory exists and is usable. */
    bool ready() const { return ready_; }
    const std::string& directory() const { return dir_; }

    Status get(const char* key, uint8_t* out, size_t cap, size_t& len) override;
    Status put(const char* key, ByteView value) override;
    Status remove(const char* key) override;
    bool exists(const char* key) override;
    Status list(const char* prefix, StorageVisitor visitor, void* context) override;
    Status removePrefix(const char* prefix) override;

    /** Hex file name for @p key ("" when the key is invalid). */
    static std::string encodeKey(const char* key);
    /** Inverse of encodeKey(); false for foreign file names. */
    static bool decodeKey(const std::string& name, std::string& key);

private:
    std::string pathFor(const char* key) const;

    std::string dir_;
    bool ready_;
};

}  // namespace host
}  // namespace ahsm
