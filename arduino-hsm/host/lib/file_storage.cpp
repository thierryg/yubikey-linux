// SPDX-License-Identifier: MIT
/**
 * @file file_storage.cpp
 * @brief Directory-backed IStorage with atomic replace (temp file + rename).
 */
#include "file_storage.h"

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <vector>

namespace ahsm {
namespace host {

namespace {

bool validKey(const char* key) {
    if (key == nullptr || key[0] == '\0') return false;
    return strlen(key) < kMaxStorageKey;
}

bool writeAll(int fd, const uint8_t* p, size_t n) {
    while (n > 0) {
        ssize_t w = ::write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        p += w;
        n -= static_cast<size_t>(w);
    }
    return true;
}

/** Collect the keys in @p dir that start with @p prefix. */
bool collect(const std::string& dir, const char* prefix, std::vector<std::string>& keys) {
    DIR* d = opendir(dir.c_str());
    if (d == nullptr) return false;
    const size_t plen = prefix != nullptr ? strlen(prefix) : 0;
    while (struct dirent* e = readdir(d)) {
        std::string key;
        if (!FileStorage::decodeKey(e->d_name, key)) continue;
        if (plen == 0 || key.compare(0, plen, prefix) == 0) keys.push_back(key);
    }
    closedir(d);
    return true;
}

}  // namespace

FileStorage::FileStorage(const std::string& dir) : dir_(dir), ready_(false) {
    struct stat st;
    if (::stat(dir.c_str(), &st) != 0) {
        ::mkdir(dir.c_str(), 0700);
    }
    ready_ = ::stat(dir.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

std::string FileStorage::encodeKey(const char* key) {
    if (!validKey(key)) return std::string();
    static const char* digits = "0123456789abcdef";
    std::string out;
    for (const char* p = key; *p; ++p) {
        uint8_t c = static_cast<uint8_t>(*p);
        out.push_back(digits[c >> 4]);
        out.push_back(digits[c & 15]);
    }
    return out;
}

bool FileStorage::decodeKey(const std::string& name, std::string& key) {
    if (name.empty() || name.size() % 2 != 0 || name.size() / 2 >= kMaxStorageKey) return false;
    key.clear();
    for (size_t i = 0; i < name.size(); i += 2) {
        int v = 0;
        for (size_t j = 0; j < 2; ++j) {
            char c = name[i + j];
            int d;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
            else return false;
            v = v * 16 + d;
        }
        if (v == 0) return false;
        key.push_back(static_cast<char>(v));
    }
    return true;
}

std::string FileStorage::pathFor(const char* key) const { return dir_ + "/" + encodeKey(key); }

Status FileStorage::get(const char* key, uint8_t* out, size_t cap, size_t& len) {
    if (!validKey(key)) return Status::InvalidArgument;
    if (!ready_) return Status::IoError;
    FILE* f = fopen(pathFor(key).c_str(), "rb");
    if (f == nullptr) return errno == ENOENT ? Status::NotFound : Status::IoError;
    std::vector<uint8_t> buf(kMaxStorageValue + 1);
    size_t n = fread(buf.data(), 1, buf.size(), f);
    bool err = ferror(f) != 0;
    fclose(f);
    if (err || n > kMaxStorageValue) return Status::IoError;
    len = n;
    if (cap < n) return Status::BufferTooSmall;
    if (n != 0) memcpy(out, buf.data(), n);
    return Status::Ok;
}

Status FileStorage::put(const char* key, ByteView value) {
    if (!validKey(key) || value.size() > kMaxStorageValue) return Status::InvalidArgument;
    if (!ready_) return Status::IoError;
    const std::string finalPath = pathFor(key);
    const std::string tmpPath = dir_ + "/.tmp-" + encodeKey(key);
    int fd = ::open(tmpPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return Status::IoError;
    bool okWrite = writeAll(fd, value.data(), value.size()) && ::fsync(fd) == 0;
    okWrite = (::close(fd) == 0) && okWrite;
    if (!okWrite || ::rename(tmpPath.c_str(), finalPath.c_str()) != 0) {
        ::unlink(tmpPath.c_str());
        return Status::IoError;
    }
    return Status::Ok;
}

Status FileStorage::remove(const char* key) {
    if (!validKey(key)) return Status::InvalidArgument;
    if (::unlink(pathFor(key).c_str()) != 0) return errno == ENOENT ? Status::NotFound : Status::IoError;
    return Status::Ok;
}

bool FileStorage::exists(const char* key) {
    if (!validKey(key)) return false;
    struct stat st;
    return ::stat(pathFor(key).c_str(), &st) == 0 && S_ISREG(st.st_mode);
}

Status FileStorage::list(const char* prefix, StorageVisitor visitor, void* context) {
    if (visitor == nullptr) return Status::InvalidArgument;
    std::vector<std::string> keys;
    if (!collect(dir_, prefix, keys)) return Status::IoError;
    for (const std::string& k : keys) {
        if (!visitor(k.c_str(), context)) break;
    }
    return Status::Ok;
}

Status FileStorage::removePrefix(const char* prefix) {
    std::vector<std::string> keys;
    if (!collect(dir_, prefix, keys)) return Status::IoError;
    for (const std::string& k : keys) {
        if (::unlink(pathFor(k.c_str()).c_str()) != 0 && errno != ENOENT) return Status::IoError;
    }
    return Status::Ok;
}

}  // namespace host
}  // namespace ahsm
