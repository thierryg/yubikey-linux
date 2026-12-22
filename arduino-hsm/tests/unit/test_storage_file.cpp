// SPDX-License-Identifier: MIT
/**
 * @file test_storage_file.cpp
 * @brief FileStorage (simulator persistence): CRUD, key encoding, atomic
 *        replace, listing, prefixes, and use under SealedStorage.
 */
#include <gtest/gtest.h>

#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <set>
#include <string>

#include "fakes.h"
#include "file_storage.h"

using namespace ahsm;
using ahsm::host::FileStorage;

namespace {

std::string makeTempDir() {
    std::string tmpl = ::testing::TempDir() + "ahsm_fs_XXXXXX";
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    char* p = mkdtemp(buf.data());
    return p ? std::string(p) : std::string();
}

void removeTree(const std::string& dir) {
    DIR* d = opendir(dir.c_str());
    if (d == nullptr) return;
    while (struct dirent* e = readdir(d)) {
        std::string n = e->d_name;
        if (n != "." && n != "..") ::unlink((dir + "/" + n).c_str());
    }
    closedir(d);
    ::rmdir(dir.c_str());
}

bool collect(const char* key, void* ctx) {
    static_cast<std::set<std::string>*>(ctx)->insert(key);
    return true;
}

std::string get(IStorage& s, const char* key) {
    uint8_t buf[kMaxStorageValue];
    size_t len = 0;
    if (s.get(key, buf, sizeof buf, len) != Status::Ok) return "<missing>";
    return std::string(reinterpret_cast<char*>(buf), len);
}

}  // namespace

class FileStorageTest : public ::testing::Test {
protected:
    void SetUp() override {
        dir = makeTempDir();
        ASSERT_FALSE(dir.empty());
    }
    void TearDown() override { removeTree(dir); }
    std::string dir;
};

TEST_F(FileStorageTest, CreatesDirectory) {
    std::string sub = dir + "/sub";
    FileStorage fs(sub);
    EXPECT_TRUE(fs.ready());
    EXPECT_EQ(fs.put("k", ByteView::fromString("v")), Status::Ok);
    removeTree(sub);
    FileStorage bad("/proc/definitely/not/here");
    EXPECT_FALSE(bad.ready());
    EXPECT_EQ(bad.put("k", ByteView::fromString("v")), Status::IoError);
}

TEST_F(FileStorageTest, CrudAndPersistence) {
    {
        FileStorage fs(dir);
        EXPECT_FALSE(fs.exists("oath/c/01"));
        ASSERT_EQ(fs.put("oath/c/01", ByteView::fromString("hello")), Status::Ok);
        EXPECT_TRUE(fs.exists("oath/c/01"));
        ASSERT_EQ(fs.put("oath/c/01", ByteView::fromString("world!")), Status::Ok);
        ASSERT_EQ(fs.put("empty", ByteView()), Status::Ok);
    }
    FileStorage fs(dir);  // A new instance sees the same data.
    EXPECT_EQ(get(fs, "oath/c/01"), "world!");
    EXPECT_EQ(get(fs, "empty"), "");
    uint8_t small[2];
    size_t len = 0;
    EXPECT_EQ(fs.get("oath/c/01", small, sizeof small, len), Status::BufferTooSmall);
    EXPECT_EQ(len, 6u);
    EXPECT_EQ(fs.remove("oath/c/01"), Status::Ok);
    EXPECT_EQ(fs.remove("oath/c/01"), Status::NotFound);
    EXPECT_EQ(fs.get("oath/c/01", small, sizeof small, len), Status::NotFound);
}

TEST_F(FileStorageTest, KeyEncodingAndLimits) {
    EXPECT_EQ(FileStorage::encodeKey("a/B"), "612f42");
    std::string k;
    EXPECT_TRUE(FileStorage::decodeKey("612f42", k));
    EXPECT_EQ(k, "a/B");
    EXPECT_FALSE(FileStorage::decodeKey(".tmp-61", k));
    EXPECT_FALSE(FileStorage::decodeKey("6", k));
    EXPECT_FALSE(FileStorage::decodeKey("0061", k));  // NUL inside.
    EXPECT_FALSE(FileStorage::decodeKey("6G", k));
    FileStorage fs(dir);
    std::string longKey(kMaxStorageKey, 'x');
    EXPECT_EQ(fs.put(longKey.c_str(), ByteView::fromString("v")), Status::InvalidArgument);
    EXPECT_EQ(fs.put("", ByteView::fromString("v")), Status::InvalidArgument);
    std::vector<uint8_t> big(kMaxStorageValue + 1);
    EXPECT_EQ(fs.put("big", ByteView(big.data(), big.size())), Status::InvalidArgument);
    EXPECT_EQ(fs.put("big", ByteView(big.data(), kMaxStorageValue)), Status::Ok);
    // The file name is the hex key, no temp file is left behind.
    struct stat st;
    EXPECT_EQ(::stat((dir + "/626967").c_str(), &st), 0);
    EXPECT_NE(::stat((dir + "/.tmp-626967").c_str(), &st), 0);
}

TEST_F(FileStorageTest, ListIgnoresForeignFilesAndRemovePrefix) {
    FileStorage fs(dir);
    fs.put("pin/user", ByteView::fromString("1"));
    fs.put("pin/admin", ByteView::fromString("2"));
    fs.put("oath/x", ByteView::fromString("3"));
    FILE* f = fopen((dir + "/README").c_str(), "w");  // Not hex: ignored.
    fputs("x", f);
    fclose(f);
    f = fopen((dir + "/.tmp-6869").c_str(), "w");  // Leftover temp: ignored.
    fclose(f);
    std::set<std::string> keys;
    ASSERT_EQ(fs.list("pin/", collect, &keys), Status::Ok);
    EXPECT_EQ(keys, (std::set<std::string>{"pin/user", "pin/admin"}));
    keys.clear();
    fs.list("", collect, &keys);
    EXPECT_EQ(keys.size(), 3u);
    ASSERT_EQ(fs.removePrefix("pin/"), Status::Ok);
    keys.clear();
    fs.list(nullptr, collect, &keys);
    EXPECT_EQ(keys, (std::set<std::string>{"oath/x"}));
    EXPECT_EQ(fs.list("", nullptr, nullptr), Status::InvalidArgument);
}

TEST_F(FileStorageTest, WorksUnderSealedStorage) {
    FileStorage fs(dir);
    ahsm::host::SoftSecureElement se(ahsm::test::TestEnv::makeOptions());
    SealedStorage sealed(fs, se);
    ASSERT_EQ(sealed.begin(), Status::Ok);
    ASSERT_EQ(sealed.put("otp/1", ByteView::fromString("aes-key-material")), Status::Ok);
    uint8_t out[64];
    size_t len = 0;
    ASSERT_EQ(sealed.get("otp/1", out, sizeof out, len), Status::Ok);
    EXPECT_EQ(std::string(reinterpret_cast<char*>(out), len), "aes-key-material");
    EXPECT_EQ(get(fs, "otp/1").find("aes-key"), std::string::npos);
}
