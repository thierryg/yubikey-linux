// SPDX-License-Identifier: MIT
/**
 * @file test_storage_ram.cpp
 * @brief RamStorage: CRUD, limits, compaction, prefixes, fault hook.
 */
#include <gtest/gtest.h>

#include <memory>
#include <set>
#include <string>

#include "fakes.h"

using namespace ahsm;
using ahsm::test::toHex;

namespace {

bool collectKey(const char* key, void* ctx) {
    static_cast<std::set<std::string>*>(ctx)->insert(key);
    return true;
}

std::string getString(IStorage& s, const char* key) {
    uint8_t buf[kMaxStorageValue];
    size_t len = 0;
    if (s.get(key, buf, sizeof buf, len) != Status::Ok) return "<missing>";
    return std::string(reinterpret_cast<char*>(buf), len);
}

ByteView str(const char* s) { return ByteView::fromString(s); }

}  // namespace

// RamStorage holds a 192 KiB arena: allocate it on the heap in tests.
class RamStorageTest : public ::testing::Test {
protected:
    std::unique_ptr<RamStorage> s{new RamStorage()};
};

TEST_F(RamStorageTest, PutGetReplaceRemove) {
    EXPECT_FALSE(s->exists("a"));
    ASSERT_EQ(s->put("a", str("one")), Status::Ok);
    EXPECT_TRUE(s->exists("a"));
    EXPECT_EQ(getString(*s, "a"), "one");
    ASSERT_EQ(s->put("a", str("three")), Status::Ok);
    EXPECT_EQ(getString(*s, "a"), "three");
    EXPECT_EQ(s->count(), 1u);
    EXPECT_EQ(s->used(), 5u);
    ASSERT_EQ(s->remove("a"), Status::Ok);
    EXPECT_EQ(s->remove("a"), Status::NotFound);
    EXPECT_EQ(s->used(), 0u);
    uint8_t b[4];
    size_t len;
    EXPECT_EQ(s->get("a", b, sizeof b, len), Status::NotFound);
}

TEST_F(RamStorageTest, EmptyValue) {
    ASSERT_EQ(s->put("empty", ByteView()), Status::Ok);
    EXPECT_TRUE(s->exists("empty"));
    size_t len = 99;
    uint8_t b[1];
    EXPECT_EQ(s->get("empty", b, 0, len), Status::Ok);
    EXPECT_EQ(len, 0u);
}

TEST_F(RamStorageTest, BufferTooSmallReportsLength) {
    s->put("k", str("12345"));
    uint8_t b[4];
    size_t len = 0;
    EXPECT_EQ(s->get("k", b, sizeof b, len), Status::BufferTooSmall);
    EXPECT_EQ(len, 5u);
}

TEST_F(RamStorageTest, KeyAndValueLimits) {
    std::string longKey(kMaxStorageKey, 'k');  // No room for the NUL.
    EXPECT_EQ(s->put(longKey.c_str(), str("x")), Status::InvalidArgument);
    longKey.pop_back();
    EXPECT_EQ(s->put(longKey.c_str(), str("x")), Status::Ok);
    EXPECT_EQ(s->put("", str("x")), Status::InvalidArgument);
    EXPECT_EQ(s->put(nullptr, str("x")), Status::InvalidArgument);
    std::vector<uint8_t> big(kMaxStorageValue + 1);
    EXPECT_EQ(s->put("big", ByteView(big.data(), big.size())), Status::InvalidArgument);
    EXPECT_EQ(s->put("big", ByteView(big.data(), kMaxStorageValue)), Status::Ok);
}

TEST_F(RamStorageTest, CompactionKeepsOtherValues) {
    s->put("a", str("AAAA"));
    s->put("b", str("BBBBBBBB"));
    s->put("c", str("CC"));
    ASSERT_EQ(s->remove("a"), Status::Ok);
    EXPECT_EQ(s->used(), 10u);
    EXPECT_EQ(getString(*s, "b"), "BBBBBBBB");
    EXPECT_EQ(getString(*s, "c"), "CC");
    s->put("b", str("b"));  // Shrinking replace moves b to the end.
    EXPECT_EQ(getString(*s, "c"), "CC");
    EXPECT_EQ(getString(*s, "b"), "b");
    EXPECT_EQ(s->used(), 3u);
}

TEST_F(RamStorageTest, ArenaFull) {
    std::vector<uint8_t> v(kMaxStorageValue, 0x5a);
    size_t stored = 0;
    Status st = Status::Ok;
    for (int i = 0; i < 200 && st == Status::Ok; ++i) {
        std::string k = "fill/" + std::to_string(i);
        st = s->put(k.c_str(), ByteView(v.data(), v.size()));
        if (st == Status::Ok) ++stored;
    }
    EXPECT_EQ(st, Status::NoSpace);
    EXPECT_EQ(stored, RamStorage::kCapacity / kMaxStorageValue);
    // Freeing one entry makes room again.
    ASSERT_EQ(s->remove("fill/0"), Status::Ok);
    EXPECT_EQ(s->put("again", ByteView(v.data(), v.size())), Status::Ok);
    // Replacing an existing key may reuse its own space.
    EXPECT_EQ(s->put("again", ByteView(v.data(), v.size())), Status::Ok);
}

TEST_F(RamStorageTest, EntryTableFull) {
    for (size_t i = 0; i < RamStorage::kMaxEntries; ++i) {
        std::string k = "e" + std::to_string(i);
        ASSERT_EQ(s->put(k.c_str(), str("v")), Status::Ok);
    }
    EXPECT_EQ(s->put("one-more", str("v")), Status::NoSpace);
    EXPECT_EQ(s->put("e0", str("w")), Status::Ok);  // Replace still works.
}

TEST_F(RamStorageTest, ListAndRemovePrefix) {
    s->put("oath/c/01", str("1"));
    s->put("oath/c/02", str("2"));
    s->put("oath/meta", str("m"));
    s->put("pgp/do/5F50", str("u"));
    std::set<std::string> keys;
    ASSERT_EQ(s->list("oath/c/", collectKey, &keys), Status::Ok);
    EXPECT_EQ(keys, (std::set<std::string>{"oath/c/01", "oath/c/02"}));
    keys.clear();
    s->list("", collectKey, &keys);
    EXPECT_EQ(keys.size(), 4u);
    ASSERT_EQ(s->removePrefix("oath/"), Status::Ok);
    EXPECT_EQ(s->count(), 1u);
    EXPECT_EQ(getString(*s, "pgp/do/5F50"), "u");
    ASSERT_EQ(s->removePrefix(""), Status::Ok);
    EXPECT_EQ(s->count(), 0u);
    EXPECT_EQ(s->used(), 0u);
}

TEST_F(RamStorageTest, ListStopsWhenVisitorReturnsFalse) {
    s->put("a1", str("1"));
    s->put("a2", str("2"));
    s->put("a3", str("3"));
    int calls = 0;
    s->list("a", [](const char*, void* c) { return ++*static_cast<int*>(c) < 2; }, &calls);
    EXPECT_EQ(calls, 2);
    EXPECT_EQ(s->list("a", nullptr, nullptr), Status::InvalidArgument);
}

TEST_F(RamStorageTest, VisitorMayRemoveVisitedKey) {
    s->put("x/1", str("1"));
    s->put("x/2", str("2"));
    s->list("x/", [](const char* k, void* c) { return static_cast<RamStorage*>(c)->remove(k) == Status::Ok; },
            s.get());
    EXPECT_EQ(s->count(), 0u);
}

TEST_F(RamStorageTest, FailPutAfter) {
    s->put("k", str("old"));
    s->failPutAfter(2);
    EXPECT_EQ(s->put("a", str("1")), Status::Ok);
    EXPECT_EQ(s->put("k", str("new")), Status::IoError);
    EXPECT_EQ(getString(*s, "k"), "old");  // The failed write changed nothing.
    EXPECT_EQ(s->put("k", str("new")), Status::Ok);
    EXPECT_EQ(getString(*s, "k"), "new");
}
