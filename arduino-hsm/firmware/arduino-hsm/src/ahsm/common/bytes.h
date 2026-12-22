// SPDX-License-Identifier: MIT
/**
 * @file bytes.h
 * @brief Bounds-checked byte views, readers and writers.
 *
 * All protocol parsing in the firmware goes through ByteReader and
 * ByteWriter. Neither ever reads or writes outside its range: a failed
 * operation sets a sticky error flag instead, so a parser can run a whole
 * sequence of reads and check ok() once at the end.
 *
 * The code targets C++14 (the Arduino mbed toolchain) and does not allocate.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "status.h"

namespace ahsm {

/** Non-owning, read-only view over a contiguous byte range. */
class ByteView {
public:
    constexpr ByteView() : data_(nullptr), size_(0) {}
    constexpr ByteView(const uint8_t* data, size_t size) : data_(data), size_(size) {}
    template <size_t N>
    constexpr ByteView(const uint8_t (&array)[N]) : data_(array), size_(N) {}

    /** View over a NUL-terminated string, without the terminator. */
    static ByteView fromString(const char* s) {
        return ByteView(reinterpret_cast<const uint8_t*>(s), s ? strlen(s) : 0);
    }

    constexpr const uint8_t* data() const { return data_; }
    constexpr size_t size() const { return size_; }
    constexpr bool empty() const { return size_ == 0; }
    const uint8_t* begin() const { return data_; }
    const uint8_t* end() const { return data_ + size_; }

    /** Unchecked element access; callers must check size() first. */
    uint8_t operator[](size_t i) const { return data_[i]; }

    /** @return a sub-view, clamped to the available range. */
    ByteView sub(size_t offset, size_t length = SIZE_MAX) const {
        if (offset > size_) {
            return ByteView();
        }
        size_t avail = size_ - offset;
        return ByteView(data_ + offset, length < avail ? length : avail);
    }

    /** Byte-wise equality (not constant time; see ctEqual for secrets). */
    bool operator==(const ByteView& o) const {
        return size_ == o.size_ && (size_ == 0 || memcmp(data_, o.data_, size_) == 0);
    }
    bool operator!=(const ByteView& o) const { return !(*this == o); }

    /** @return true when this view starts with @p prefix. */
    bool startsWith(ByteView prefix) const {
        return prefix.size_ <= size_ && (prefix.size_ == 0 || memcmp(data_, prefix.data_, prefix.size_) == 0);
    }

private:
    const uint8_t* data_;
    size_t size_;
};

/**
 * Sequential big-endian reader with a sticky error flag.
 *
 * Every read past the end returns zero/empty and marks the reader failed.
 */
class ByteReader {
public:
    explicit ByteReader(ByteView v) : view_(v), pos_(0), failed_(false) {}

    bool ok() const { return !failed_; }
    size_t position() const { return pos_; }
    size_t remaining() const { return failed_ ? 0 : view_.size() - pos_; }
    bool atEnd() const { return remaining() == 0; }

    uint8_t u8() {
        if (!need(1)) return 0;
        return view_[pos_++];
    }
    uint16_t u16() {
        if (!need(2)) return 0;
        uint16_t v = static_cast<uint16_t>((view_[pos_] << 8) | view_[pos_ + 1]);
        pos_ += 2;
        return v;
    }
    uint32_t u32() {
        if (!need(4)) return 0;
        uint32_t v = (static_cast<uint32_t>(view_[pos_]) << 24) | (static_cast<uint32_t>(view_[pos_ + 1]) << 16) |
                     (static_cast<uint32_t>(view_[pos_ + 2]) << 8) | static_cast<uint32_t>(view_[pos_ + 3]);
        pos_ += 4;
        return v;
    }
    /** Read @p n bytes as a view into the underlying buffer. */
    ByteView bytes(size_t n) {
        if (!need(n)) return ByteView();
        ByteView v = view_.sub(pos_, n);
        pos_ += n;
        return v;
    }
    /** Copy @p n bytes into @p out. */
    bool copy(uint8_t* out, size_t n) {
        ByteView v = bytes(n);
        if (failed_) return false;
        if (n) memcpy(out, v.data(), n);
        return true;
    }
    /** @return everything not consumed yet. */
    ByteView rest() {
        ByteView v = failed_ ? ByteView() : view_.sub(pos_);
        pos_ = view_.size();
        return v;
    }
    bool skip(size_t n) { return need(n) ? (pos_ += n, true) : false; }
    /** Peek the next byte without consuming it (0 when at the end). */
    uint8_t peek() const { return (!failed_ && pos_ < view_.size()) ? view_[pos_] : 0; }
    void fail() { failed_ = true; }

private:
    bool need(size_t n) {
        if (failed_ || n > view_.size() - pos_) {
            failed_ = true;
            return false;
        }
        return true;
    }

    ByteView view_;
    size_t pos_;
    bool failed_;
};

/**
 * Sequential big-endian writer over a caller-owned buffer.
 *
 * Overflow is sticky: once a write does not fit, nothing more is written
 * and ok() returns false.
 */
class ByteWriter {
public:
    ByteWriter(uint8_t* buffer, size_t capacity) : buf_(buffer), cap_(capacity), len_(0), failed_(false) {}

    bool ok() const { return !failed_; }
    size_t size() const { return len_; }
    size_t capacity() const { return cap_; }
    size_t remaining() const { return cap_ - len_; }
    uint8_t* data() { return buf_; }
    const uint8_t* data() const { return buf_; }
    ByteView view() const { return ByteView(buf_, len_); }
    void clear() {
        len_ = 0;
        failed_ = false;
    }

    bool u8(uint8_t v) {
        if (!need(1)) return false;
        buf_[len_++] = v;
        return true;
    }
    bool u16(uint16_t v) {
        if (!need(2)) return false;
        buf_[len_++] = static_cast<uint8_t>(v >> 8);
        buf_[len_++] = static_cast<uint8_t>(v);
        return true;
    }
    bool u32(uint32_t v) {
        if (!need(4)) return false;
        for (int s = 24; s >= 0; s -= 8) buf_[len_++] = static_cast<uint8_t>(v >> s);
        return true;
    }
    bool bytes(ByteView v) {
        if (!need(v.size())) return false;
        if (v.size()) memmove(buf_ + len_, v.data(), v.size());
        len_ += v.size();
        return true;
    }
    bool bytes(const void* p, size_t n) { return bytes(ByteView(static_cast<const uint8_t*>(p), n)); }
    bool fill(uint8_t v, size_t n) {
        if (!need(n)) return false;
        memset(buf_ + len_, v, n);
        len_ += n;
        return true;
    }
    /**
     * Reserve @p n bytes and return a pointer to them, for producers that
     * write in place (e.g. a signature). Returns nullptr on overflow.
     */
    uint8_t* reserve(size_t n) {
        if (!need(n)) return nullptr;
        uint8_t* p = buf_ + len_;
        len_ += n;
        return p;
    }
    /** Shrink the logical length (used after reserve() over-allocated). */
    void truncate(size_t newLen) {
        if (newLen < len_) len_ = newLen;
    }
    /** Overwrite one byte at an absolute position already written. */
    bool patch(size_t pos, uint8_t v) {
        if (pos >= len_) return false;
        buf_[pos] = v;
        return true;
    }
    Status status() const { return failed_ ? Status::BufferTooSmall : Status::Ok; }

private:
    bool need(size_t n) {
        if (failed_ || n > cap_ - len_) {
            failed_ = true;
            return false;
        }
        return true;
    }

    uint8_t* buf_;
    size_t cap_;
    size_t len_;
    bool failed_;
};

/** Fixed-capacity owning byte buffer (no heap). */
template <size_t N>
class FixedBuffer {
public:
    FixedBuffer() : len_(0) {}
    static constexpr size_t capacity() { return N; }
    uint8_t* data() { return buf_; }
    const uint8_t* data() const { return buf_; }
    size_t size() const { return len_; }
    bool empty() const { return len_ == 0; }
    ByteView view() const { return ByteView(buf_, len_); }
    void clear() { len_ = 0; }
    bool assign(ByteView v) {
        if (v.size() > N) return false;
        if (v.size()) memmove(buf_, v.data(), v.size());
        len_ = v.size();
        return true;
    }
    bool append(ByteView v) {
        if (v.size() > N - len_) return false;
        if (v.size()) memmove(buf_ + len_, v.data(), v.size());
        len_ += v.size();
        return true;
    }
    bool resize(size_t n) {
        if (n > N) return false;
        len_ = n;
        return true;
    }
    uint8_t& operator[](size_t i) { return buf_[i]; }
    uint8_t operator[](size_t i) const { return buf_[i]; }
    ByteWriter writer() { return ByteWriter(buf_, N); }

private:
    uint8_t buf_[N];
    size_t len_;
};

/** Big-endian helpers for fixed offsets. */
inline uint16_t loadBe16(const uint8_t* p) { return static_cast<uint16_t>((p[0] << 8) | p[1]); }
inline uint32_t loadBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | p[3];
}
inline void storeBe16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v >> 8);
    p[1] = static_cast<uint8_t>(v);
}
inline void storeBe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>(v >> 16);
    p[2] = static_cast<uint8_t>(v >> 8);
    p[3] = static_cast<uint8_t>(v);
}
inline void storeBe64(uint8_t* p, uint64_t v) {
    for (int i = 7; i >= 0; --i) {
        p[i] = static_cast<uint8_t>(v);
        v >>= 8;
    }
}

}  // namespace ahsm
