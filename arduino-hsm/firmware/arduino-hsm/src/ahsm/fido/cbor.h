// SPDX-License-Identifier: MIT
/**
 * @file cbor.h
 * @brief Bounded CBOR (RFC 8949) encoder and decoder for CTAP2.
 *
 * CTAP2 messages use the "CTAP2 canonical CBOR encoding form" (CTAP 2.1
 * §8): definite lengths only, shortest-form integers and lengths, no tags,
 * no floating point, and map keys sorted by their encoded form (shorter
 * encodings first, then byte-wise lexical order). In practice: integer keys
 * ascending, then text keys by length and then alphabetically.
 *
 * Encoder: CborWriter writes shortest-form heads into a ByteWriter. The
 * caller emits map keys in canonical order; cborCanonicalLess() states the
 * rule (and is used by the tests to check every response).
 *
 * Decoder: cborDecode() parses exactly one data item and validates the
 * whole nested structure before returning (bounded nesting depth, every
 * length checked against the input, UTF-8 checked for text strings,
 * indefinite lengths / tags / floats rejected). After that, CborIterator
 * walks the children of an array or map without further failure cases.
 * Nothing is copied: items are views into the input buffer. No heap.
 */
#pragma once

#include "../common/bytes.h"
#include "../common/status.h"

namespace ahsm {
namespace fido {

/** Maximum nesting depth accepted by the decoder (top-level item = 1). */
static const int kCborMaxDepth = 8;

/** Major types and simple values understood by the decoder. */
enum class CborType : uint8_t {
    Unsigned,   ///< Major type 0.
    Negative,   ///< Major type 1 (value -1 - n).
    Bytes,      ///< Major type 2.
    Text,       ///< Major type 3 (valid UTF-8).
    Array,      ///< Major type 4.
    Map,        ///< Major type 5.
    False,      ///< Simple value 20.
    True,       ///< Simple value 21.
    Null,       ///< Simple value 22.
    Undefined,  ///< Simple value 23.
};

/** One decoded data item; views point into the decoded buffer. */
struct CborItem {
    CborType type = CborType::Null;
    /**
     * Unsigned: the value. Negative: n with value = -1 - n.
     * Bytes/Text: length in bytes. Array: element count. Map: pair count.
     */
    uint64_t value = 0;
    /** Bytes/Text: the payload. Array/Map: the encoded children. */
    ByteView data;
    /** The complete encoding of the item (head and content). */
    ByteView raw;

    bool isInt() const { return type == CborType::Unsigned || type == CborType::Negative; }
    bool isBool() const { return type == CborType::True || type == CborType::False; }
    bool boolValue() const { return type == CborType::True; }
    /** Convert an integer item to int64_t. @return false when out of range or not an integer. */
    bool toInt(int64_t& out) const;
    /** True when this is a text string equal to @p s. */
    bool textEquals(const char* s) const;
};

/**
 * Decode one complete data item from the start of @p in.
 *
 * @param consumed when not null, receives the encoded length of the item.
 *        When null, trailing bytes after the item are an error.
 * @return Ok, InvalidArgument (malformed, truncated, unsupported feature,
 *         invalid UTF-8) or NotSupported (nesting deeper than kCborMaxDepth).
 */
Status cborDecode(ByteView in, CborItem& out, size_t* consumed = nullptr);

/**
 * Iterates over the children of an Array (one item per element) or a Map
 * (key, value, key, value...) previously returned by cborDecode().
 */
class CborIterator {
public:
    explicit CborIterator(const CborItem& container);
    /** @return false when all children have been visited. */
    bool next(CborItem& out);
    /** For maps: read the next key and its value. */
    bool nextPair(CborItem& key, CborItem& value);

private:
    ByteView rest_;
    uint64_t left_;
};

/**
 * Look up an integer key in a map.
 * @return Ok, NotFound, or InvalidArgument when @p map is not a map.
 */
Status cborMapGet(const CborItem& map, int64_t key, CborItem& out);
/** Look up a text key in a map (same return values). */
Status cborMapGet(const CborItem& map, const char* key, CborItem& out);

/**
 * True when encoded key @p a sorts before encoded key @p b in CTAP2
 * canonical order (shorter first, then byte-wise lexical order).
 */
bool cborCanonicalLess(ByteView a, ByteView b);

/**
 * Check that every map inside @p item (recursively) has its keys in strict
 * canonical order (which also excludes duplicates). Used by the tests to
 * check every response the authenticator produces.
 */
bool cborIsCanonical(const CborItem& item);

/** Shortest-form CBOR encoder over a ByteWriter. Errors are sticky. */
class CborWriter {
public:
    explicit CborWriter(ByteWriter& w) : w_(w) {}

    bool uint(uint64_t v) { return head(0, v); }
    /** Signed integer (major type 0 or 1). */
    bool integer(int64_t v);
    bool bytes(ByteView v) { return head(2, v.size()) && w_.bytes(v); }
    bool text(const char* s) { return text(ByteView::fromString(s)); }
    bool text(ByteView utf8) { return head(3, utf8.size()) && w_.bytes(utf8); }
    bool array(size_t n) { return head(4, n); }
    bool map(size_t n) { return head(5, n); }
    bool boolean(bool v) { return w_.u8(v ? 0xF5 : 0xF4); }
    bool null() { return w_.u8(0xF6); }
    /** Append an already encoded item (e.g. a sub-map copied from a request). */
    bool raw(ByteView encoded) { return w_.bytes(encoded); }

    bool ok() const { return w_.ok(); }
    ByteWriter& writer() { return w_; }

    /** Length of the head that encodes @p v with any major type. */
    static size_t headSize(uint64_t v);

private:
    bool head(uint8_t major, uint64_t v);
    ByteWriter& w_;
};

/** Number of Unicode code points in valid UTF-8 @p s (CTAP PIN length rule). */
size_t utf8CodePoints(ByteView s);
/** @return true when @p s is well-formed UTF-8 (RFC 3629). */
bool utf8Valid(ByteView s);

}  // namespace fido
}  // namespace ahsm
