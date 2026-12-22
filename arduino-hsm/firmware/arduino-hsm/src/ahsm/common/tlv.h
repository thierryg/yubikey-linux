// SPDX-License-Identifier: MIT
/**
 * @file tlv.h
 * @brief BER-TLV reader and writer (ISO/IEC 7816-4, simplified).
 *
 * Supports tags of one to three bytes and definite lengths in the short
 * form (0x00-0x7F) and the long forms 0x81 and 0x82 (up to 65535 bytes),
 * which covers OpenPGP card, PIV and YKOATH. 0x83 is accepted on input.
 */
#pragma once

#include "bytes.h"

namespace ahsm {

/** One decoded TLV element; value points into the parsed buffer. */
struct Tlv {
    uint32_t tag = 0;
    ByteView value;
    /** True when the tag has the constructed bit (b6 of the first byte). */
    bool constructed = false;
};

/** Iterates over consecutive TLV elements in a buffer. */
class TlvReader {
public:
    explicit TlvReader(ByteView v) : reader_(v) {}

    /**
     * Decode the next element.
     * @return false at the end of input or on a malformed element; call
     *         ok() to tell the two apart.
     */
    bool next(Tlv& out);
    bool ok() const { return reader_.ok(); }
    bool atEnd() const { return reader_.atEnd(); }

    /** Find the first element with @p tag at this level. */
    static bool find(ByteView v, uint32_t tag, Tlv& out);

private:
    ByteReader reader_;
};

/** Writes TLV elements, including nested constructed ones. */
class TlvWriter {
public:
    explicit TlvWriter(ByteWriter& w) : w_(w) {}

    /** Write a complete primitive element. */
    bool put(uint32_t tag, ByteView value);
    bool putU8(uint32_t tag, uint8_t v) { return put(tag, ByteView(&v, 1)); }

    /**
     * Start a constructed element whose length is not known yet. Reserves
     * the three-byte long-form length (0x82 hi lo) and returns a marker
     * for end(). Lengths are re-encoded minimally when the element closes.
     */
    size_t begin(uint32_t tag);
    /** Close the element opened by begin(). */
    bool end(size_t marker);

    /** Number of bytes a header takes for @p tag and @p length. */
    static size_t headerSize(uint32_t tag, size_t length);
    static bool writeTag(ByteWriter& w, uint32_t tag);
    static bool writeLength(ByteWriter& w, size_t length);

private:
    ByteWriter& w_;
};

}  // namespace ahsm
