// SPDX-License-Identifier: MIT
#include "tlv.h"

namespace ahsm {

bool TlvReader::next(Tlv& out) {
    if (reader_.atEnd() || !reader_.ok()) {
        return false;
    }
    uint8_t first = reader_.u8();
    uint32_t tag = first;
    out.constructed = (first & 0x20) != 0;
    if ((first & 0x1F) == 0x1F) {
        // Multi-byte tag: subsequent bytes while b8 is set, at most two more.
        for (int i = 0; i < 2; ++i) {
            uint8_t b = reader_.u8();
            tag = (tag << 8) | b;
            if ((b & 0x80) == 0) break;
            if (i == 1) {
                reader_.fail();
                return false;
            }
        }
    }
    uint8_t l = reader_.u8();
    size_t len = 0;
    if (l < 0x80) {
        len = l;
    } else if (l == 0x81) {
        len = reader_.u8();
    } else if (l == 0x82) {
        len = reader_.u16();
    } else if (l == 0x83) {
        len = static_cast<size_t>(reader_.u8()) << 16;
        len |= reader_.u16();
    } else {
        reader_.fail();
        return false;
    }
    ByteView value = reader_.bytes(len);
    if (!reader_.ok()) {
        return false;
    }
    out.tag = tag;
    out.value = value;
    return true;
}

bool TlvReader::find(ByteView v, uint32_t tag, Tlv& out) {
    TlvReader r(v);
    Tlv t;
    while (r.next(t)) {
        if (t.tag == tag) {
            out = t;
            return true;
        }
    }
    return false;
}

size_t TlvWriter::headerSize(uint32_t tag, size_t length) {
    size_t t = tag > 0xFFFF ? 3 : (tag > 0xFF ? 2 : 1);
    size_t l = length < 0x80 ? 1 : (length <= 0xFF ? 2 : 3);
    return t + l;
}

bool TlvWriter::writeTag(ByteWriter& w, uint32_t tag) {
    if (tag > 0xFFFF) w.u8(static_cast<uint8_t>(tag >> 16));
    if (tag > 0xFF) w.u8(static_cast<uint8_t>(tag >> 8));
    return w.u8(static_cast<uint8_t>(tag));
}

bool TlvWriter::writeLength(ByteWriter& w, size_t length) {
    if (length < 0x80) return w.u8(static_cast<uint8_t>(length));
    if (length <= 0xFF) return w.u8(0x81) && w.u8(static_cast<uint8_t>(length));
    if (length <= 0xFFFF) return w.u8(0x82) && w.u16(static_cast<uint16_t>(length));
    return false;
}

bool TlvWriter::put(uint32_t tag, ByteView value) {
    return writeTag(w_, tag) && writeLength(w_, value.size()) && w_.bytes(value);
}

size_t TlvWriter::begin(uint32_t tag) {
    writeTag(w_, tag);
    size_t marker = w_.size();
    w_.u8(0x82);
    w_.u16(0);
    return marker;
}

bool TlvWriter::end(size_t marker) {
    if (!w_.ok() || marker + 3 > w_.size()) return false;
    size_t valueStart = marker + 3;
    size_t len = w_.size() - valueStart;
    if (len > 0xFFFF) return false;
    uint8_t* base = w_.data();
    size_t lenBytes = len < 0x80 ? 1 : (len <= 0xFF ? 2 : 3);
    if (lenBytes < 3) {
        // Re-encode minimally: shift the value left over the unused bytes.
        size_t shift = 3 - lenBytes;
        memmove(base + valueStart - shift, base + valueStart, len);
        w_.truncate(w_.size() - shift);
    }
    if (lenBytes == 1) {
        base[marker] = static_cast<uint8_t>(len);
    } else if (lenBytes == 2) {
        base[marker] = 0x81;
        base[marker + 1] = static_cast<uint8_t>(len);
    } else {
        base[marker] = 0x82;
        base[marker + 1] = static_cast<uint8_t>(len >> 8);
        base[marker + 2] = static_cast<uint8_t>(len);
    }
    return true;
}

}  // namespace ahsm
