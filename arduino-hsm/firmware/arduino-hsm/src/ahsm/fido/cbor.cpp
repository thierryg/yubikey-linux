// SPDX-License-Identifier: MIT
#include "cbor.h"

namespace ahsm {
namespace fido {

namespace {

/** Read the argument of a head with additional info @p ai. */
bool readArgument(ByteReader& r, uint8_t ai, uint64_t& v) {
    if (ai < 24) {
        v = ai;
    } else if (ai == 24) {
        v = r.u8();
    } else if (ai == 25) {
        v = r.u16();
    } else if (ai == 26) {
        v = r.u32();
    } else if (ai == 27) {
        uint64_t hi = r.u32();
        uint64_t lo = r.u32();
        v = (hi << 32) | lo;
    } else {
        return false;  // 28-30 reserved, 31 indefinite length: not allowed in CTAP2.
    }
    return r.ok();
}

/**
 * Parse one item at the start of @p whole; out.raw covers exactly the item.
 * Recursion depth is bounded by kCborMaxDepth.
 */
Status parseItem(ByteView whole, CborItem& out, int depth) {
    if (depth > kCborMaxDepth) return Status::NotSupported;
    ByteReader rr(whole);
    uint8_t ib = rr.u8();
    if (!rr.ok()) return Status::InvalidArgument;
    uint8_t major = static_cast<uint8_t>(ib >> 5);
    uint8_t ai = static_cast<uint8_t>(ib & 0x1F);
    uint64_t arg = 0;
    if (major != 7) {
        if (!readArgument(rr, ai, arg)) return Status::InvalidArgument;
    }
    out = CborItem();
    out.value = arg;
    switch (major) {
        case 0:
            out.type = CborType::Unsigned;
            break;
        case 1:
            out.type = CborType::Negative;
            break;
        case 2:
        case 3: {
            if (arg > rr.remaining()) return Status::InvalidArgument;
            out.data = rr.bytes(static_cast<size_t>(arg));
            if (major == 2) {
                out.type = CborType::Bytes;
            } else {
                out.type = CborType::Text;
                if (!utf8Valid(out.data)) return Status::InvalidArgument;
            }
            break;
        }
        case 4:
        case 5: {
            // Every child takes at least one byte: reject absurd counts early.
            if (arg > rr.remaining() || (major == 5 && arg * 2 > rr.remaining())) return Status::InvalidArgument;
            uint64_t children = major == 5 ? arg * 2 : arg;
            size_t contentStart = rr.position();
            for (uint64_t i = 0; i < children; ++i) {
                CborItem child;
                Status s = parseItem(whole.sub(rr.position()), child, depth + 1);
                if (s != Status::Ok) return s;
                if (major == 5 && (i % 2) == 0) {
                    // CTAP2 map keys are integers or text strings.
                    if (!child.isInt() && child.type != CborType::Text) return Status::InvalidArgument;
                }
                rr.skip(child.raw.size());
            }
            out.type = major == 4 ? CborType::Array : CborType::Map;
            out.data = whole.sub(contentStart, rr.position() - contentStart);
            break;
        }
        case 6:
            return Status::InvalidArgument;  // Tags are not used by CTAP2.
        default:  // 7: simple values and floats.
            if (ai == 20) {
                out.type = CborType::False;
            } else if (ai == 21) {
                out.type = CborType::True;
            } else if (ai == 22) {
                out.type = CborType::Null;
            } else if (ai == 23) {
                out.type = CborType::Undefined;
            } else {
                return Status::InvalidArgument;  // Floats, other simple values, break.
            }
            break;
    }
    if (!rr.ok()) return Status::InvalidArgument;
    out.raw = whole.sub(0, rr.position());
    return Status::Ok;
}

}  // namespace

bool CborItem::toInt(int64_t& out) const {
    const uint64_t kMax = 0x7FFFFFFFFFFFFFFFull;
    if (type == CborType::Unsigned) {
        if (value > kMax) return false;
        out = static_cast<int64_t>(value);
        return true;
    }
    if (type == CborType::Negative) {
        if (value > kMax) return false;
        out = -1 - static_cast<int64_t>(value);
        return true;
    }
    return false;
}

bool CborItem::textEquals(const char* s) const {
    return type == CborType::Text && data == ByteView::fromString(s);
}

Status cborDecode(ByteView in, CborItem& out, size_t* consumed) {
    CborItem item;
    Status s = parseItem(in, item, 1);
    if (s != Status::Ok) return s;
    if (consumed != nullptr) {
        *consumed = item.raw.size();
    } else if (item.raw.size() != in.size()) {
        return Status::InvalidArgument;
    }
    out = item;
    return Status::Ok;
}

CborIterator::CborIterator(const CborItem& container) : rest_(), left_(0) {
    if (container.type == CborType::Array) {
        rest_ = container.data;
        left_ = container.value;
    } else if (container.type == CborType::Map) {
        rest_ = container.data;
        left_ = container.value * 2;
    }
}

bool CborIterator::next(CborItem& out) {
    if (left_ == 0) return false;
    size_t used = 0;
    if (cborDecode(rest_, out, &used) != Status::Ok) {
        left_ = 0;
        return false;
    }
    rest_ = rest_.sub(used);
    --left_;
    return true;
}

bool CborIterator::nextPair(CborItem& key, CborItem& value) { return next(key) && next(value); }

Status cborMapGet(const CborItem& map, int64_t key, CborItem& out) {
    if (map.type != CborType::Map) return Status::InvalidArgument;
    CborIterator it(map);
    CborItem k, v;
    while (it.nextPair(k, v)) {
        int64_t kv = 0;
        if (k.toInt(kv) && kv == key) {
            out = v;
            return Status::Ok;
        }
    }
    return Status::NotFound;
}

Status cborMapGet(const CborItem& map, const char* key, CborItem& out) {
    if (map.type != CborType::Map) return Status::InvalidArgument;
    CborIterator it(map);
    CborItem k, v;
    while (it.nextPair(k, v)) {
        if (k.textEquals(key)) {
            out = v;
            return Status::Ok;
        }
    }
    return Status::NotFound;
}

bool cborCanonicalLess(ByteView a, ByteView b) {
    if (a.size() != b.size()) return a.size() < b.size();
    for (size_t i = 0; i < a.size(); ++i) {
        if (a[i] != b[i]) return a[i] < b[i];
    }
    return false;
}

bool cborIsCanonical(const CborItem& item) {
    if (item.type == CborType::Array) {
        CborIterator it(item);
        CborItem c;
        while (it.next(c)) {
            if (!cborIsCanonical(c)) return false;
        }
        return true;
    }
    if (item.type != CborType::Map) return true;
    CborIterator it(item);
    CborItem k, v;
    ByteView prev;
    bool first = true;
    while (it.nextPair(k, v)) {
        if (!first && !cborCanonicalLess(prev, k.raw)) return false;
        first = false;
        prev = k.raw;
        if (!cborIsCanonical(v)) return false;
    }
    return true;
}

size_t CborWriter::headSize(uint64_t v) {
    if (v < 24) return 1;
    if (v <= 0xFF) return 2;
    if (v <= 0xFFFF) return 3;
    if (v <= 0xFFFFFFFFull) return 5;
    return 9;
}

bool CborWriter::head(uint8_t major, uint64_t v) {
    uint8_t mt = static_cast<uint8_t>(major << 5);
    if (v < 24) return w_.u8(static_cast<uint8_t>(mt | v));
    if (v <= 0xFF) return w_.u8(static_cast<uint8_t>(mt | 24)) && w_.u8(static_cast<uint8_t>(v));
    if (v <= 0xFFFF) return w_.u8(static_cast<uint8_t>(mt | 25)) && w_.u16(static_cast<uint16_t>(v));
    if (v <= 0xFFFFFFFFull) return w_.u8(static_cast<uint8_t>(mt | 26)) && w_.u32(static_cast<uint32_t>(v));
    return w_.u8(static_cast<uint8_t>(mt | 27)) && w_.u32(static_cast<uint32_t>(v >> 32)) &&
           w_.u32(static_cast<uint32_t>(v));
}

bool CborWriter::integer(int64_t v) {
    if (v >= 0) return head(0, static_cast<uint64_t>(v));
    return head(1, static_cast<uint64_t>(-(v + 1)));
}

bool utf8Valid(ByteView s) {
    size_t i = 0;
    const size_t n = s.size();
    while (i < n) {
        uint8_t c = s[i];
        size_t extra;
        uint32_t cp;
        if (c < 0x80) {
            ++i;
            continue;
        } else if ((c & 0xE0) == 0xC0) {
            extra = 1;
            cp = c & 0x1Fu;
        } else if ((c & 0xF0) == 0xE0) {
            extra = 2;
            cp = c & 0x0Fu;
        } else if ((c & 0xF8) == 0xF0) {
            extra = 3;
            cp = c & 0x07u;
        } else {
            return false;
        }
        if (extra > n - i - 1) return false;
        for (size_t k = 1; k <= extra; ++k) {
            uint8_t cc = s[i + k];
            if ((cc & 0xC0) != 0x80) return false;
            cp = (cp << 6) | (cc & 0x3Fu);
        }
        // Reject overlong forms, surrogates and values above U+10FFFF.
        static const uint32_t kMin[4] = {0, 0x80, 0x800, 0x10000};
        if (cp < kMin[extra] || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return false;
        i += extra + 1;
    }
    return true;
}

size_t utf8CodePoints(ByteView s) {
    size_t count = 0;
    for (size_t i = 0; i < s.size(); ++i) {
        if ((s[i] & 0xC0) != 0x80) ++count;
    }
    return count;
}

}  // namespace fido
}  // namespace ahsm
