// SPDX-License-Identifier: MIT
/**
 * @file key_import.cpp
 * @brief Private key template parser (see key_import.h).
 */
#include "key_import.h"

#include "../common/tlv.h"

namespace ahsm {
namespace openpgp {

namespace {

/** Read a BER length (short form, 81, 82) from @p r. */
bool readLength(ByteReader& r, size_t& len) {
    uint8_t l = r.u8();
    if (l < 0x80) {
        len = l;
    } else if (l == 0x81) {
        len = r.u8();
    } else if (l == 0x82) {
        len = r.u16();
    } else {
        return false;
    }
    return r.ok();
}

/** Read a BER tag of one or two bytes from @p r. */
bool readTag(ByteReader& r, uint32_t& tag) {
    uint8_t first = r.u8();
    tag = first;
    if ((first & 0x1F) == 0x1F) {
        uint8_t b = r.u8();
        if (b & 0x80) return false;  // Three-byte tags are not used here.
        tag = (tag << 8) | b;
    }
    return r.ok();
}

}  // namespace

Status parseCrt(ByteView data, KeySlot& slot, size_t& consumed) {
    TlvReader r(data);
    Tlv crt;
    if (!r.next(crt)) return Status::InvalidArgument;
    switch (crt.tag) {
        case 0xB6: slot = KeySlot::Sig; break;
        case 0xB8: slot = KeySlot::Dec; break;
        case 0xA4: slot = KeySlot::Aut; break;
        default: return Status::InvalidArgument;
    }
    // Optional key reference 84 01 kr: must agree with the template tag.
    if (!crt.value.empty()) {
        Tlv kr;
        if (!TlvReader::find(crt.value, 0x84, kr) || kr.value.size() != 1) return Status::InvalidArgument;
        const uint8_t expected = static_cast<uint8_t>(static_cast<uint8_t>(slot) + 1);
        if (kr.value[0] != expected) return Status::InvalidArgument;
    }
    // The value view points into @p data, also when it is empty.
    consumed = static_cast<size_t>(crt.value.data() + crt.value.size() - data.data());
    return Status::Ok;
}

Status parseKeyImport(ByteView data, KeyImportParts& out) {
    out = KeyImportParts();
    TlvReader outer(data);
    Tlv ehl;
    if (!outer.next(ehl) || ehl.tag != 0x4D || !outer.atEnd()) return Status::InvalidArgument;

    size_t crtLen = 0;
    AHSM_TRY(parseCrt(ehl.value, out.slot, crtLen));

    TlvReader inner(ehl.value.sub(crtLen));
    Tlv tmpl, values;
    if (!inner.next(tmpl) || tmpl.tag != 0x7F48) return Status::InvalidArgument;
    if (!inner.next(values) || values.tag != 0x5F48 || !inner.atEnd()) return Status::InvalidArgument;

    ByteReader list(tmpl.value);
    ByteReader vals(values.value);
    while (!list.atEnd()) {
        uint32_t tag = 0;
        size_t len = 0;
        if (!readTag(list, tag) || !readLength(list, len)) return Status::InvalidArgument;
        ByteView v = vals.bytes(len);
        if (!vals.ok()) return Status::InvalidArgument;
        if (tag >= 0x91 && tag <= 0x99) {
            size_t index = tag - 0x91;
            if (!out.part[index].empty()) return Status::InvalidArgument;  // Duplicate.
            out.part[index] = v;
        }
    }
    if (!list.ok() || !vals.atEnd()) return Status::InvalidArgument;
    return Status::Ok;
}

}  // namespace openpgp
}  // namespace ahsm
