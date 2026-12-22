// SPDX-License-Identifier: MIT
/*
 * PIV data objects: GET DATA (SP 800-73-4 Part 2 3.1.2) and PUT DATA
 * (3.3.2).
 *
 * Storage decision: certificates, CHUID, CCC, security object, key
 * history, admin data are public (SP 800-73-4 Part 1 Table 3 access rule
 * "Always" for read) and are stored in plain flash under "piv/o/<tag>".
 * Objects whose read requires the PIN (fingerprints, facial image, printed
 * information, iris) are sealed with SealedStorage, since the printed
 * information object holds the PIN-protected management key of ykman.
 *
 * The discovery object (7E) is synthesized and read-only. CHUID and CCC
 * are synthesized from the serial number while none has been written (see
 * AHSM_PIV_SYNTHESIZE_CHUID).
 */
#include "../common/secure.h"
#include "../common/tlv.h"
#include "../crypto/hash.h"
#include "piv_applet.h"

namespace ahsm {

using namespace piv;

namespace {

/** Decode a 1-3 byte object identifier. */
bool parseObjectId(ByteView v, uint32_t& tag) {
    if (v.empty() || v.size() > 3) return false;
    tag = 0;
    for (size_t i = 0; i < v.size(); ++i) tag = (tag << 8) | v[i];
    return true;
}

/**
 * FASC-N of a non-federal issuer, as written by `ykman piv objects
 * generate chuid`: agency 9999, system 9999, credential 999999, CS 0,
 * ICI 1, PI 0000000000, OC 3, OI 0000, POA 1 (BCD with odd parity + LRC).
 */
const uint8_t kFascN[25] = {0xD4, 0xE7, 0x39, 0xDA, 0x73, 0x9C, 0xED, 0x39, 0xCE, 0x73, 0x9D, 0x83, 0x68,
                            0x58, 0x21, 0x08, 0x42, 0x10, 0x84, 0x21, 0xC8, 0x42, 0x10, 0xC3, 0xEB};

}  // namespace

uint16_t PivApplet::cmdGetData(const Apdu& apdu, ByteWriter& out) {
    if (apdu.p1 != 0x3F || apdu.p2 != 0xFF) return sw::kIncorrectP1P2;
    TlvReader tr(apdu.data);
    Tlv t;
    uint32_t tag = 0;
    if (!tr.next(t) || t.tag != kTagObjectId || !tr.atEnd() || !parseObjectId(t.value, tag)) {
        return sw::kIncorrectData;
    }
    if (!isValidObjectTag(tag)) return sw::kFileNotFound;
    if (tag == kObjDiscovery) return writeDiscovery(out);
    const bool protectedObject = isPinProtectedObject(tag);
    if (protectedObject && !pinVerified_) return sw::kSecurityNotSatisfied;

    char key[kMaxStorageKey];
    objectKey(tag, key);
    size_t len = 0;
    Status s = protectedObject ? storage_.get(key, scratch_, sizeof scratch_, len)
                               : storage_.raw().get(key, scratch_, sizeof scratch_, len);
    if (s == Status::NotFound) {
        return writeSynthesized(tag, out);
    }
    if (!ok(s)) return sw::fromStatus(s);
    if (tag == kObjBitGroup) {
        out.bytes(scratch_, len);  // Stored as the complete 7F61 template.
    } else {
        TlvWriter(out).put(kTagObjectData, ByteView(scratch_, len));
    }
    if (protectedObject) secureZero(scratch_, len);
    return sw::kOk;
}

uint16_t PivApplet::cmdPutData(const Apdu& apdu) {
    if (apdu.p1 != 0x3F || apdu.p2 != 0xFF) return sw::kIncorrectP1P2;
    if (!mgmtAuth_) return sw::kSecurityNotSatisfied;
    TlvReader tr(apdu.data);
    Tlv t;
    if (!tr.next(t)) return sw::kIncorrectData;

    uint32_t tag = 0;
    ByteView value;
    if (t.tag == kObjBitGroup) {
        // SP 800-73-4: the BIT group template is written as itself.
        if (!tr.atEnd()) return sw::kIncorrectData;
        tag = kObjBitGroup;
        value = apdu.data;
    } else if (t.tag == kObjDiscovery) {
        return sw::kIncorrectData;  // Read-only (synthesized).
    } else {
        if (t.tag != kTagObjectId || !parseObjectId(t.value, tag)) return sw::kIncorrectData;
        Tlv d;
        if (!tr.next(d) || d.tag != kTagObjectData || !tr.atEnd()) return sw::kIncorrectData;
        if (!isValidObjectTag(tag) || tag == kObjDiscovery || tag == kObjBitGroup) return sw::kIncorrectData;
        value = d.value;
    }
    if (value.size() > kMaxObjectSize) return sw::kNotEnoughMemory;

    char key[kMaxStorageKey];
    objectKey(tag, key);
    Status s;
    if (value.empty() || (tag == kObjBitGroup && t.value.empty())) {
        // Yubico: an empty object deletes it.
        s = storage_.raw().remove(key);
        if (s == Status::NotFound) s = Status::Ok;
    } else if (isPinProtectedObject(tag)) {
        s = storage_.put(key, value);
    } else {
        s = storage_.raw().put(key, value);
    }
    return sw::fromStatus(s);
}

uint16_t PivApplet::writeDiscovery(ByteWriter& out) {
    // SP 800-73-4 Part 1 Table 18: AID and PIN usage policy (PIV PIN only,
    // no global PIN, no pairing code, no virtual contact interface).
    static const uint8_t kPinPolicy[2] = {0x40, 0x00};
    TlvWriter tw(out);
    size_t m = tw.begin(kObjDiscovery);
    tw.put(0x4F, aid());
    tw.put(0x5F2F, ByteView(kPinPolicy));
    tw.end(m);
    return sw::kOk;
}

uint16_t PivApplet::writeSynthesized(uint32_t tag, ByteWriter& out) {
#if AHSM_PIV_SYNTHESIZE_CHUID
    if (tag != kObjChuid && tag != kObjCardCapability) return sw::kFileNotFound;
    // Identifiers derived from the serial number and the card generation
    // (incremented by RESET), so they are stable but change after a reset.
    uint8_t seed[32];
    uint8_t input[8 + 4 + 4];
    memcpy(input, tag == kObjChuid ? "piv/guid" : "piv/ccc_", 8);
    storeBe32(input + 8, identity_.serial);
    storeBe32(input + 12, generation_);
    Sha256::hash(ByteView(input, sizeof input), seed);

    TlvWriter tw(out);
    size_t m = tw.begin(kTagObjectData);
    if (tag == kObjChuid) {
        // RFC 4122 variant bits on a hash-based GUID.
        seed[6] = static_cast<uint8_t>((seed[6] & 0x0F) | 0x80);
        seed[8] = static_cast<uint8_t>((seed[8] & 0x3F) | 0x80);
        static const char kExpiry[] = "20300101";
        tw.put(0x30, ByteView(kFascN));
        tw.put(0x34, ByteView(seed, 16));
        tw.put(0x35, ByteView::fromString(kExpiry));
        tw.put(0x3E, ByteView());  // Empty issuer asymmetric signature.
        tw.put(0xFE, ByteView());  // Error detection code.
    } else {
        // Card Capability Container (SP 800-73-4 Part 1 Table 8), same
        // layout as `ykman piv objects generate ccc`.
        uint8_t cardId[21] = {0xA0, 0x00, 0x00, 0x01, 0x16, 0xFF, 0x02};
        memcpy(cardId + 7, seed, 14);
        tw.put(0xF0, ByteView(cardId));
        tw.putU8(0xF1, 0x21);
        tw.putU8(0xF2, 0x21);
        tw.put(0xF3, ByteView());
        tw.putU8(0xF4, 0x00);
        tw.putU8(0xF5, 0x10);
        tw.put(0xF6, ByteView());
        tw.put(0xF7, ByteView());
        tw.put(0xFA, ByteView());
        tw.put(0xFB, ByteView());
        tw.put(0xFC, ByteView());
        tw.put(0xFD, ByteView());
        tw.put(0xFE, ByteView());
    }
    tw.end(m);
    return sw::kOk;
#else
    (void)tag;
    (void)out;
    return sw::kFileNotFound;
#endif
}

}  // namespace ahsm
