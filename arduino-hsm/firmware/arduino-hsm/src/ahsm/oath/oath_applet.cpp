// SPDX-License-Identifier: MIT
#include "oath_applet.h"

#include <stdio.h>
#include <string.h>

#include "../common/secure.h"
#include "../common/tlv.h"
#include "../crypto/hmac.h"
#include "../mgmt/device_config.h"

namespace ahsm {

const uint8_t OathApplet::kAid[7] = {0xA0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01};

// Definitions of the in-class constants (ODR-used in C++14).
const size_t OathApplet::kMaxCredentials;
const size_t OathApplet::kMaxNameLength;
const size_t OathApplet::kMaxKeyLength;
const size_t OathApplet::kSaltLength;
const size_t OathApplet::kChallengeLength;
const uint8_t OathApplet::kTypeHotp;
const uint8_t OathApplet::kTypeTotp;
const uint8_t OathApplet::kAlgSha1;
const uint8_t OathApplet::kAlgSha256;
const uint8_t OathApplet::kAlgSha512;
const uint8_t OathApplet::kPropIncreasing;
const uint8_t OathApplet::kPropTouch;

namespace {
// Instructions.
const uint8_t kInsPut = 0x01;
const uint8_t kInsDelete = 0x02;
const uint8_t kInsSetCode = 0x03;
const uint8_t kInsReset = 0x04;
const uint8_t kInsRename = 0x05;
const uint8_t kInsList = 0xA1;
const uint8_t kInsCalculate = 0xA2;
const uint8_t kInsValidate = 0xA3;
const uint8_t kInsCalculateAll = 0xA4;
const uint8_t kInsSendRemaining = 0xA5;

// Tags.
const uint32_t kTagName = 0x71;
const uint32_t kTagNameList = 0x72;
const uint32_t kTagKey = 0x73;
const uint32_t kTagChallenge = 0x74;
const uint32_t kTagResponse = 0x75;
const uint32_t kTagTruncated = 0x76;
const uint32_t kTagHotp = 0x77;
const uint8_t kTagProperty = 0x78;
const uint32_t kTagVersion = 0x79;
const uint32_t kTagImf = 0x7A;
const uint32_t kTagAlgorithm = 0x7B;
const uint32_t kTagTouch = 0x7C;

const uint8_t kRecordVersion = 1;
const char kSaltRecord[] = "oath/salt";
const char kKeyRecord[] = "oath/key";
const char kCredPrefix[] = "oath/c/";

/** Status word for a pending page: 61 00 ("more data, unknown amount"). */
const uint16_t kMorePages = 0x6100;

/** Parsed PUT / SET CODE / ... fields. */
struct Fields {
    ByteView name;
    ByteView name2;
    bool hasName = false;
    bool hasName2 = false;
    ByteView key;
    bool hasKey = false;
    ByteView challenge;
    bool hasChallenge = false;
    ByteView response;
    bool hasResponse = false;
    uint8_t props = 0;
    bool hasImf = false;
    ByteView imf;
};

/**
 * Parse the YKOATH command data. Tag 78 (property) is followed by a single
 * value byte, not by a length (see the protocol description); every other
 * element is a regular TLV.
 */
bool parseFields(ByteView data, Fields& f) {
    ByteReader r(data);
    while (!r.atEnd()) {
        if (r.peek() == kTagProperty) {
            r.u8();
            f.props = r.u8();
            if (!r.ok()) return false;
            continue;
        }
        // Single-byte tags with a short or 0x81 length are all YKOATH uses.
        uint8_t tag = r.u8();
        size_t len = r.u8();
        if (len == 0x81) {
            len = r.u8();
        } else if (len > 0x80) {
            return false;
        }
        ByteView v = r.bytes(len);
        if (!r.ok()) return false;
        switch (tag) {
            case kTagName:
                if (!f.hasName) {
                    f.name = v;
                    f.hasName = true;
                } else {
                    f.name2 = v;
                    f.hasName2 = true;
                }
                break;
            case kTagKey:
                f.key = v;
                f.hasKey = true;
                break;
            case kTagChallenge:
                f.challenge = v;
                f.hasChallenge = true;
                break;
            case kTagResponse:
                f.response = v;
                f.hasResponse = true;
                break;
            case kTagImf:
                f.imf = v;
                f.hasImf = true;
                break;
            default:
                return false;
        }
    }
    return r.ok();
}

/** Write a single-byte-tag TLV (length < 0x80 always holds here). */
void putTlv(ByteWriter& w, uint32_t tag, ByteView v) {
    TlvWriter t(w);
    t.put(tag, v);
}

size_t tlvSize(size_t len) { return 1 + (len < 0x80 ? 1 : 2) + len; }
}  // namespace

OathApplet::OathApplet(SealedStorage& sealed, ISecureElement& se, TouchGate& touch)
    : sealed_(sealed), se_(se), touch_(touch), loaded_(false), index_(), salt_(), hasKey_(false), unlocked_(false),
      challenge_(), pending_(Pending::None), cursor_(0), pendingTruncate_(false), pendingChallenge_(),
      pendingChallengeLen_(0), record_() {}

void OathApplet::recordKey(size_t slot, char out[12]) {
    snprintf(out, 12, "%s%02x", kCredPrefix, static_cast<unsigned>(slot));
}

bool OathApplet::algOf(uint8_t typeAlg, HashAlg& out) {
    switch (typeAlg & 0x0F) {
        case kAlgSha1:
            out = HashAlg::Sha1;
            return true;
        case kAlgSha256:
            out = HashAlg::Sha256;
            return true;
        case kAlgSha512:
            out = HashAlg::Sha512;
            return true;
        default:
            return false;
    }
}

Status OathApplet::loadSalt() {
    size_t len = 0;
    Status s = sealed_.raw().get(kSaltRecord, salt_, sizeof salt_, len);
    if (s == Status::Ok && len == kSaltLength) return Status::Ok;
    if (s != Status::Ok && s != Status::NotFound && s != Status::BufferTooSmall) return s;
    AHSM_TRY(se_.random(salt_, sizeof salt_));
    return sealed_.raw().put(kSaltRecord, ByteView(salt_, sizeof salt_));
}

Status OathApplet::readCredential(size_t slot, Credential& c) {
    char key[12];
    recordKey(slot, key);
    size_t len = 0;
    Status s = sealed_.get(key, record_, sizeof record_, len);
    if (s != Status::Ok) {
        secureZero(record_, sizeof record_);
        return s;
    }
    ByteReader r(ByteView(record_, len));
    uint8_t version = r.u8();
    c.typeAlg = r.u8();
    c.digits = r.u8();
    c.props = r.u8();
    c.nameLen = r.u8();
    if (c.nameLen > kMaxNameLength) r.fail();
    r.copy(c.name, r.ok() ? c.nameLen : 0);
    c.keyLen = r.u8();
    if (c.keyLen > kMaxKeyLength) r.fail();
    r.copy(c.key, r.ok() ? c.keyLen : 0);
    c.counter = r.u32();
    r.copy(c.lastChallenge, kChallengeLength);
    bool good = r.ok() && version == kRecordVersion;
    secureZero(record_, sizeof record_);
    return good ? Status::Ok : Status::Corrupted;
}

Status OathApplet::writeCredential(size_t slot, const Credential& c) {
    ByteWriter w(record_, sizeof record_);
    w.u8(kRecordVersion);
    w.u8(c.typeAlg);
    w.u8(c.digits);
    w.u8(c.props);
    w.u8(c.nameLen);
    w.bytes(c.name, c.nameLen);
    w.u8(c.keyLen);
    w.bytes(c.key, c.keyLen);
    w.u32(c.counter);
    w.bytes(c.lastChallenge, kChallengeLength);
    Status s = w.status();
    if (s == Status::Ok) {
        char key[12];
        recordKey(slot, key);
        s = sealed_.put(key, w.view());
    }
    secureZero(record_, sizeof record_);
    return s;
}

Status OathApplet::ensureLoaded() {
    if (loaded_) return Status::Ok;
    AHSM_TRY(loadSalt());
    hasKey_ = sealed_.exists(kKeyRecord);
    for (size_t i = 0; i < kMaxCredentials; ++i) {
        index_[i].used = false;
        char key[12];
        recordKey(i, key);
        if (!sealed_.exists(key)) continue;
        Credential cred;
        Wipe wipe(&cred, sizeof cred);
        Status s = readCredential(i, cred);
        if (s != Status::Ok) continue;  // Corrupted record: treated as free.
        Entry& e = index_[i];
        e.used = true;
        e.typeAlg = cred.typeAlg;
        e.digits = cred.digits;
        e.props = cred.props;
        e.nameLen = cred.nameLen;
        memcpy(e.name, cred.name, cred.nameLen);
    }
    loaded_ = true;
    return Status::Ok;
}

size_t OathApplet::count() {
    if (!ok(ensureLoaded())) return 0;
    size_t n = 0;
    for (size_t i = 0; i < kMaxCredentials; ++i) n += index_[i].used ? 1 : 0;
    return n;
}

int OathApplet::find(ByteView name) {
    for (size_t i = 0; i < kMaxCredentials; ++i) {
        const Entry& e = index_[i];
        if (e.used && ByteView(e.name, e.nameLen) == name) return static_cast<int>(i);
    }
    return -1;
}

void OathApplet::deselect() {
    unlocked_ = false;
    pending_ = Pending::None;
    secureZero(challenge_, sizeof challenge_);
}

uint16_t OathApplet::select(const Apdu&, ByteWriter& out) {
    deselect();
    if (!ok(ensureLoaded())) return sw::kMemoryFailure;
    putTlv(out, kTagVersion, ByteView(kCompatVersion, 3));
    putTlv(out, kTagName, ByteView(salt_, sizeof salt_));
    if (hasKey_) {
        uint8_t alg = kAlgSha1;
        uint8_t buf[1 + 64];
        size_t len = 0;
        if (ok(sealed_.get(kKeyRecord, buf, sizeof buf, len)) && len >= 1) alg = static_cast<uint8_t>(buf[0] & 0x0F);
        secureZero(buf, sizeof buf);
        if (!ok(se_.random(challenge_, sizeof challenge_))) return sw::kUnknown;
        putTlv(out, kTagChallenge, ByteView(challenge_, sizeof challenge_));
        putTlv(out, kTagAlgorithm, ByteView(&alg, 1));
    } else {
        unlocked_ = true;
    }
    return sw::kOk;
}

uint16_t OathApplet::process(const Apdu& apdu, ByteWriter& out) {
    if ((apdu.cla & 0x80) != 0) return sw::kClaNotSupported;
    if (!ok(ensureLoaded())) return sw::kMemoryFailure;

    // SEND REMAINING continues a paged response; anything else ends it.
    if (apdu.ins == kInsSendRemaining) {
        if (!unlocked_) return sw::kSecurityNotSatisfied;
        if (pending_ == Pending::List) return continueList(out);
        if (pending_ == Pending::CalculateAll) return continueCalculateAll(out);
        return sw::kConditionsNotSatisfied;
    }
    pending_ = Pending::None;

    switch (apdu.ins) {
        case kInsReset:
            return doReset(apdu);
        case kInsValidate:
            return doValidate(apdu, out);
        default:
            break;
    }
    if (!unlocked_) return sw::kSecurityNotSatisfied;
    switch (apdu.ins) {
        case kInsPut:
            return doPut(apdu);
        case kInsDelete:
            return doDelete(apdu);
        case kInsSetCode:
            return doSetCode(apdu);
        case kInsRename:
            return doRename(apdu);
        case kInsList:
            return doList(out);
        case kInsCalculate:
            return doCalculate(apdu, out);
        case kInsCalculateAll:
            return doCalculateAll(apdu, out);
        default:
            return sw::kInsNotSupported;
    }
}

uint16_t OathApplet::doPut(const Apdu& apdu) {
    Fields f;
    if (!parseFields(apdu.data, f) || !f.hasName || !f.hasKey) return sw::kIncorrectData;
    if (f.name.empty() || f.name.size() > kMaxNameLength) return sw::kIncorrectData;
    if (f.key.size() < 2 || f.key.size() - 2 > kMaxKeyLength) return sw::kIncorrectData;
    uint8_t typeAlg = f.key[0];
    uint8_t type = typeAlg & 0xF0;
    HashAlg alg;
    if ((type != kTypeHotp && type != kTypeTotp) || !algOf(typeAlg, alg)) return sw::kIncorrectData;
    uint8_t digits = f.key[1];
    if (digits < 1 || digits > 10) return sw::kIncorrectData;
    if ((f.props & ~(kPropIncreasing | kPropTouch)) != 0) return sw::kIncorrectData;
    uint32_t counter = 0;
    if (f.hasImf) {
        if (f.imf.size() != 4) return sw::kIncorrectData;
        counter = loadBe32(f.imf.data());
    }

    int slot = find(f.name);
    if (slot < 0) {
        for (size_t i = 0; i < kMaxCredentials; ++i) {
            if (!index_[i].used) {
                slot = static_cast<int>(i);
                break;
            }
        }
        if (slot < 0) return sw::kNotEnoughMemory;
    }

    Credential c;
    Wipe wipe(&c, sizeof c);
    memset(&c, 0, sizeof c);
    c.typeAlg = typeAlg;
    c.digits = digits;
    c.props = f.props;
    c.nameLen = static_cast<uint8_t>(f.name.size());
    memcpy(c.name, f.name.data(), f.name.size());
    c.keyLen = static_cast<uint8_t>(f.key.size() - 2);
    memcpy(c.key, f.key.data() + 2, c.keyLen);
    c.counter = counter;
    Status s = writeCredential(static_cast<size_t>(slot), c);
    if (s == Status::NoSpace) return sw::kNotEnoughMemory;
    if (s != Status::Ok) return sw::kMemoryFailure;
    Entry& e = index_[slot];
    e.used = true;
    e.typeAlg = c.typeAlg;
    e.digits = c.digits;
    e.props = c.props;
    e.nameLen = c.nameLen;
    memcpy(e.name, c.name, c.nameLen);
    return sw::kOk;
}

uint16_t OathApplet::doDelete(const Apdu& apdu) {
    Fields f;
    if (!parseFields(apdu.data, f) || !f.hasName) return sw::kIncorrectData;
    int slot = find(f.name);
    if (slot < 0) return sw::kReferenceDataNotUsable;  // 6984: no such object
    char key[12];
    recordKey(static_cast<size_t>(slot), key);
    Status s = sealed_.remove(key);
    if (s != Status::Ok && s != Status::NotFound) return sw::kMemoryFailure;
    index_[slot].used = false;
    return sw::kOk;
}

uint16_t OathApplet::doSetCode(const Apdu& apdu) {
    Fields f;
    if (!parseFields(apdu.data, f) || !f.hasKey) return sw::kIncorrectData;
    if (f.key.empty()) {
        // Remove the access key.
        Status s = sealed_.remove(kKeyRecord);
        if (s != Status::Ok && s != Status::NotFound) return sw::kMemoryFailure;
        hasKey_ = false;
        return sw::kOk;
    }
    HashAlg alg;
    if (f.key.size() < 2 || f.key.size() - 1 > 64 || !algOf(f.key[0], alg)) return sw::kIncorrectData;
    if (!f.hasChallenge || !f.hasResponse || f.challenge.empty()) return sw::kIncorrectData;
    ByteView key = f.key.sub(1);
    uint8_t mac[64];
    Wipe wipeMac(mac, sizeof mac);
    hmac(alg, key, f.challenge, mac);
    if (!ctEqual(f.response, ByteView(mac, hashSize(alg)))) return sw::kReferenceDataNotUsable;
    uint8_t rec[1 + 64];
    Wipe wipeRec(rec, sizeof rec);
    rec[0] = static_cast<uint8_t>(f.key[0] & 0x0F);
    memcpy(rec + 1, key.data(), key.size());
    if (!ok(sealed_.put(kKeyRecord, ByteView(rec, 1 + key.size())))) return sw::kMemoryFailure;
    hasKey_ = true;
    unlocked_ = true;  // The session that set the key stays usable.
    return sw::kOk;
}

uint16_t OathApplet::doReset(const Apdu& apdu) {
    if (apdu.p1 != 0xDE || apdu.p2 != 0xAD) return sw::kIncorrectP1P2;
    for (size_t i = 0; i < kMaxCredentials; ++i) {
        char key[12];
        recordKey(i, key);
        if (sealed_.exists(key)) sealed_.remove(key);
        index_[i].used = false;
    }
    if (sealed_.exists(kKeyRecord)) sealed_.remove(kKeyRecord);
    hasKey_ = false;
    // New salt: a new device id for the hosts.
    if (!ok(se_.random(salt_, sizeof salt_)) || !ok(sealed_.raw().put(kSaltRecord, ByteView(salt_, sizeof salt_)))) {
        return sw::kMemoryFailure;
    }
    unlocked_ = true;
    secureZero(challenge_, sizeof challenge_);
    return sw::kOk;
}

uint16_t OathApplet::doRename(const Apdu& apdu) {
    Fields f;
    if (!parseFields(apdu.data, f) || !f.hasName || !f.hasName2) return sw::kIncorrectData;
    if (f.name2.empty() || f.name2.size() > kMaxNameLength) return sw::kIncorrectData;
    int slot = find(f.name);
    if (slot < 0) return sw::kReferenceDataNotUsable;
    int other = find(f.name2);
    if (other >= 0 && other != slot) return sw::kIncorrectData;  // Name already taken.
    Credential c;
    Wipe wipe(&c, sizeof c);
    if (!ok(readCredential(static_cast<size_t>(slot), c))) return sw::kMemoryFailure;
    c.nameLen = static_cast<uint8_t>(f.name2.size());
    memcpy(c.name, f.name2.data(), f.name2.size());
    if (!ok(writeCredential(static_cast<size_t>(slot), c))) return sw::kMemoryFailure;
    index_[slot].nameLen = c.nameLen;
    memcpy(index_[slot].name, c.name, c.nameLen);
    return sw::kOk;
}

uint16_t OathApplet::doList(ByteWriter& out) {
    cursor_ = 0;
    return continueList(out);
}

uint16_t OathApplet::continueList(ByteWriter& out) {
    pending_ = Pending::None;
    for (; cursor_ < kMaxCredentials; ++cursor_) {
        const Entry& e = index_[cursor_];
        if (!e.used) continue;
        if (tlvSize(1 + e.nameLen) > out.remaining()) {
            pending_ = Pending::List;
            return kMorePages;
        }
        TlvWriter::writeTag(out, kTagNameList);
        TlvWriter::writeLength(out, 1 + e.nameLen);
        out.u8(e.typeAlg);
        out.bytes(e.name, e.nameLen);
    }
    return sw::kOk;
}

Status OathApplet::computeResponse(const Credential& c, ByteView challenge, bool truncate, ByteWriter& out) {
    HashAlg alg;
    if (!algOf(c.typeAlg, alg)) return Status::Corrupted;
    uint8_t mac[64];
    Wipe wipe(mac, sizeof mac);
    hmac(alg, ByteView(c.key, c.keyLen), challenge, mac);
    size_t n = hashSize(alg);
    if (truncate) {
        size_t off = mac[n - 1] & 0x0F;
        uint8_t v[5];
        v[0] = c.digits;
        v[1] = static_cast<uint8_t>(mac[off] & 0x7F);
        v[2] = mac[off + 1];
        v[3] = mac[off + 2];
        v[4] = mac[off + 3];
        putTlv(out, kTagTruncated, ByteView(v, 5));
    } else {
        TlvWriter::writeTag(out, kTagResponse);
        TlvWriter::writeLength(out, 1 + n);
        out.u8(c.digits);
        out.bytes(mac, n);
    }
    return out.status();
}

uint16_t OathApplet::doCalculate(const Apdu& apdu, ByteWriter& out) {
    Fields f;
    if (!parseFields(apdu.data, f) || !f.hasName) return sw::kIncorrectData;
    if (apdu.p2 > 1) return sw::kIncorrectP1P2;
    int slot = find(f.name);
    if (slot < 0) return sw::kReferenceDataNotUsable;
    Credential c;
    Wipe wipe(&c, sizeof c);
    if (!ok(readCredential(static_cast<size_t>(slot), c))) return sw::kMemoryFailure;

    uint8_t counterBytes[8];
    ByteView challenge;
    bool hotp = (c.typeAlg & 0xF0) == kTypeHotp;
    if (hotp) {
        storeBe64(counterBytes, c.counter);
        challenge = ByteView(counterBytes, 8);
    } else {
        if (!f.hasChallenge || f.challenge.size() > kChallengeLength) return sw::kIncorrectData;
        challenge = f.challenge;
        if ((c.props & kPropIncreasing) != 0) {
            uint8_t padded[kChallengeLength] = {0};
            memcpy(padded + (kChallengeLength - challenge.size()), challenge.data(), challenge.size());
            if (memcmp(padded, c.lastChallenge, kChallengeLength) < 0) return sw::kConditionsNotSatisfied;
            memcpy(c.lastChallenge, padded, kChallengeLength);
            if (!ok(writeCredential(static_cast<size_t>(slot), c))) return sw::kMemoryFailure;
        }
    }
    if ((c.props & kPropTouch) != 0) {
        Status t = touch_.require();
        if (t != Status::Ok) return sw::kSecurityNotSatisfied;
    }
    if (hotp) {
        // Persist the moving factor before releasing the code (RFC 4226 7.2).
        uint32_t used = c.counter;
        c.counter = used + 1;
        if (!ok(writeCredential(static_cast<size_t>(slot), c))) return sw::kMemoryFailure;
    }
    Status s = computeResponse(c, challenge, apdu.p2 == 1, out);
    return s == Status::Ok ? sw::kOk : sw::kUnknown;
}

uint16_t OathApplet::doValidate(const Apdu& apdu, ByteWriter& out) {
    Fields f;
    if (!parseFields(apdu.data, f) || !f.hasResponse || !f.hasChallenge) return sw::kIncorrectData;
    if (!hasKey_) return sw::kReferenceDataNotUsable;  // 6984: auth not enabled
    uint8_t rec[1 + 64];
    Wipe wipeRec(rec, sizeof rec);
    size_t len = 0;
    if (!ok(sealed_.get(kKeyRecord, rec, sizeof rec, len)) || len < 2) return sw::kMemoryFailure;
    HashAlg alg;
    if (!algOf(rec[0], alg)) return sw::kMemoryFailure;
    ByteView key(rec + 1, len - 1);
    uint8_t mac[64];
    Wipe wipeMac(mac, sizeof mac);
    size_t n = hashSize(alg);
    hmac(alg, key, ByteView(challenge_, sizeof challenge_), mac);
    if (!ctEqual(f.response, ByteView(mac, n))) {
        unlocked_ = false;
        return sw::kReferenceDataNotUsable;
    }
    unlocked_ = true;
    hmac(alg, key, f.challenge, mac);
    putTlv(out, kTagResponse, ByteView(mac, n));
    return sw::kOk;
}

uint16_t OathApplet::doCalculateAll(const Apdu& apdu, ByteWriter& out) {
    Fields f;
    if (!parseFields(apdu.data, f) || !f.hasChallenge || f.challenge.size() > kChallengeLength) {
        return sw::kIncorrectData;
    }
    if (apdu.p2 > 1) return sw::kIncorrectP1P2;
    pendingTruncate_ = apdu.p2 == 1;
    memcpy(pendingChallenge_, f.challenge.data(), f.challenge.size());
    pendingChallengeLen_ = f.challenge.size();
    cursor_ = 0;
    return continueCalculateAll(out);
}

uint16_t OathApplet::continueCalculateAll(ByteWriter& out) {
    pending_ = Pending::None;
    for (; cursor_ < kMaxCredentials; ++cursor_) {
        const Entry& e = index_[cursor_];
        if (!e.used) continue;
        bool hotp = (e.typeAlg & 0xF0) == kTypeHotp;
        bool touch = (e.props & kPropTouch) != 0;
        HashAlg alg = HashAlg::Sha1;
        algOf(e.typeAlg, alg);
        size_t respLen = (hotp || touch) ? 1 : (pendingTruncate_ ? 5 : 1 + hashSize(alg));
        if (tlvSize(e.nameLen) + tlvSize(respLen) > out.remaining()) {
            pending_ = Pending::CalculateAll;
            return kMorePages;
        }
        putTlv(out, kTagName, ByteView(e.name, e.nameLen));
        if (touch) {
            putTlv(out, kTagTouch, ByteView(&e.digits, 1));
        } else if (hotp) {
            putTlv(out, kTagHotp, ByteView(&e.digits, 1));
        } else {
            Credential c;
            Wipe wipe(&c, sizeof c);
            if (!ok(readCredential(cursor_, c))) return sw::kMemoryFailure;
            if (!ok(computeResponse(c, ByteView(pendingChallenge_, pendingChallengeLen_), pendingTruncate_, out))) {
                return sw::kUnknown;
            }
        }
    }
    return sw::kOk;
}

}  // namespace ahsm
