// SPDX-License-Identifier: MIT
/**
 * @file openpgp_applet.cpp
 * @brief OpenPGP card 3.4.1 applet (see openpgp_applet.h).
 *
 * Section numbers in comments refer to the OpenPGP card specification
 * 3.4.1. Status words follow the specification and the behavior GnuPG's
 * scdaemon (app-openpgp.c) expects:
 *
 *  - 6982 security status not satisfied (PIN missing / wrong PIN),
 *  - 6983 PIN blocked, 63Cx retries left (VERIFY status query),
 *  - 6985 conditions of use not satisfied (touch missing),
 *  - 6A80 incorrect data, 6A88 referenced data (DO, key) not found,
 *  - 6285 selected file in termination state.
 */
#include "openpgp_applet.h"

#include "../common/secure.h"
#include "../common/tlv.h"
#include "../crypto/asn1.h"
#include "key_import.h"

namespace ahsm {
namespace openpgp {

namespace {

// Instructions (§7.1).
const uint8_t kInsVerify = 0x20;
const uint8_t kInsChangeReferenceData = 0x24;
const uint8_t kInsResetRetryCounter = 0x2C;
const uint8_t kInsPso = 0x2A;
const uint8_t kInsActivateFile = 0x44;
const uint8_t kInsGenerate = 0x47;
const uint8_t kInsGetChallenge = 0x84;
const uint8_t kInsInternalAuthenticate = 0x88;
const uint8_t kInsSelectData = 0xA5;
const uint8_t kInsGetData = 0xCA;
const uint8_t kInsGetNextData = 0xCC;
const uint8_t kInsPutData = 0xDA;
const uint8_t kInsPutDataOdd = 0xDB;
const uint8_t kInsTerminateDf = 0xE6;
// Yubico extensions (used by ykman).
const uint8_t kInsGetVersion = 0xF1;
const uint8_t kInsSetPinRetries = 0xF2;

/** Selected file is in termination state (§7.2.16). */
const uint16_t kSwTerminated = 0x6285;

const uint8_t kStateVersion = 0x01;
const size_t kStateSize = 1 + 1 + 4 + 1 + 3 + 3 + kSlotCount * (1 + kMaxAttrLen) + 60 + 60 + 12;
const char kStateKey[] = "pgp/state";

const uint8_t kDefaultPw1[] = {'1', '2', '3', '4', '5', '6'};
const uint8_t kDefaultPw3[] = {'1', '2', '3', '4', '5', '6', '7', '8'};

/**
 * Historical bytes (§6, ISO 7816-4 §8.1.1): category 00, card capabilities
 * 73 00 00 E0 (command chaining, extended Lc/Le, extended length
 * information in EF.ATR/INFO), status 05 90 00.
 */
const uint8_t kHistorical[] = {0x00, 0x73, 0x00, 0x00, 0xE0, 0x05, 0x90, 0x00};

/** Extended length information 7F66 (§4.1.3.1): max command / response. */
const uint8_t kExtendedLength[] = {0x02, 0x02, 0x08, 0x00, 0x02, 0x02, 0x08, 0x00};

/** General feature management 7F74: 81 01 20 = button present. */
const uint8_t kGeneralFeatures[] = {0x81, 0x01, 0x20};

/** Every key type the applet can describe, in FA order. */
const KeyType kAllTypes[] = {KeyType::Rsa2048,           KeyType::Rsa3072,           KeyType::Rsa4096,
                             KeyType::EcP256,            KeyType::EcP384,            KeyType::EcP521,
                             KeyType::EcSecp256k1,       KeyType::EcBrainpoolP256r1, KeyType::EcBrainpoolP384r1,
                             KeyType::EcBrainpoolP512r1, KeyType::Ed25519,           KeyType::X25519};

uint8_t bcd(uint8_t v) { return static_cast<uint8_t>(((v / 10) % 10) << 4 | (v % 10)); }

void certKey(char* out, uint8_t occurrence) {
    memcpy(out, "pgp/cert/", 9);
    out[9] = static_cast<char>('0' + occurrence);
    out[10] = '\0';
}

/** Strip leading zero bytes of a big-endian integer. */
ByteView stripZeros(ByteView v) {
    size_t i = 0;
    while (i < v.size() && v[i] == 0) ++i;
    return v.sub(i);
}

uint16_t swFrom(Status s) { return sw::fromStatus(s); }

}  // namespace

OpenPgpApplet::OpenPgpApplet(ISecureElement& se, SealedStorage& storage, TouchGate& touch,
                             const DeviceIdentity& identity)
    : se_(se), storage_(storage), touch_(touch), identity_(identity), aid_(), pw1_(storage, se, "pgp-pw1", 3),
      pw3_(storage, se, "pgp-pw3", 3), rc_(storage, se, "pgp-rc", 3), state_(), ready_(false), pw1Sign_(false),
      pw1Other_(false), pw3Ok_(false), certOccurrence_(0), scratch_(), scratch2_(), doBuf_(), pub_() {
    static const uint8_t kRidPix[] = {0xD2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x03, 0x04};
    memcpy(aid_, kRidPix, sizeof kRidPix);
    storeBe16(aid_ + 8, kManufacturerId);
    storeBe32(aid_ + 10, identity_.serial);
    aid_[14] = 0x00;
    aid_[15] = 0x00;
}

// ---- Lifecycle ----------------------------------------------------------------

ObjectId OpenPgpApplet::slotOid(KeySlot slot) {
    switch (slot) {
        case KeySlot::Sig: return oid::kOpenPgpSig;
        case KeySlot::Dec: return oid::kOpenPgpDec;
        case KeySlot::Aut: return oid::kOpenPgpAut;
    }
    return oid::kOpenPgpSig;
}

void OpenPgpApplet::doKey(char* out, uint16_t tag) {
    static const char* kHex = "0123456789ABCDEF";
    memcpy(out, "pgp/do/", 7);
    for (int i = 0; i < 4; ++i) {
        out[7 + i] = kHex[(tag >> (12 - 4 * i)) & 0xF];
    }
    out[11] = '\0';
}

void OpenPgpApplet::defaultState(PgpState& s) {
    s = PgpState();
    // RSA 2048 like a YubiKey 5; NIST P-256 when the SE has no RSA.
    const bool rsa = se_.supports(KeyType::Rsa2048);
    for (size_t i = 0; i < kSlotCount; ++i) {
        KeyType t = rsa ? KeyType::Rsa2048 : KeyType::EcP256;
        encodeAttributes(t, static_cast<KeySlot>(i), s.attr[i]);
    }
}

Status OpenPgpApplet::saveState(const PgpState& s) {
    uint8_t buf[kStateSize];
    ByteWriter w(buf, sizeof buf);
    w.u8(kStateVersion);
    w.u8(static_cast<uint8_t>((s.terminated ? 0x01 : 0x00) | (s.pw1Multi ? 0x02 : 0x00)));
    w.u32(s.sigCount);
    w.u8(s.rcMaxRetries);
    w.bytes(s.keyStatus, kSlotCount);
    w.bytes(s.uif, kSlotCount);
    for (size_t i = 0; i < kSlotCount; ++i) {
        w.u8(static_cast<uint8_t>(s.attr[i].len));
        w.bytes(s.attr[i].data, kMaxAttrLen);
    }
    w.bytes(s.fp, sizeof s.fp);
    w.bytes(s.caFp, sizeof s.caFp);
    w.bytes(s.date, sizeof s.date);
    AHSM_TRY(w.status());
    AHSM_TRY(storage_.put(kStateKey, w.view()));
    if (&s != &state_) state_ = s;
    return Status::Ok;
}

Status OpenPgpApplet::loadState() {
    uint8_t buf[kStateSize + 1];
    size_t len = 0;
    Status s = storage_.get(kStateKey, buf, sizeof buf, len);
    if (s == Status::BufferTooSmall) return Status::Corrupted;
    AHSM_TRY(s);
    if (len != kStateSize) return Status::Corrupted;
    ByteReader r(ByteView(buf, len));
    PgpState st;
    if (r.u8() != kStateVersion) return Status::Corrupted;
    uint8_t flags = r.u8();
    st.terminated = (flags & 0x01) != 0;
    st.pw1Multi = (flags & 0x02) != 0;
    st.sigCount = r.u32();
    st.rcMaxRetries = r.u8();
    r.copy(st.keyStatus, kSlotCount);
    r.copy(st.uif, kSlotCount);
    for (size_t i = 0; i < kSlotCount; ++i) {
        st.attr[i].len = r.u8();
        r.copy(st.attr[i].data, kMaxAttrLen);
        KeyType t;
        if (st.attr[i].len > kMaxAttrLen || !ok(parseAttributes(st.attr[i].view(), static_cast<KeySlot>(i), t))) {
            return Status::Corrupted;
        }
    }
    r.copy(&st.fp[0][0], sizeof st.fp);
    r.copy(&st.caFp[0][0], sizeof st.caFp);
    r.copy(&st.date[0][0], sizeof st.date);
    if (!r.ok() || !r.atEnd() || st.rcMaxRetries < 1 || st.rcMaxRetries > 15) return Status::Corrupted;
    state_ = st;
    return Status::Ok;
}

Status OpenPgpApplet::setDefaultPins() {
    AHSM_TRY(pw1_.set(ByteView(kDefaultPw1), static_cast<uint8_t>(sizeof kDefaultPw1)));
    return pw3_.set(ByteView(kDefaultPw3), static_cast<uint8_t>(sizeof kDefaultPw3));
}

Status OpenPgpApplet::begin() {
    ready_ = false;
    clearSession();
    AHSM_TRY(pw1_.load());
    AHSM_TRY(pw3_.load());
    AHSM_TRY(rc_.load());
    Status s = loadState();
    if (s == Status::NotFound) {
        // Fresh card (or interrupted factory reset): everything to defaults.
        PgpState st;
        defaultState(st);
        AHSM_TRY(rc_.erase());
        AHSM_TRY(setDefaultPins());
        AHSM_TRY(saveState(st));
    } else {
        AHSM_TRY(s);
        // Power-loss recovery: a missing PIN record gets its default.
        if (!pw1_.isSet()) AHSM_TRY(pw1_.set(ByteView(kDefaultPw1), static_cast<uint8_t>(sizeof kDefaultPw1)));
        if (!pw3_.isSet()) AHSM_TRY(pw3_.set(ByteView(kDefaultPw3), static_cast<uint8_t>(sizeof kDefaultPw3)));
    }
    if (!rc_.isSet()) AHSM_TRY(rc_.setMaxRetries(state_.rcMaxRetries));
    ready_ = true;
    return Status::Ok;
}

void OpenPgpApplet::clearSession() {
    pw1Sign_ = false;
    pw1Other_ = false;
    pw3Ok_ = false;
    certOccurrence_ = 0;
}

void OpenPgpApplet::deselect() { clearSession(); }

Status OpenPgpApplet::factoryReset() {
    for (size_t i = 0; i < kSlotCount; ++i) {
        Status s = se_.erase(slotOid(static_cast<KeySlot>(i)));
        if (s != Status::Ok && s != Status::NotFound) return s;
    }
    AHSM_TRY(pw1_.erase());
    AHSM_TRY(pw3_.erase());
    AHSM_TRY(rc_.erase());
    Status s = storage_.raw().removePrefix("pgp/");
    if (s != Status::Ok && s != Status::NotFound) return s;
    // From here on, an interruption is completed by begin() (state missing).
    PgpState st;
    defaultState(st);
    AHSM_TRY(setDefaultPins());
    AHSM_TRY(saveState(st));
    AHSM_TRY(rc_.setMaxRetries(st.rcMaxRetries));
    clearSession();
    return Status::Ok;
}

KeyType OpenPgpApplet::slotKeyType(KeySlot slot) {
    KeyType t = KeyType::None;
    parseAttributes(state_.attr[static_cast<size_t>(slot)].view(), slot, t);
    return t;
}

// ---- Dispatch -----------------------------------------------------------------

uint16_t OpenPgpApplet::select(const Apdu& apdu, ByteWriter& out) {
    (void)apdu;
    (void)out;
    if (!ready_) return sw::kConditionsNotSatisfied;
    certOccurrence_ = 0;
    return state_.terminated ? kSwTerminated : sw::kOk;
}

uint16_t OpenPgpApplet::process(const Apdu& apdu, ByteWriter& out) {
    if (!ready_) return sw::kConditionsNotSatisfied;
    if (state_.terminated) {
        if (apdu.ins == kInsActivateFile) return activate();
        return kSwTerminated;
    }
    if ((apdu.cla & 0x80) != 0) return sw::kClaNotSupported;
    const uint16_t p1p2 = static_cast<uint16_t>(apdu.p1 << 8 | apdu.p2);
    switch (apdu.ins) {
        case kInsGetData: return getData(p1p2, out);
        case kInsGetNextData: return getNextData(apdu, out);
        case kInsSelectData: return selectData(apdu);
        case kInsPutData: return putData(p1p2, apdu.data);
        case kInsPutDataOdd: return putDataOdd(apdu);
        case kInsVerify: return verify(apdu);
        case kInsChangeReferenceData: return changeReferenceData(apdu);
        case kInsResetRetryCounter: return resetRetryCounter(apdu);
        case kInsGenerate: return generate(apdu, out);
        case kInsPso: return pso(apdu, out);
        case kInsInternalAuthenticate: return internalAuthenticate(apdu, out);
        case kInsGetChallenge: return getChallenge(apdu, out);
        case kInsTerminateDf: return terminate();
        case kInsActivateFile: return activate();
        case kInsGetVersion: return getVersion(out);
        case kInsSetPinRetries: return setPinRetries(apdu);
        default: return sw::kInsNotSupported;
    }
}

// ---- GET DATA -----------------------------------------------------------------

uint16_t OpenPgpApplet::readDo(const char* key, ByteWriter& out) {
    size_t len = 0;
    Status s = storage_.get(key, doBuf_, sizeof doBuf_, len);
    if (s == Status::NotFound) return sw::kOk;  // Defined but empty.
    if (!ok(s)) return sw::kMemoryFailure;
    out.bytes(doBuf_, len);
    secureZero(doBuf_, len);
    return sw::kOk;
}

uint16_t OpenPgpApplet::storeDo(const char* key, ByteView value) {
    Status s = value.empty() ? storage_.remove(key) : storage_.put(key, value);
    if (s == Status::NotFound && value.empty()) return sw::kOk;
    if (s == Status::NoSpace) return sw::kNotEnoughMemory;
    return ok(s) ? sw::kOk : sw::kMemoryFailure;
}

uint16_t OpenPgpApplet::writeDoTlv(uint16_t tag, ByteWriter& out) {
    char key[kMaxStorageKey];
    doKey(key, tag);
    TlvWriter t(out);
    size_t m = t.begin(tag);
    uint16_t s = readDo(key, out);
    t.end(m);
    return s;
}

uint16_t OpenPgpApplet::writeCardholder(ByteWriter& out) {
    TlvWriter t(out);
    size_t m = t.begin(0x65);
    uint16_t s = writeDoTlv(0x5B, out);
    if (s == sw::kOk) s = writeDoTlv(0x5F2D, out);
    if (s == sw::kOk) s = writeDoTlv(0x5F35, out);
    t.end(m);
    return s;
}

bool OpenPgpApplet::writeExtendedCapabilities(ByteWriter& out) {
    // §4.4.3.7: GET CHALLENGE, key import, PW status changeable, private
    // DOs, algorithm attributes changeable, KDF-DO. No secure messaging,
    // no AES PSO, no MSE.
    out.u8(0x7D);
    out.u8(0x00);  // Secure messaging algorithm: none.
    out.u16(static_cast<uint16_t>(kMaxChallenge));
    out.u16(static_cast<uint16_t>(kMaxCertificate));
    out.u16(static_cast<uint16_t>(kMaxSpecialDo));
    out.u8(0x00);  // PIN block 2 format: not supported.
    out.u8(0x00);  // MSE for DEC/AUT keys: not supported.
    return out.ok();
}

bool OpenPgpApplet::writePwStatus(ByteWriter& out) {
    // §4.4.3.6: multi-signature flag, max lengths (UTF-8 format), retries.
    out.u8(state_.pw1Multi ? 0x01 : 0x00);
    out.u8(static_cast<uint8_t>(kMaxPinLength));
    out.u8(static_cast<uint8_t>(kMaxPinLength));
    out.u8(static_cast<uint8_t>(kMaxPinLength));
    out.u8(pw1_.retries());
    out.u8(rc_.isSet() ? rc_.retries() : 0);
    out.u8(pw3_.retries());
    return out.ok();
}

bool OpenPgpApplet::writeKeyInformation(ByteWriter& out) {
    for (size_t i = 0; i < kSlotCount; ++i) {
        out.u8(static_cast<uint8_t>(i + 1));
        out.u8(state_.keyStatus[i]);
    }
    return out.ok();
}

bool OpenPgpApplet::writeDiscretionary(ByteWriter& out) {
    TlvWriter t(out);
    size_t m = t.begin(0x73);
    size_t c0 = t.begin(0xC0);
    writeExtendedCapabilities(out);
    t.end(c0);
    for (size_t i = 0; i < kSlotCount; ++i) {
        t.put(0xC1 + static_cast<uint32_t>(i), state_.attr[i].view());
    }
    size_t c4 = t.begin(0xC4);
    writePwStatus(out);
    t.end(c4);
    t.put(0xC5, ByteView(&state_.fp[0][0], sizeof state_.fp));
    t.put(0xC6, ByteView(&state_.caFp[0][0], sizeof state_.caFp));
    t.put(0xCD, ByteView(&state_.date[0][0], sizeof state_.date));
    size_t de = t.begin(0xDE);
    writeKeyInformation(out);
    t.end(de);
    for (size_t i = 0; i < kSlotCount; ++i) {
        uint8_t uif[2] = {state_.uif[i], 0x20};
        t.put(0xD6 + static_cast<uint32_t>(i), ByteView(uif, 2));
    }
    t.end(m);
    return out.ok();
}

uint16_t OpenPgpApplet::writeApplicationData(ByteWriter& out) {
    TlvWriter t(out);
    size_t m = t.begin(0x6E);
    t.put(0x4F, aid());
    t.put(0x5F52, ByteView(kHistorical));
    t.put(0x7F74, ByteView(kGeneralFeatures));
    t.put(0x7F66, ByteView(kExtendedLength));
    writeDiscretionary(out);
    t.end(m);
    return sw::kOk;
}

bool OpenPgpApplet::writeSecuritySupport(ByteWriter& out) {
    TlvWriter t(out);
    size_t m = t.begin(0x7A);
    uint8_t counter[3] = {static_cast<uint8_t>(state_.sigCount >> 16), static_cast<uint8_t>(state_.sigCount >> 8),
                          static_cast<uint8_t>(state_.sigCount)};
    t.put(0x93, ByteView(counter, 3));
    t.end(m);
    return out.ok();
}

bool OpenPgpApplet::writeAlgorithmInformation(ByteWriter& out) {
    TlvWriter t(out);
    size_t m = t.begin(0xFA);
    for (size_t i = 0; i < kSlotCount; ++i) {
        KeySlot slot = static_cast<KeySlot>(i);
        for (KeyType kt : kAllTypes) {
            if (!se_.supports(kt) || !slotAccepts(slot, kt)) continue;
            AlgorithmAttributes a;
            if (ok(encodeAttributes(kt, slot, a))) t.put(0xC1 + static_cast<uint32_t>(i), a.view());
        }
    }
    t.end(m);
    return out.ok();
}

uint16_t OpenPgpApplet::getData(uint16_t tag, ByteWriter& out) {
    char key[kMaxStorageKey];
    TlvWriter t(out);
    switch (tag) {
        case 0x004F:
            out.bytes(aid());
            return sw::kOk;
        case 0x005B:
        case 0x005E:
        case 0x5F2D:
        case 0x5F35:
        case 0x5F50:
        case 0x0101:
        case 0x0102:
            doKey(key, tag);
            return readDo(key, out);
        case 0x0103:  // Private DO 3: readable after PW1 (82).
            if (!pw1Other_) return sw::kSecurityNotSatisfied;
            doKey(key, tag);
            return readDo(key, out);
        case 0x0104:  // Private DO 4: readable after PW3.
            if (!pw3Ok_) return sw::kSecurityNotSatisfied;
            doKey(key, tag);
            return readDo(key, out);
        case 0x0065: return writeCardholder(out);
        case 0x5F52: out.bytes(ByteView(kHistorical)); return sw::kOk;
        case 0x006E: return writeApplicationData(out);
        case 0x0073: writeDiscretionary(out); return sw::kOk;
        case 0x007A: writeSecuritySupport(out); return sw::kOk;
        case 0x0093: {
            uint8_t counter[3] = {static_cast<uint8_t>(state_.sigCount >> 16),
                                  static_cast<uint8_t>(state_.sigCount >> 8), static_cast<uint8_t>(state_.sigCount)};
            out.bytes(counter, 3);
            return sw::kOk;
        }
        case 0x7F21:
            certKey(key, certOccurrence_);
            return readDo(key, out);
        case 0x00C0: writeExtendedCapabilities(out); return sw::kOk;
        case 0x00C1:
        case 0x00C2:
        case 0x00C3: out.bytes(state_.attr[tag - 0xC1].view()); return sw::kOk;
        case 0x00C4: writePwStatus(out); return sw::kOk;
        case 0x00C5: out.bytes(&state_.fp[0][0], sizeof state_.fp); return sw::kOk;
        case 0x00C6: out.bytes(&state_.caFp[0][0], sizeof state_.caFp); return sw::kOk;
        case 0x00C7:
        case 0x00C8:
        case 0x00C9: out.bytes(state_.fp[tag - 0xC7], 20); return sw::kOk;
        case 0x00CA:
        case 0x00CB:
        case 0x00CC: out.bytes(state_.caFp[tag - 0xCA], 20); return sw::kOk;
        case 0x00CD: out.bytes(&state_.date[0][0], sizeof state_.date); return sw::kOk;
        case 0x00CE:
        case 0x00CF:
        case 0x00D0: out.bytes(state_.date[tag - 0xCE], 4); return sw::kOk;
        case 0x00D6:
        case 0x00D7:
        case 0x00D8:
            out.u8(state_.uif[tag - 0xD6]);
            out.u8(0x20);  // General feature: button.
            return sw::kOk;
        case 0x00DE: writeKeyInformation(out); return sw::kOk;
        case 0x00F9: {
            doKey(key, tag);
            size_t before = out.size();
            uint16_t s = readDo(key, out);
            if (s == sw::kOk && out.size() == before) {
                const uint8_t kNoKdf[] = {0x81, 0x01, 0x00};
                out.bytes(ByteView(kNoKdf));
            }
            return s;
        }
        case 0x00FA: writeAlgorithmInformation(out); return sw::kOk;
        case 0x7F66: t.put(0x7F66, ByteView(kExtendedLength)); return sw::kOk;
        case 0x7F74: t.put(0x7F74, ByteView(kGeneralFeatures)); return sw::kOk;
        default: return sw::kReferenceNotFound;
    }
}

uint16_t OpenPgpApplet::getNextData(const Apdu& apdu, ByteWriter& out) {
    // §7.2.8: only the cardholder certificate has several occurrences.
    if (apdu.p1 != 0x7F || apdu.p2 != 0x21) return sw::kReferenceNotFound;
    if (certOccurrence_ >= kSlotCount - 1) return sw::kReferenceNotFound;
    ++certOccurrence_;
    return getData(0x7F21, out);
}

uint16_t OpenPgpApplet::selectData(const Apdu& apdu) {
    // §7.2.5: P1 = occurrence (0..2), P2 = 04, data = 60 04 5C 02 7F 21.
    if (apdu.p2 != 0x04 || apdu.p1 >= kSlotCount) return sw::kIncorrectP1P2;
    ByteView d = apdu.data;
    // Some GnuPG versions prefix the template with a spurious length byte.
    if (!d.empty() && d[0] != 0x60 && d[0] == d.size() - 1) d = d.sub(1);
    Tlv outer, inner;
    if (!TlvReader::find(d, 0x60, outer) || !TlvReader::find(outer.value, 0x5C, inner)) return sw::kIncorrectData;
    const uint8_t kCert[] = {0x7F, 0x21};
    if (inner.value != ByteView(kCert)) return sw::kReferenceNotFound;
    certOccurrence_ = apdu.p1;
    return sw::kOk;
}

// ---- PUT DATA -----------------------------------------------------------------

uint16_t OpenPgpApplet::putData(uint16_t tag, ByteView data) {
    // §4.4.1 access conditions: private DOs 1 and 3 need PW1 (82),
    // everything else PW3.
    const bool userDo = tag == 0x0101 || tag == 0x0103;
    if (userDo ? !pw1Other_ : !pw3Ok_) return sw::kSecurityNotSatisfied;

    char key[kMaxStorageKey];
    size_t maxLen = kMaxSpecialDo;
    switch (tag) {
        case 0x005B: maxLen = 39; break;
        case 0x5F2D: maxLen = 8; break;
        case 0x5F35: maxLen = 1; break;
        case 0x005E:
        case 0x5F50:
        case 0x0101:
        case 0x0102:
        case 0x0103:
        case 0x0104: break;
        case 0x7F21:
            if (data.size() > kMaxCertificate) return sw::kWrongLength;
            certKey(key, certOccurrence_);
            return storeDo(key, data);
        case 0x00C1:
        case 0x00C2:
        case 0x00C3: return putAttributes(static_cast<KeySlot>(tag - 0xC1), data);
        case 0x00C4: {
            // Only the first byte is writable; accept the whole 4/7-byte form.
            if (data.empty() || data.size() > 7 || data[0] > 1) return sw::kIncorrectData;
            PgpState st = state_;
            st.pw1Multi = data[0] == 1;
            return ok(saveState(st)) ? sw::kOk : sw::kMemoryFailure;
        }
        case 0x00C7:
        case 0x00C8:
        case 0x00C9:
        case 0x00CA:
        case 0x00CB:
        case 0x00CC:
        case 0x00CE:
        case 0x00CF:
        case 0x00D0: {
            PgpState st = state_;
            uint8_t* dst;
            size_t n;
            if (tag <= 0x00C9) {
                dst = st.fp[tag - 0xC7];
                n = 20;
            } else if (tag <= 0x00CC) {
                dst = st.caFp[tag - 0xCA];
                n = 20;
            } else {
                dst = st.date[tag - 0xCE];
                n = 4;
            }
            if (data.size() != n && !data.empty()) return sw::kWrongLength;
            memset(dst, 0, n);
            if (!data.empty()) memcpy(dst, data.data(), n);
            return ok(saveState(st)) ? sw::kOk : sw::kMemoryFailure;
        }
        case 0x00D3: return putResettingCode(data);
        case 0x00D6:
        case 0x00D7:
        case 0x00D8: return putUif(static_cast<KeySlot>(tag - 0xD6), data);
        case 0x00F9: return putKdf(data);
        case 0x004D: return importKey(data);
        default: return sw::kReferenceNotFound;
    }
    if (data.size() > maxLen) return sw::kWrongLength;
    doKey(key, tag);
    return storeDo(key, data);
}

uint16_t OpenPgpApplet::putDataOdd(const Apdu& apdu) {
    // §7.2.9: odd INS with P1P2 3FFF carries an Extended Header List.
    if (apdu.p1 != 0x3F || apdu.p2 != 0xFF) return sw::kIncorrectP1P2;
    if (!pw3Ok_) return sw::kSecurityNotSatisfied;
    return importKey(apdu.data);
}

uint16_t OpenPgpApplet::putAttributes(KeySlot slot, ByteView data) {
    KeyType t;
    if (!ok(parseAttributes(data, slot, t)) || !se_.supports(t)) return sw::kIncorrectData;
    const size_t i = static_cast<size_t>(slot);
    if (state_.attr[i].view() == data) return sw::kOk;  // Unchanged: keep the key.
    // A new algorithm invalidates the key in the slot (§4.4.3.9).
    Status s = se_.erase(slotOid(slot));
    if (s != Status::Ok && s != Status::NotFound) return sw::kMemoryFailure;
    PgpState st = state_;
    memset(st.attr[i].data, 0, kMaxAttrLen);
    memcpy(st.attr[i].data, data.data(), data.size());
    st.attr[i].len = data.size();
    st.keyStatus[i] = kKeyAbsent;
    memset(st.fp[i], 0, 20);
    memset(st.date[i], 0, 4);
    return ok(saveState(st)) ? sw::kOk : sw::kMemoryFailure;
}

uint16_t OpenPgpApplet::putUif(KeySlot slot, ByteView data) {
    // §4.4.3.6 + Yubico: 00 off, 01 on, 02 fixed, 03 cached, 04 cached-fixed.
    if (data.size() != 2 || data[0] > kUifCachedFixed) return sw::kIncorrectData;
    const size_t i = static_cast<size_t>(slot);
    const uint8_t cur = state_.uif[i];
    if (cur == kUifFixed || cur == kUifCachedFixed) {
        return data[0] == cur ? sw::kOk : sw::kSecurityNotSatisfied;
    }
    PgpState st = state_;
    st.uif[i] = data[0];
    return ok(saveState(st)) ? sw::kOk : sw::kMemoryFailure;
}

uint16_t OpenPgpApplet::putResettingCode(ByteView data) {
    // §4.3.4: D3 sets the resetting code; an empty value deletes it.
    if (data.empty()) {
        return ok(rc_.erase()) && ok(rc_.setMaxRetries(state_.rcMaxRetries)) ? sw::kOk : sw::kMemoryFailure;
    }
    if (data.size() < kMinPw3Length || data.size() > kMaxPinLength) return sw::kWrongLength;
    Status s = rc_.set(data, static_cast<uint8_t>(data.size()));
    return ok(s) ? sw::kOk : sw::kMemoryFailure;
}

uint16_t OpenPgpApplet::putKdf(ByteView data) {
    // §4.3.2 KDF-DO: 81 algorithm (00 none, 03 iterated salted S2K),
    // 82 hash (08 SHA-256, 0A SHA-512), 83 iteration count, 84-86 salts,
    // 87/88 the hashed default PW1/PW3. The card never hashes: the host
    // sends hashed PINs and the card compares them like plain PINs.
    if (data.empty() || data.size() > kMaxSpecialDo) return sw::kWrongLength;
    Tlv alg, hash, count, salt, pw1, pw3;
    if (!TlvReader::find(data, 0x81, alg) || alg.value.size() != 1) return sw::kIncorrectData;
    {
        TlvReader r(data);
        Tlv x;
        while (r.next(x)) {
        }
        if (!r.ok()) return sw::kIncorrectData;
    }
    const uint8_t a = alg.value[0];
    if (a != 0x00 && a != 0x03) return sw::kIncorrectData;
    size_t hashLen = 0;
    if (a == 0x03) {
        if (!TlvReader::find(data, 0x82, hash) || hash.value.size() != 1) return sw::kIncorrectData;
        if (hash.value[0] == 0x08) {
            hashLen = 32;
        } else if (hash.value[0] == 0x0A) {
            hashLen = 64;
        } else {
            return sw::kIncorrectData;
        }
        if (!TlvReader::find(data, 0x83, count) || count.value.size() != 4) return sw::kIncorrectData;
        if (!TlvReader::find(data, 0x84, salt) || salt.value.size() != 8) return sw::kIncorrectData;
        if (!TlvReader::find(data, 0x87, pw1) || pw1.value.size() != hashLen) return sw::kIncorrectData;
        if (!TlvReader::find(data, 0x88, pw3) || pw3.value.size() != hashLen) return sw::kIncorrectData;
    }
    char key[kMaxStorageKey];
    doKey(key, 0x00F9);
    uint16_t s = storeDo(key, data);
    if (s != sw::kOk) return s;
    // The PINs restart from the (hashed) defaults; the resetting code is gone.
    Status st;
    if (a == 0x03) {
        st = pw1_.set(pw1.value, static_cast<uint8_t>(hashLen));
        if (ok(st)) st = pw3_.set(pw3.value, static_cast<uint8_t>(hashLen));
    } else {
        st = setDefaultPins();
    }
    if (ok(st)) st = rc_.erase();
    if (ok(st)) st = rc_.setMaxRetries(state_.rcMaxRetries);
    clearSession();
    return ok(st) ? sw::kOk : sw::kMemoryFailure;
}

uint16_t OpenPgpApplet::importKey(ByteView data) {
    KeyImportParts parts;
    if (!ok(parseKeyImport(data, parts))) return sw::kIncorrectData;
    const KeySlot slot = parts.slot;
    const KeyType type = slotKeyType(slot);
    if (type == KeyType::None || !se_.supports(type)) return sw::kIncorrectData;

    PrivateKeyMaterial m;
    m.type = type;
    SecretBuffer<kMaxEcPointBytes> scalar;
    if (isRsa(type)) {
        const size_t half = keySizeBytes(type) / 2;
        ByteView e = stripZeros(parts.e()), p = stripZeros(parts.p()), q = stripZeros(parts.q());
        if (e.empty() || e.size() > 4 || p.empty() || p.size() > half || q.empty() || q.size() > half) {
            return sw::kIncorrectData;
        }
        m.e = e;
        m.p = p;
        m.q = q;
    } else {
        const size_t n = keySizeBytes(type);
        ByteView d = stripZeros(parts.ecPrivate());
        if (d.empty() || d.size() > n) return sw::kIncorrectData;
        scalar.resize(n);
        memset(scalar.data(), 0, n);
        if (type == KeyType::X25519) {
            // GnuPG (like Gnuk and ykman) sends the Curve25519 secret as a
            // big-endian MPI; the SE wants the RFC 7748 little-endian form.
            for (size_t i = 0; i < d.size(); ++i) scalar[i] = d[d.size() - 1 - i];
        } else {
            memcpy(scalar.data() + (n - d.size()), d.data(), d.size());
        }
        m.scalar = scalar.view();
    }
    Status s = se_.importPrivate(slotOid(slot), m);
    scalar.wipe();
    if (s == Status::InvalidArgument || s == Status::NotSupported || s == Status::CryptoError) {
        return sw::kIncorrectData;
    }
    if (!ok(s)) return swFrom(s);
    PgpState st = state_;
    const size_t i = static_cast<size_t>(slot);
    st.keyStatus[i] = kKeyImported;
    if (slot == KeySlot::Sig) st.sigCount = 0;
    return ok(saveState(st)) ? sw::kOk : sw::kMemoryFailure;
}

// ---- PIN management -----------------------------------------------------------

uint16_t OpenPgpApplet::verify(const Apdu& apdu) {
    if ((apdu.p1 != 0x00 && apdu.p1 != 0xFF) || apdu.p2 < 0x81 || apdu.p2 > 0x83) return sw::kIncorrectP1P2;
    const bool admin = apdu.p2 == 0x83;
    PinSlot& slot = admin ? pw3_ : pw1_;
    bool& flag = admin ? pw3Ok_ : (apdu.p2 == 0x81 ? pw1Sign_ : pw1Other_);

    if (apdu.p1 == 0xFF) {
        // §7.2.2: reset the access status of the given PW.
        if (!apdu.data.empty()) return sw::kIncorrectData;
        flag = false;
        return sw::kOk;
    }
    if (apdu.data.empty()) {
        // Status query: verified, blocked or remaining attempts.
        if (flag) return sw::kOk;
        if (slot.blocked()) return sw::kAuthMethodBlocked;
        return sw::verifyFailed(slot.retries());
    }
    if (apdu.data.size() > kMaxPinLength) return sw::kWrongLength;
    Status s = slot.verify(apdu.data);
    if (s == Status::Ok) {
        flag = true;
        return sw::kOk;
    }
    // A failed verification resets the access status of the whole PW
    // (both PW1 modes for PW1).
    if (admin) {
        pw3Ok_ = false;
    } else {
        pw1Sign_ = pw1Other_ = false;
    }
    if (s == Status::AuthFailed) return sw::kSecurityNotSatisfied;
    if (s == Status::Blocked) return sw::kAuthMethodBlocked;
    return swFrom(s);
}

uint16_t OpenPgpApplet::changeReferenceData(const Apdu& apdu) {
    if (apdu.p1 != 0x00 || (apdu.p2 != 0x81 && apdu.p2 != 0x83)) return sw::kIncorrectP1P2;
    const bool admin = apdu.p2 == 0x83;
    PinSlot& slot = admin ? pw3_ : pw1_;
    if (slot.blocked()) return sw::kAuthMethodBlocked;
    // The stored PIN length (PinSlot flags) tells where old ends and new starts.
    const size_t oldLen = slot.flags();
    const size_t minNew = admin ? kMinPw3Length : kMinPw1Length;
    if (oldLen == 0 || apdu.data.size() < oldLen + minNew || apdu.data.size() - oldLen > kMaxPinLength) {
        return sw::kWrongLength;
    }
    Status s = slot.verify(apdu.data.sub(0, oldLen));
    if (s == Status::AuthFailed) {
        if (admin) {
            pw3Ok_ = false;
        } else {
            pw1Sign_ = pw1Other_ = false;
        }
        return sw::kSecurityNotSatisfied;
    }
    if (s == Status::Blocked) return sw::kAuthMethodBlocked;
    if (!ok(s)) return swFrom(s);
    ByteView fresh = apdu.data.sub(oldLen);
    s = slot.set(fresh, static_cast<uint8_t>(fresh.size()));
    return ok(s) ? sw::kOk : sw::kMemoryFailure;
}

uint16_t OpenPgpApplet::resetRetryCounter(const Apdu& apdu) {
    if (apdu.p2 != 0x81 || (apdu.p1 != 0x00 && apdu.p1 != 0x02)) return sw::kIncorrectP1P2;
    ByteView fresh;
    if (apdu.p1 == 0x00) {
        // Resetting code || new PW1.
        if (!rc_.isSet()) return sw::kSecurityNotSatisfied;
        if (rc_.blocked()) return sw::kAuthMethodBlocked;
        const size_t rcLen = rc_.flags();
        if (rcLen == 0 || apdu.data.size() < rcLen + kMinPw1Length ||
            apdu.data.size() - rcLen > kMaxPinLength) {
            return sw::kWrongLength;
        }
        Status s = rc_.verify(apdu.data.sub(0, rcLen));
        if (s == Status::AuthFailed) return sw::kSecurityNotSatisfied;
        if (s == Status::Blocked) return sw::kAuthMethodBlocked;
        if (!ok(s)) return swFrom(s);
        fresh = apdu.data.sub(rcLen);
    } else {
        // After PW3: data is the new PW1.
        if (!pw3Ok_) return sw::kSecurityNotSatisfied;
        if (apdu.data.size() < kMinPw1Length || apdu.data.size() > kMaxPinLength) return sw::kWrongLength;
        fresh = apdu.data;
    }
    Status s = pw1_.set(fresh, static_cast<uint8_t>(fresh.size()));
    pw1Sign_ = pw1Other_ = false;
    return ok(s) ? sw::kOk : sw::kMemoryFailure;
}

uint16_t OpenPgpApplet::setPinRetries(const Apdu& apdu) {
    // Yubico extension (ykman "openpgp access set-retries"): PW1, RC, PW3.
    if (apdu.p1 != 0x00 || apdu.p2 != 0x00) return sw::kIncorrectP1P2;
    if (!pw3Ok_) return sw::kSecurityNotSatisfied;
    if (apdu.data.size() != 3) return sw::kWrongLength;
    for (size_t i = 0; i < 3; ++i) {
        if (apdu.data[i] < 1 || apdu.data[i] > 15) return sw::kIncorrectData;
    }
    PgpState st = state_;
    st.rcMaxRetries = apdu.data[1];
    Status s = saveState(st);
    if (ok(s)) s = pw1_.setMaxRetries(apdu.data[0]);
    if (ok(s)) s = rc_.setMaxRetries(apdu.data[1]);
    if (ok(s)) s = pw3_.setMaxRetries(apdu.data[2]);
    return ok(s) ? sw::kOk : sw::kMemoryFailure;
}

// ---- Keys and cryptography ----------------------------------------------------

uint16_t OpenPgpApplet::writePublicKey(KeySlot slot, ByteWriter& out) {
    Status s = se_.publicKey(slotOid(slot), pub_);
    if (s == Status::NotFound) return sw::kReferenceNotFound;
    if (!ok(s)) return swFrom(s);
    // §4.4.3.11 public key template 7F49.
    TlvWriter t(out);
    size_t m = t.begin(0x7F49);
    if (isRsa(pub_.type)) {
        t.put(0x81, pub_.keyView());
        t.put(0x82, pub_.exponentView());
    } else {
        // Weierstrass: 04 || X || Y; Ed25519 / X25519: native 32 bytes
        // (GnuPG adds the 0x40 prefix itself).
        t.put(0x86, pub_.keyView());
    }
    t.end(m);
    return sw::kOk;
}

uint16_t OpenPgpApplet::generate(const Apdu& apdu, ByteWriter& out) {
    if ((apdu.p1 != 0x80 && apdu.p1 != 0x81) || apdu.p2 != 0x00) return sw::kIncorrectP1P2;
    KeySlot slot;
    size_t consumed = 0;
    if (!ok(parseCrt(apdu.data, slot, consumed)) || consumed != apdu.data.size()) return sw::kIncorrectData;
    if (apdu.p1 == 0x81) return writePublicKey(slot, out);

    if (!pw3Ok_) return sw::kSecurityNotSatisfied;
    const KeyType type = slotKeyType(slot);
    if (type == KeyType::None || !se_.supports(type)) return sw::kIncorrectData;
    Status s = se_.generate(slotOid(slot), type);
    if (!ok(s)) return s == Status::NoSpace ? sw::kNotEnoughMemory : swFrom(s);
    PgpState st = state_;
    const size_t i = static_cast<size_t>(slot);
    st.keyStatus[i] = kKeyGenerated;
    memset(st.fp[i], 0, 20);
    memset(st.date[i], 0, 4);
    if (slot == KeySlot::Sig) st.sigCount = 0;  // §4.4.3.10: reset with a new key.
    if (!ok(saveState(st))) return sw::kMemoryFailure;
    return writePublicKey(slot, out);
}

uint16_t OpenPgpApplet::requireTouch(KeySlot slot) {
    const uint8_t uif = state_.uif[static_cast<size_t>(slot)];
    Status s = Status::Ok;
    if (uif == kUifOn || uif == kUifFixed) {
        s = touch_.require();
    } else if (uif == kUifCached || uif == kUifCachedFixed) {
        s = touch_.requireCached(kUifCacheMs);
    }
    return ok(s) ? sw::kOk : sw::kConditionsNotSatisfied;
}

uint16_t OpenPgpApplet::sign(KeySlot slot, ByteView data, ByteWriter& out) {
    const ObjectId id = slotOid(slot);
    const KeyType type = se_.typeOf(id);
    if (type == KeyType::None) return sw::kReferenceNotFound;
    if (data.empty()) return sw::kIncorrectData;
    const size_t start = out.size();
    if (isRsa(type)) {
        // §7.2.10: the host sends DigestInfo; PKCS#1 v1.5 type 1 padding.
        const size_t modLen = keySizeBytes(type);
        if (data.size() + 11 > modLen) return sw::kWrongLength;
        if (!ok(pkcs1Type1Pad(data, scratch_, modLen))) return sw::kIncorrectData;
        uint8_t* p = out.reserve(modLen);
        if (p == nullptr) return sw::kUnknown;
        size_t len = modLen;
        Status s = se_.rsaPrivate(id, ByteView(scratch_, modLen), p, len);
        secureZero(scratch_, modLen);
        if (!ok(s)) {
            out.truncate(start);
            return swFrom(s);
        }
        out.truncate(start + len);
        return sw::kOk;
    }
    if (isWeierstrass(type)) {
        // Raw r || s over the hash sent by the host.
        if (data.size() > 64) return sw::kWrongLength;
        const size_t n = 2 * keySizeBytes(type);
        uint8_t* p = out.reserve(n);
        if (p == nullptr) return sw::kUnknown;
        size_t len = n;
        Status s = se_.ecdsaSign(id, data, SigFormat::Raw, p, len);
        if (!ok(s)) {
            out.truncate(start);
            return swFrom(s);
        }
        out.truncate(start + len);
        return sw::kOk;
    }
    if (type == KeyType::Ed25519) {
        uint8_t* p = out.reserve(64);
        if (p == nullptr) return sw::kUnknown;
        Status s = se_.ed25519Sign(id, data, p);
        if (!ok(s)) {
            out.truncate(start);
            return swFrom(s);
        }
        return sw::kOk;
    }
    return sw::kIncorrectData;  // X25519 cannot sign.
}

uint16_t OpenPgpApplet::decipher(ByteView data, ByteWriter& out) {
    const ObjectId id = oid::kOpenPgpDec;
    const KeyType type = se_.typeOf(id);
    if (type == KeyType::None) return sw::kReferenceNotFound;
    if (data.empty()) return sw::kIncorrectData;
    if (isRsa(type)) {
        // §7.2.11: padding indicator 00 || cryptogram. 02 = AES (unsupported).
        if (data[0] == 0x02) return sw::kFunctionNotSupported;
        if (data[0] != 0x00) return sw::kIncorrectData;
        ByteView ct = data.sub(1);
        const size_t modLen = keySizeBytes(type);
        if (ct.empty() || ct.size() > modLen) return sw::kWrongLength;
        memset(scratch_, 0, modLen - ct.size());
        memcpy(scratch_ + (modLen - ct.size()), ct.data(), ct.size());
        size_t len = modLen;
        Status s = se_.rsaPrivate(id, ByteView(scratch_, modLen), scratch2_, len);
        uint16_t result = sw::kOk;
        if (!ok(s)) {
            result = swFrom(s);
        } else {
            ByteView msg;
            if (len != modLen || !ok(pkcs1Type2Unpad(ByteView(scratch2_, len), msg))) {
                result = sw::kIncorrectData;
            } else {
                out.bytes(msg);
            }
        }
        secureZero(scratch_, modLen);
        secureZero(scratch2_, sizeof scratch2_);
        return result;
    }
    // ECDH: A6 { 7F49 { 86 <peer public key> } } (§7.2.11).
    if (data[0] == 0x02) return sw::kFunctionNotSupported;
    Tlv a6, pk, point;
    TlvReader top(data);
    if (!top.next(a6) || a6.tag != 0xA6 || !top.atEnd()) return sw::kIncorrectData;
    if (!TlvReader::find(a6.value, 0x7F49, pk) || !TlvReader::find(pk.value, 0x86, point)) return sw::kIncorrectData;
    ByteView peer = point.value;
    if (type == KeyType::X25519) {
        if (peer.size() == 33 && peer[0] == 0x40) peer = peer.sub(1);  // OpenPGP native prefix.
        if (peer.size() != 32) return sw::kIncorrectData;
    } else if (isWeierstrass(type)) {
        if (peer.size() != 1 + 2 * keySizeBytes(type) || peer[0] != 0x04) return sw::kIncorrectData;
    } else {
        return sw::kIncorrectData;
    }
    size_t len = sizeof scratch2_;
    Status s = se_.ecdh(id, peer, scratch2_, len);
    uint16_t result = sw::kOk;
    if (!ok(s)) {
        result = s == Status::InvalidArgument || s == Status::CryptoError ? sw::kIncorrectData : swFrom(s);
    } else {
        out.bytes(scratch2_, len);
    }
    secureZero(scratch2_, sizeof scratch2_);
    return result;
}

uint16_t OpenPgpApplet::pso(const Apdu& apdu, ByteWriter& out) {
    const uint16_t p1p2 = static_cast<uint16_t>(apdu.p1 << 8 | apdu.p2);
    if (p1p2 == 0x9E9A) {
        // COMPUTE DIGITAL SIGNATURE (§7.2.10).
        if (!pw1Sign_) return sw::kSecurityNotSatisfied;
        if (se_.typeOf(oid::kOpenPgpSig) == KeyType::None) return sw::kReferenceNotFound;
        uint16_t t = requireTouch(KeySlot::Sig);
        if (t != sw::kOk) return t;
        // Count the signature durably before producing it.
        PgpState st = state_;
        if (st.sigCount < 0xFFFFFFu) ++st.sigCount;
        if (!ok(saveState(st))) return sw::kMemoryFailure;
        uint16_t r = sign(KeySlot::Sig, apdu.data, out);
        if (!state_.pw1Multi) pw1Sign_ = false;
        return r;
    }
    if (p1p2 == 0x8086) {
        // DECIPHER (§7.2.11).
        if (!pw1Other_) return sw::kSecurityNotSatisfied;
        if (se_.typeOf(oid::kOpenPgpDec) == KeyType::None) return sw::kReferenceNotFound;
        uint16_t t = requireTouch(KeySlot::Dec);
        if (t != sw::kOk) return t;
        return decipher(apdu.data, out);
    }
    if (p1p2 == 0x8680) return sw::kFunctionNotSupported;  // ENCIPHER (AES) not offered.
    return sw::kIncorrectP1P2;
}

uint16_t OpenPgpApplet::internalAuthenticate(const Apdu& apdu, ByteWriter& out) {
    // §7.2.13: sign the authentication input with the AUT key.
    if (apdu.p1 != 0x00 || apdu.p2 != 0x00) return sw::kIncorrectP1P2;
    if (!pw1Other_) return sw::kSecurityNotSatisfied;
    if (se_.typeOf(oid::kOpenPgpAut) == KeyType::None) return sw::kReferenceNotFound;
    uint16_t t = requireTouch(KeySlot::Aut);
    if (t != sw::kOk) return t;
    return sign(KeySlot::Aut, apdu.data, out);
}

uint16_t OpenPgpApplet::getChallenge(const Apdu& apdu, ByteWriter& out) {
    if (apdu.p1 != 0x00 || apdu.p2 != 0x00) return sw::kIncorrectP1P2;
    if (!apdu.hasLe || apdu.le > kMaxChallenge) return sw::kWrongLength;
    const size_t start = out.size();
    uint8_t* p = out.reserve(apdu.le);
    if (p == nullptr) return sw::kUnknown;
    Status s = se_.random(p, apdu.le);
    if (!ok(s)) {
        out.truncate(start);
        return swFrom(s);
    }
    return sw::kOk;
}

uint16_t OpenPgpApplet::getVersion(ByteWriter& out) {
    out.u8(bcd(identity_.version[0]));
    out.u8(bcd(identity_.version[1]));
    out.u8(bcd(identity_.version[2]));
    return sw::kOk;
}

// ---- Life cycle (§7.2.16, §7.2.17) --------------------------------------------

uint16_t OpenPgpApplet::terminate() {
    // Allowed after PW3, or when PW3 is blocked (lost admin PIN).
    if (!pw3Ok_ && !pw3_.blocked()) return sw::kSecurityNotSatisfied;
    PgpState st = state_;
    st.terminated = true;
    if (!ok(saveState(st))) return sw::kMemoryFailure;
    clearSession();
    return sw::kOk;
}

uint16_t OpenPgpApplet::activate() {
    if (!state_.terminated) return sw::kOk;  // Already operational.
    return ok(factoryReset()) ? sw::kOk : sw::kMemoryFailure;
}

}  // namespace openpgp
}  // namespace ahsm
