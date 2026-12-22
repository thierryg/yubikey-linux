// SPDX-License-Identifier: MIT
/*
 * PIV applet: SELECT, PIN/PUK management, management key, Yubico
 * administrative extensions. Data objects live in piv_data.cpp and the
 * asymmetric key operations in piv_keys.cpp.
 *
 * Security status (SP 800-73-4 Part 2 section 3.1.1 / Yubico behavior):
 *  - pinVerified_: set by a successful VERIFY (or PIN change/unblock),
 *    cleared by VERIFY P1=FF, a failed VERIFY, SELECT and deselection.
 *  - pinFresh_: a VERIFY happened since the last key use; required by the
 *    PIN policy "always" and consumed by every private-key operation.
 *  - mgmtAuth_: management key authenticated; cleared like pinVerified_.
 *
 * Status words follow the YubiKey where host tools depend on them:
 * 63Cx wrong PIN with x retries, 6983 blocked, 6982 security status not
 * satisfied, 6A80 wrong data or missing key, 6A86 bad P1/P2, 6A88 no such
 * reference (GET METADATA of an empty slot), 6985 touch not given.
 */
#include "piv_applet.h"

#include "../common/secure.h"
#include "../common/tlv.h"
#include "../crypto/cipher.h"

namespace ahsm {

using namespace piv;

const uint8_t PivApplet::kDefaultMgmKey[24] = {1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4,
                                               5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8};

namespace {

const uint8_t kPivAid[] = {0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00};
const uint8_t kDefaultPin[8] = {'1', '2', '3', '4', '5', '6', 0xFF, 0xFF};
const uint8_t kDefaultPuk[8] = {'1', '2', '3', '4', '5', '6', '7', '8'};
const uint8_t kPinFlagDefault = 0x01;

const char kKeySlots[] = "piv/keys";
const char kKeyMgm[] = "piv/mgm";
const char kKeyGen[] = "piv/gen";
const uint8_t kRecordVersion = 1;

CipherAlg cipherOf(uint8_t alg) {
    switch (alg) {
        case kAlgAes128: return CipherAlg::Aes128;
        case kAlgAes192: return CipherAlg::Aes192;
        case kAlgAes256: return CipherAlg::Aes256;
        default: return CipherAlg::TripleDes;
    }
}

/**
 * Validate a new PIN/PUK block: 8 bytes, 6-8 significant bytes followed by
 * 0xFF padding only.
 */
bool validNewPin(ByteView block) {
    if (block.size() != PivApplet::kPinBlock) return false;
    size_t len = 0;
    while (len < block.size() && block[len] != 0xFF) ++len;
    for (size_t i = len; i < block.size(); ++i) {
        if (block[i] != 0xFF) return false;
    }
    return len >= PivApplet::kPinMin;
}

}  // namespace

PivApplet::PivApplet(ISecureElement& se, SealedStorage& storage, TouchGate& touch, const DeviceIdentity& identity)
    : se_(se),
      storage_(storage),
      touch_(touch),
      identity_(identity),
      pin_(storage, se, "piv-pin", kDefaultPinRetries),
      puk_(storage, se, "piv-puk", kDefaultPukRetries),
      slots_(),
      mgmAlg_(kPivDefaultMgmAlg),
      mgmTouch_(false),
      mgmDefault_(true),
      generation_(0),
      pinVerified_(false),
      pinFresh_(false),
      mgmtAuth_(false),
      authStep_(AuthStep::None),
      authAlg_(0),
      authBuf_(),
      pub_(),
      scratch_() {}

ByteView PivApplet::aid() const { return ByteView(kPivAid); }

Status PivApplet::begin() {
    AHSM_TRY(pin_.load());
    AHSM_TRY(puk_.load());
    if (!pin_.isSet()) {
        AHSM_TRY(pin_.set(ByteView(kDefaultPin), kPinFlagDefault));
    }
    if (!puk_.isSet()) {
        AHSM_TRY(puk_.set(ByteView(kDefaultPuk), kPinFlagDefault));
    }

    uint8_t alg = 0;
    SecretBuffer<32> key;
    size_t keyLen = 0;
    Status s = loadMgmt(alg, key.data(), keyLen);
    if (s == Status::NotFound) {
        AHSM_TRY(saveMgmt(kPivDefaultMgmAlg, ByteView(kDefaultMgmKey, mgmtKeyLength(kPivDefaultMgmAlg)), false, true));
    } else if (!ok(s)) {
        return s;
    }

    AHSM_TRY(loadSlots());

    size_t len = 0;
    uint8_t gen[4];
    if (ok(storage_.raw().get(kKeyGen, gen, sizeof gen, len)) && len == 4) {
        generation_ = loadBe32(gen);
    }

    const int f9 = slotIndex(kSlotAttest);
    if (slots_[f9].alg == 0) {
        AHSM_TRY(createAttestationKey());
    }
    clearSecurityState();
    return Status::Ok;
}

// ---- Persistence --------------------------------------------------------------

Status PivApplet::loadSlots() {
    uint8_t buf[1 + kKeySlotCount * 5];
    size_t len = 0;
    Status s = storage_.get(kKeySlots, buf, sizeof buf, len);
    for (size_t i = 0; i < kKeySlotCount; ++i) {
        slots_[i] = SlotState();
        slots_[i].object = slotFromIndex(i);
    }
    if (s == Status::NotFound) return Status::Ok;
    AHSM_TRY(s);
    if (len != sizeof buf || buf[0] != kRecordVersion) return Status::Corrupted;
    for (size_t i = 0; i < kKeySlotCount; ++i) {
        const uint8_t* p = buf + 1 + i * 5;
        SlotState& st = slots_[i];
        st.alg = p[0];
        st.pinPolicy = p[1];
        st.touchPolicy = p[2];
        st.origin = p[3];
        st.object = p[4];
    }
    return Status::Ok;
}

Status PivApplet::saveSlots() {
    uint8_t buf[1 + kKeySlotCount * 5];
    buf[0] = kRecordVersion;
    for (size_t i = 0; i < kKeySlotCount; ++i) {
        uint8_t* p = buf + 1 + i * 5;
        const SlotState& st = slots_[i];
        p[0] = st.alg;
        p[1] = st.pinPolicy;
        p[2] = st.touchPolicy;
        p[3] = st.origin;
        p[4] = st.object;
    }
    return storage_.put(kKeySlots, ByteView(buf, sizeof buf));
}

Status PivApplet::loadMgmt(uint8_t& alg, uint8_t* key, size_t& keyLen) {
    uint8_t buf[4 + 32];
    Wipe wipe(buf, sizeof buf);
    size_t len = 0;
    AHSM_TRY(storage_.get(kKeyMgm, buf, sizeof buf, len));
    if (len < 4 || buf[0] != kRecordVersion || !isMgmtAlg(buf[1]) || buf[3] != mgmtKeyLength(buf[1]) ||
        len != 4u + buf[3]) {
        return Status::Corrupted;
    }
    alg = buf[1];
    keyLen = buf[3];
    memcpy(key, buf + 4, keyLen);
    mgmAlg_ = alg;
    mgmTouch_ = (buf[2] & 0x01) != 0;
    mgmDefault_ = (buf[2] & 0x02) != 0;
    return Status::Ok;
}

Status PivApplet::saveMgmt(uint8_t alg, ByteView key, bool touch, bool isDefault) {
    uint8_t buf[4 + 32];
    Wipe wipe(buf, sizeof buf);
    if (key.size() > 32) return Status::InvalidArgument;
    buf[0] = kRecordVersion;
    buf[1] = alg;
    buf[2] = static_cast<uint8_t>((touch ? 0x01 : 0) | (isDefault ? 0x02 : 0));
    buf[3] = static_cast<uint8_t>(key.size());
    memcpy(buf + 4, key.data(), key.size());
    AHSM_TRY(storage_.put(kKeyMgm, ByteView(buf, 4 + key.size())));
    mgmAlg_ = alg;
    mgmTouch_ = touch;
    mgmDefault_ = isDefault;
    return Status::Ok;
}

Status PivApplet::resetPinPuk(uint8_t pinRetries, uint8_t pukRetries) {
    AHSM_TRY(pin_.setMaxRetries(pinRetries));
    AHSM_TRY(pin_.set(ByteView(kDefaultPin), kPinFlagDefault));
    AHSM_TRY(puk_.setMaxRetries(pukRetries));
    AHSM_TRY(puk_.set(ByteView(kDefaultPuk), kPinFlagDefault));
    return Status::Ok;
}

void PivApplet::clearSecurityState() {
    pinVerified_ = false;
    pinFresh_ = false;
    mgmtAuth_ = false;
    authStep_ = AuthStep::None;
    secureZero(authBuf_, sizeof authBuf_);
}

// ---- Dispatch -------------------------------------------------------------------

uint16_t PivApplet::select(const Apdu& apdu, ByteWriter& out) {
    (void)apdu;
    clearSecurityState();
    // Application Property Template (SP 800-73-4 Part 2 Table 3).
    static const uint8_t kPix[] = {0x00, 0x00, 0x10, 0x00, 0x01, 0x00};
    static const uint8_t kRid[] = {0xA0, 0x00, 0x00, 0x03, 0x08};
    static const char kLabel[] = "arduino-hsm PIV";
    static const uint8_t kAlgs[] = {kAlgRsa1024, kAlgRsa2048, kAlgRsa3072, kAlgRsa4096,
                                    kAlgEccP256, kAlgEccP384, kAlgEd25519, kAlgX25519};
    TlvWriter tw(out);
    size_t apt = tw.begin(0x61);
    tw.put(0x4F, ByteView(kPix));
    size_t auth = tw.begin(0x79);
    tw.put(0x4F, ByteView(kRid));
    tw.end(auth);
    tw.put(0x50, ByteView::fromString(kLabel));
    size_t ac = tw.begin(0xAC);
    for (uint8_t a : kAlgs) {
        if (se_.supports(keyTypeFromAlg(a))) tw.putU8(0x80, a);
    }
    tw.putU8(0x80, kAlg3Des);
    tw.putU8(0x80, kAlgAes128);
    tw.putU8(0x80, kAlgAes192);
    tw.putU8(0x80, kAlgAes256);
    tw.putU8(0x06, 0x00);
    tw.end(ac);
    tw.end(apt);
    return sw::kOk;
}

void PivApplet::deselect() { clearSecurityState(); }

uint16_t PivApplet::process(const Apdu& apdu, ByteWriter& out) {
    if ((apdu.cla & ~0x10) != 0x00) {
        return sw::kClaNotSupported;
    }
    // A pending witness/challenge must be answered by the next command.
    if (apdu.ins != kInsAuthenticate) {
        authStep_ = AuthStep::None;
    }
    switch (apdu.ins) {
        case kInsVerify: return cmdVerify(apdu);
        case kInsChangeReference: return cmdChangeReference(apdu);
        case kInsResetRetry: return cmdResetRetry(apdu);
        case kInsAuthenticate: return cmdAuthenticate(apdu, out);
        case kInsGenerate: return cmdGenerate(apdu, out);
        case kInsGetData: return cmdGetData(apdu, out);
        case kInsPutData: return cmdPutData(apdu);
        case kInsMoveKey: return cmdMoveKey(apdu);
        case kInsGetMetadata: return cmdGetMetadata(apdu, out);
        case kInsGetSerial: return cmdGetSerial(apdu, out);
        case kInsAttest: return cmdAttest(apdu, out);
        case kInsSetPinRetries: return cmdSetPinRetries(apdu);
        case kInsReset: return cmdReset(apdu);
        case kInsGetVersion: return cmdGetVersion(apdu, out);
        case kInsImportKey: return cmdImport(apdu);
        case kInsSetMgmKey: return cmdSetMgmKey(apdu);
        default: return sw::kInsNotSupported;
    }
}

// ---- PIN / PUK ------------------------------------------------------------------

uint16_t PivApplet::pinStatus(PinSlot& slot, Status s) {
    switch (s) {
        case Status::Ok: return sw::kOk;
        case Status::AuthFailed: return sw::verifyFailed(slot.retries());
        case Status::Blocked: return sw::kAuthMethodBlocked;
        default: return sw::fromStatus(s);
    }
}

uint16_t PivApplet::cmdVerify(const Apdu& apdu) {
    if (apdu.p1 == 0xFF) {
        // SP 800-73-4 3.2.1: reset the security status of the PIN.
        if (apdu.p2 != kRefPin || !apdu.data.empty()) return sw::kIncorrectP1P2;
        pinVerified_ = false;
        pinFresh_ = false;
        return sw::kOk;
    }
    if (apdu.p1 != 0x00) return sw::kIncorrectP1P2;
    if (apdu.p2 != kRefPin) return sw::kReferenceNotFound;  // e.g. 96 (biometrics): not supported.
    if (apdu.data.empty()) {
        if (pin_.blocked()) return sw::kAuthMethodBlocked;
        return pinVerified_ ? sw::kOk : sw::verifyFailed(pin_.retries());
    }
    if (apdu.data.size() != kPinBlock) return sw::kIncorrectData;
    Status s = pin_.verify(apdu.data);
    pinVerified_ = ok(s);
    pinFresh_ = pinVerified_;
    return pinStatus(pin_, s);
}

uint16_t PivApplet::cmdChangeReference(const Apdu& apdu) {
    if (apdu.p1 != 0x00) return sw::kIncorrectP1P2;
    if (apdu.p2 != kRefPin && apdu.p2 != kRefPuk) return sw::kReferenceNotFound;
    if (apdu.data.size() != 2 * kPinBlock) return sw::kIncorrectData;
    PinSlot& slot = apdu.p2 == kRefPin ? pin_ : puk_;
    ByteView oldValue = apdu.data.sub(0, kPinBlock);
    ByteView newValue = apdu.data.sub(kPinBlock, kPinBlock);
    // The old value is checked first so that a malformed request still
    // consumes a retry (ykman blocks the PIN/PUK with empty values).
    Status s = slot.verify(oldValue);
    if (!ok(s)) {
        if (&slot == &pin_) pinVerified_ = pinFresh_ = false;
        return pinStatus(slot, s);
    }
    if (!validNewPin(newValue)) return sw::kIncorrectData;
    s = slot.set(newValue, 0);
    if (!ok(s)) return sw::fromStatus(s);
    if (&slot == &pin_) pinVerified_ = pinFresh_ = true;
    return sw::kOk;
}

uint16_t PivApplet::cmdResetRetry(const Apdu& apdu) {
    if (apdu.p1 != 0x00) return sw::kIncorrectP1P2;
    if (apdu.p2 != kRefPin) return sw::kReferenceNotFound;
    if (apdu.data.size() != 2 * kPinBlock) return sw::kIncorrectData;
    Status s = puk_.verify(apdu.data.sub(0, kPinBlock));
    if (!ok(s)) return pinStatus(puk_, s);
    ByteView newPin = apdu.data.sub(kPinBlock, kPinBlock);
    if (!validNewPin(newPin)) return sw::kIncorrectData;
    s = pin_.set(newPin, 0);
    return sw::fromStatus(s);
}

// ---- Yubico administrative extensions ------------------------------------------------

uint16_t PivApplet::cmdGetVersion(const Apdu& apdu, ByteWriter& out) {
    (void)apdu;
    bool useOwn = kPivReportedVersion[0] == 0 && kPivReportedVersion[1] == 0 && kPivReportedVersion[2] == 0;
    out.bytes(useOwn ? identity_.version : kPivReportedVersion, 3);
    return sw::kOk;
}

uint16_t PivApplet::cmdGetSerial(const Apdu& apdu, ByteWriter& out) {
    (void)apdu;
    out.u32(identity_.serial);
    return sw::kOk;
}

uint16_t PivApplet::cmdSetPinRetries(const Apdu& apdu) {
    if (!mgmtAuth_ || !pinVerified_) return sw::kSecurityNotSatisfied;
    // PinSlot counters are 4-bit (63Cx can only report 15).
    if (apdu.p1 == 0 || apdu.p1 > 15 || apdu.p2 == 0 || apdu.p2 > 15) return sw::kIncorrectP1P2;
    Status s = resetPinPuk(apdu.p1, apdu.p2);
    pinVerified_ = pinFresh_ = false;
    return sw::fromStatus(s);
}

uint16_t PivApplet::cmdReset(const Apdu& apdu) {
    (void)apdu;
    // Yubico: only when both the PIN and the PUK are blocked.
    if (!pin_.blocked() || !puk_.blocked()) return sw::kConditionsNotSatisfied;

    // Keys: everything except the attestation key, which survives a reset.
    for (size_t i = 0; i < kKeySlotCount; ++i) {
        uint8_t slot = slotFromIndex(i);
        if (slot == kSlotAttest) continue;
        if (slots_[i].alg != 0) {
            Status e = se_.erase(objectOf(slots_[i]));
            if (!ok(e) && e != Status::NotFound) return sw::fromStatus(e);
        }
        slots_[i] = SlotState();
        slots_[i].object = slot;
    }
    Status s = saveSlots();
    if (!ok(s)) return sw::fromStatus(s);

    // Objects: all but the attestation certificate.
    char attKey[kMaxStorageKey];
    objectKey(kObjAttestCert, attKey);
    size_t certLen = 0;
    bool haveCert = ok(storage_.raw().get(attKey, scratch_, sizeof scratch_, certLen));
    s = storage_.raw().removePrefix("piv/o/");
    if (!ok(s) && s != Status::NotFound) return sw::fromStatus(s);
    if (haveCert) {
        s = storage_.raw().put(attKey, ByteView(scratch_, certLen));
        if (!ok(s)) return sw::fromStatus(s);
    }

    s = saveMgmt(kPivDefaultMgmAlg, ByteView(kDefaultMgmKey, mgmtKeyLength(kPivDefaultMgmAlg)), false, true);
    if (ok(s)) s = resetPinPuk(kDefaultPinRetries, kDefaultPukRetries);
    if (!ok(s)) return sw::fromStatus(s);

    // New card generation: the synthesized CHUID gets a new GUID.
    ++generation_;
    uint8_t gen[4];
    storeBe32(gen, generation_);
    s = storage_.raw().put(kKeyGen, ByteView(gen, 4));
    clearSecurityState();
    touch_.forget();
    return sw::fromStatus(s);
}

uint16_t PivApplet::cmdSetMgmKey(const Apdu& apdu) {
    if (apdu.p1 != 0xFF || (apdu.p2 != 0xFF && apdu.p2 != 0xFE)) return sw::kIncorrectP1P2;
    if (!mgmtAuth_) return sw::kSecurityNotSatisfied;
    ByteReader r(apdu.data);
    uint8_t alg = r.u8();
    Tlv t;
    TlvReader tr(r.rest());
    if (!r.ok() || !tr.next(t) || t.tag != kSlotMgmt || !tr.atEnd()) return sw::kIncorrectData;
    if (!isMgmtAlg(alg) || t.value.size() != mgmtKeyLength(alg)) return sw::kIncorrectData;
    bool isDefault = alg == kPivDefaultMgmAlg && ctEqual(t.value, ByteView(kDefaultMgmKey, t.value.size()));
    Status s = saveMgmt(alg, t.value, apdu.p2 == 0xFE, isDefault);
    return sw::fromStatus(s);
}

uint16_t PivApplet::mgmtAuthenticate(const Apdu& apdu, ByteView dynAuth, ByteWriter& out) {
    uint8_t alg = apdu.p1 == kAlg3DesAlt ? kAlg3Des : apdu.p1;
    AuthStep pending = authStep_;
    authStep_ = AuthStep::None;
    if (alg != mgmAlg_) {
        mgmtAuth_ = false;
        return sw::kIncorrectData;
    }

    bool hasWitness = false, hasChallenge = false, hasResponse = false;
    ByteView witness, challenge, response;
    TlvReader tr(dynAuth);
    Tlv t;
    while (tr.next(t)) {
        if (t.tag == kTagWitness) {
            hasWitness = true;
            witness = t.value;
        } else if (t.tag == kTagChallenge) {
            hasChallenge = true;
            challenge = t.value;
        } else if (t.tag == kTagResponse) {
            hasResponse = true;
            response = t.value;
        } else {
            return sw::kIncorrectData;
        }
    }
    if (!tr.ok()) return sw::kIncorrectData;

    SecretBuffer<32> key;
    uint8_t keyAlg = 0;
    size_t keyLen = 0;
    Status s = loadMgmt(keyAlg, key.data(), keyLen);
    if (!ok(s)) return sw::fromStatus(s);
    ByteView keyView(key.data(), keyLen);
    const CipherAlg cipher = cipherOf(alg);
    const size_t bs = cipherBlockSize(cipher);
    uint8_t block[16];
    Wipe wipeBlock(block, sizeof block);
    TlvWriter tw(out);

    // Step 1 of mutual authentication: the card sends an encrypted witness.
    if (hasWitness && witness.empty() && !hasChallenge && !hasResponse) {
        mgmtAuth_ = false;
        s = se_.random(authBuf_, bs);
        if (!ok(s)) return sw::fromStatus(s);
        s = ecb(cipher, keyView, true, authBuf_, block, bs);
        if (!ok(s)) return sw::fromStatus(s);
        authStep_ = AuthStep::Witness;
        authAlg_ = alg;
        size_t m = tw.begin(kTagDynAuth);
        tw.put(kTagWitness, ByteView(block, bs));
        tw.end(m);
        return sw::kOk;
    }
    // External authentication, step 1: the card sends a challenge.
    if (hasChallenge && challenge.empty() && !hasWitness && !hasResponse) {
        mgmtAuth_ = false;
        s = se_.random(authBuf_, bs);
        if (!ok(s)) return sw::fromStatus(s);
        authStep_ = AuthStep::Challenge;
        authAlg_ = alg;
        size_t m = tw.begin(kTagDynAuth);
        tw.put(kTagChallenge, ByteView(authBuf_, bs));
        tw.end(m);
        return sw::kOk;
    }

    bool authenticated = false;
    if (hasWitness && !witness.empty()) {
        // Mutual authentication step 2: decrypted witness (+ host challenge).
        authenticated = pending == AuthStep::Witness && authAlg_ == alg && witness.size() == bs &&
                        ctEqual(witness, ByteView(authBuf_, bs));
        if (hasChallenge && challenge.size() != bs) authenticated = false;
        if (hasResponse && !response.empty()) authenticated = false;
    } else if (hasResponse && !response.empty() && !hasWitness) {
        // External authentication step 2: encrypted challenge.
        if (pending == AuthStep::Challenge && authAlg_ == alg && response.size() == bs && !hasChallenge) {
            s = ecb(cipher, keyView, true, authBuf_, block, bs);
            authenticated = ok(s) && ctEqual(response, ByteView(block, bs));
        }
    } else {
        secureZero(authBuf_, sizeof authBuf_);
        return sw::kIncorrectData;
    }
    secureZero(authBuf_, sizeof authBuf_);
    if (!authenticated) {
        mgmtAuth_ = false;
        return sw::kSecurityNotSatisfied;
    }
    if (mgmTouch_) {
        s = touch_.require();
        if (!ok(s)) {
            mgmtAuth_ = false;
            return sw::fromStatus(s);
        }
    }
    mgmtAuth_ = true;
    if (hasWitness && hasChallenge) {
        s = ecb(cipher, keyView, true, challenge.data(), block, bs);
        if (!ok(s)) {
            mgmtAuth_ = false;
            return sw::fromStatus(s);
        }
        size_t m = tw.begin(kTagDynAuth);
        tw.put(kTagResponse, ByteView(block, bs));
        tw.end(m);
    }
    return sw::kOk;
}

void PivApplet::objectKey(uint32_t tag, char* out) {
    static const char kHex[] = "0123456789abcdef";
    memcpy(out, "piv/o/", 6);
    for (int i = 0; i < 6; ++i) {
        out[6 + i] = kHex[(tag >> (20 - 4 * i)) & 0xF];
    }
    out[12] = '\0';
}

}  // namespace ahsm
