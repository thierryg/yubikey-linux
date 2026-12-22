// SPDX-License-Identifier: MIT
/*
 * PIV asymmetric keys: GENERAL AUTHENTICATE with slot keys (SP 800-73-4
 * Part 2 3.2.4), GENERATE ASYMMETRIC KEY PAIR (3.3.2) and the Yubico
 * extensions IMPORT KEY, GET METADATA, ATTEST and MOVE/DELETE KEY.
 *
 * Wire formats match yubikit `piv.py` (yubikey-manager 5.x):
 *  - sign / decrypt:  7C { 82 00, 81 <data> }  ->  7C { 82 <result> }
 *  - key agreement:   7C { 82 00, 85 <peer> }  ->  7C { 82 <secret> }
 *  - generate:        AC { 80 alg [AA pin] [AB touch] } -> 7F49 { 81 n 82 e | 86 point }
 *  - import (P1 alg): RSA 01 p 02 q 03 dp 04 dq 05 qinv, EC 06 d,
 *                     Ed25519 07 seed, X25519 08 scalar, then [AA] [AB]
 *  - metadata:        01 alg, 02 {pin, touch}, 03 origin, 04 public key,
 *                     05 is-default, 06 {total, remaining}
 *
 * Attestation (INS F9): an X.509 certificate for a key generated on the
 * device, issued by the F9 key. Subject "CN=arduino-hsm PIV Attestation
 * <slot>", issuer and validity copied from the F9 certificate (5FFF01),
 * random positive 16-byte serial, and the extensions published by Yubico
 * under 1.3.6.1.4.1.41482.3 (firmware .3, serial .7, policies .8, form
 * factor .9). Those OIDs are used, like the PIV AIDs and INS codes, as a
 * de-facto protocol so that existing attestation verifiers can read the
 * policies; the certificate chain itself never leads to a Yubico CA, and
 * the names identify arduino-hsm.
 */
#include "../common/secure.h"
#include "../common/tlv.h"
#include "piv_applet.h"
#include "piv_x509.h"

namespace ahsm {

using namespace piv;

namespace {

/** Form factor in the attestation (.3.9): 0 = unknown / not a YubiKey model. */
const uint8_t kFormFactor = 0x00;

const uint8_t kRsaExponent[3] = {0x01, 0x00, 0x01};

}  // namespace

// ---- Policies -------------------------------------------------------------------

uint16_t PivApplet::checkKeyPolicies(const SlotState& st) {
    switch (st.pinPolicy) {
        case kPinPolicyNever:
            break;
        case kPinPolicyAlways:
            if (!pinVerified_ || !pinFresh_) return sw::kSecurityNotSatisfied;
            break;
        default:  // Once (and anything unexpected: be strict).
            if (!pinVerified_) return sw::kSecurityNotSatisfied;
            break;
    }
    // Every key use consumes the "fresh VERIFY" token of PIN policy always.
    pinFresh_ = false;
    Status s = Status::Ok;
    if (st.touchPolicy == kTouchPolicyAlways) {
        s = touch_.require();
    } else if (st.touchPolicy == kTouchPolicyCached) {
        s = touch_.requireCached(kTouchCacheMs);
    }
    return ok(s) ? sw::kOk : sw::fromStatus(s);
}

uint16_t PivApplet::parsePolicies(ByteView data, uint8_t slot, uint8_t& pinPolicy, uint8_t& touchPolicy) {
    pinPolicy = kPinPolicyDefault;
    touchPolicy = kTouchPolicyDefault;
    Tlv t;
    if (TlvReader::find(data, kTagPinPolicy, t)) {
        if (t.value.size() != 1) return sw::kIncorrectData;
        pinPolicy = t.value[0];
    }
    if (TlvReader::find(data, kTagTouchPolicy, t)) {
        if (t.value.size() != 1) return sw::kIncorrectData;
        touchPolicy = t.value[0];
    }
    // MATCH_ONCE / MATCH_ALWAYS need a fingerprint sensor: not available.
    if (pinPolicy > kPinPolicyAlways || touchPolicy > kTouchPolicyCached) return sw::kIncorrectData;
    if (pinPolicy == kPinPolicyDefault) pinPolicy = defaultPinPolicy(slot);
    if (touchPolicy == kTouchPolicyDefault) touchPolicy = kTouchPolicyNever;
    return sw::kOk;
}

uint16_t PivApplet::allocateObject(uint8_t slot, uint8_t& object) {
    const int idx = slotIndex(slot);
    if (slots_[idx].alg != 0) {
        object = slots_[idx].object;  // Replace the slot's current key.
        return sw::kOk;
    }
    // Prefer kPivBase + slot; fall back to any object no slot uses (after
    // MOVE KEY the natural object may belong to another slot).
    for (unsigned candidate = slot, n = 0; n < 256; ++n, candidate = (candidate + 1) & 0xFF) {
        bool used = false;
        for (size_t i = 0; i < kKeySlotCount; ++i) {
            if (static_cast<int>(i) != idx && slots_[i].alg != 0 && slots_[i].object == candidate) {
                used = true;
                break;
            }
        }
        if (!used) {
            object = static_cast<uint8_t>(candidate);
            return sw::kOk;
        }
    }
    return sw::kNotEnoughMemory;
}

// ---- Public key encodings -----------------------------------------------------------

namespace {

/** Fields of the 7F49 template (also GET METADATA tag 04). */
bool writePublicKeyFields(const PublicKey& pub, ByteWriter& w) {
    TlvWriter tw(w);
    if (isRsa(pub.type)) {
        return tw.put(0x81, pub.keyView()) && tw.put(0x82, pub.exponentView());
    }
    return tw.put(0x86, pub.keyView());
}

}  // namespace

Status PivApplet::writePublicKeyTemplate(const PublicKey& pub, ByteWriter& out) {
    TlvWriter tw(out);
    size_t m = tw.begin(kTagPublicKey);
    writePublicKeyFields(pub, out);
    tw.end(m);
    return out.status();
}

// ---- GENERAL AUTHENTICATE -------------------------------------------------------------

uint16_t PivApplet::cmdAuthenticate(const Apdu& apdu, ByteWriter& out) {
    TlvReader tr(apdu.data);
    Tlv t;
    if (!tr.next(t) || t.tag != kTagDynAuth || !tr.atEnd()) return sw::kIncorrectData;
    if (apdu.p2 == kSlotMgmt) {
        return mgmtAuthenticate(apdu, t.value, out);
    }
    authStep_ = AuthStep::None;
    return privateKeyOperation(apdu.p2, apdu.p1, t.value, out);
}

uint16_t PivApplet::privateKeyOperation(uint8_t slot, uint8_t alg, ByteView dynAuth, ByteWriter& out) {
    const int idx = slotIndex(slot);
    if (idx < 0) return sw::kIncorrectP1P2;
    const SlotState st = slots_[idx];
    if (st.alg == 0) return sw::kIncorrectData;  // No key (yubikit maps 6A80).
    if (alg != st.alg) return sw::kIncorrectP1P2;

    bool hasResponse = false, hasChallenge = false, hasExp = false;
    ByteView input;
    TlvReader tr(dynAuth);
    Tlv t;
    while (tr.next(t)) {
        if (t.tag == kTagResponse && t.value.empty()) {
            hasResponse = true;
        } else if (t.tag == kTagChallenge && !hasChallenge && !hasExp) {
            hasChallenge = true;
            input = t.value;
        } else if (t.tag == kTagExponentiation && !hasChallenge && !hasExp) {
            hasExp = true;
            input = t.value;
        } else {
            return sw::kIncorrectData;
        }
    }
    if (!tr.ok() || !hasResponse || (!hasChallenge && !hasExp)) return sw::kIncorrectData;

    const KeyType kt = keyTypeFromAlg(st.alg);
    // Validate the input before asking for PIN / touch.
    if (isRsa(kt)) {
        if (!hasChallenge || input.size() != keySizeBytes(kt)) return sw::kIncorrectData;
    } else if (kt == KeyType::Ed25519) {
        if (!hasChallenge || input.empty()) return sw::kIncorrectData;
    } else if (kt == KeyType::X25519) {
        if (!hasExp || input.size() != 32) return sw::kIncorrectData;
    } else {  // P-256 / P-384
        if (hasChallenge && (input.empty() || input.size() > 64)) return sw::kIncorrectData;
        if (hasExp && (input.size() != 1 + 2 * keySizeBytes(kt) || input[0] != 0x04)) return sw::kIncorrectData;
    }

    uint16_t policy = checkKeyPolicies(st);
    if (policy != sw::kOk) return policy;

    const ObjectId id = objectOf(st);
    size_t len = sizeof scratch_;
    Status s;
    if (isRsa(kt)) {
        s = se_.rsaPrivate(id, input, scratch_, len);
        // Keep the modulus length (leading zeros) like the YubiKey.
        if (ok(s) && len < keySizeBytes(kt)) {
            size_t k = keySizeBytes(kt);
            memmove(scratch_ + (k - len), scratch_, len);
            memset(scratch_, 0, k - len);
            len = k;
        }
    } else if (kt == KeyType::Ed25519) {
        s = se_.ed25519Sign(id, input, scratch_);
        len = 64;
    } else if (hasExp) {
        s = se_.ecdh(id, input, scratch_, len);
    } else {
        s = se_.ecdsaSign(id, input, SigFormat::Der, scratch_, len);
    }
    if (ok(s)) {
        TlvWriter tw(out);
        size_t m = tw.begin(kTagDynAuth);
        tw.put(kTagResponse, ByteView(scratch_, len));
        tw.end(m);
    }
    secureZero(scratch_, len < sizeof scratch_ ? len : sizeof scratch_);
    return ok(s) ? sw::kOk : sw::fromStatus(s);
}

// ---- GENERATE / IMPORT ----------------------------------------------------------------

uint16_t PivApplet::cmdGenerate(const Apdu& apdu, ByteWriter& out) {
    const uint8_t slot = apdu.p2;
    if (apdu.p1 != 0x00 || slotIndex(slot) < 0) return sw::kIncorrectP1P2;
    if (!mgmtAuth_) return sw::kSecurityNotSatisfied;
    Tlv tmpl;
    TlvReader top(apdu.data);
    if (!top.next(tmpl) || tmpl.tag != kTagGenTemplate || !top.atEnd()) return sw::kIncorrectData;
    Tlv a;
    if (!TlvReader::find(tmpl.value, kTagGenAlgorithm, a) || a.value.size() != 1) return sw::kIncorrectData;
    const uint8_t alg = a.value[0];
    const KeyType kt = keyTypeFromAlg(alg);
    if (kt == KeyType::None || !se_.supports(kt)) return sw::kIncorrectData;
    uint8_t pinPolicy, touchPolicy;
    uint16_t r = parsePolicies(tmpl.value, slot, pinPolicy, touchPolicy);
    if (r != sw::kOk) return r;
    uint8_t object;
    r = allocateObject(slot, object);
    if (r != sw::kOk) return r;

    const int idx = slotIndex(slot);
    const ObjectId id = oid::kPivBase + object;
    Status s = se_.generate(id, kt);
    if (ok(s)) s = se_.publicKey(id, pub_);
    if (!ok(s)) {
        // The previous key may be gone: keep the metadata consistent.
        if (slots_[idx].alg != 0 && se_.typeOf(id) != keyTypeFromAlg(slots_[idx].alg)) {
            slots_[idx].alg = 0;
            saveSlots();
        }
        return sw::fromStatus(s);
    }
    SlotState& st = slots_[idx];
    st.alg = alg;
    st.pinPolicy = pinPolicy;
    st.touchPolicy = touchPolicy;
    st.origin = kOriginGenerated;
    st.object = object;
    s = saveSlots();
    if (!ok(s)) {
        // The SE now holds the new key but its metadata is not durable:
        // treat the slot as empty rather than trusting either version.
        st.alg = 0;
        return sw::fromStatus(s);
    }
    s = writePublicKeyTemplate(pub_, out);
    return sw::fromStatus(s);
}

uint16_t PivApplet::cmdImport(const Apdu& apdu) {
    const uint8_t slot = apdu.p2;
    const uint8_t alg = apdu.p1;
    if (slotIndex(slot) < 0) return sw::kIncorrectP1P2;
    if (!mgmtAuth_) return sw::kSecurityNotSatisfied;
    const KeyType kt = keyTypeFromAlg(alg);
    if (kt == KeyType::None || !se_.supports(kt)) return sw::kIncorrectP1P2;

    // Collect the key components (views into the command buffer, which the
    // dispatcher wipes after processing).
    ByteView part[9];
    TlvReader tr(apdu.data);
    Tlv t;
    while (tr.next(t)) {
        if (t.tag >= 0x01 && t.tag <= 0x08) {
            if (!part[t.tag].empty()) return sw::kIncorrectData;  // Duplicate.
            part[t.tag] = t.value;
        } else if (t.tag != kTagPinPolicy && t.tag != kTagTouchPolicy) {
            return sw::kIncorrectData;
        }
    }
    if (!tr.ok()) return sw::kIncorrectData;

    PrivateKeyMaterial m;
    m.type = kt;
    const size_t n = keySizeBytes(kt);
    if (isRsa(kt)) {
        for (int i = 1; i <= 5; ++i) {
            if (part[i].empty() || part[i].size() > n / 2) return sw::kIncorrectData;
        }
        for (int i = 6; i <= 8; ++i) {
            if (!part[i].empty()) return sw::kIncorrectData;
        }
        m.e = ByteView(kRsaExponent);
        m.p = part[1];
        m.q = part[2];
        m.dp = part[3];
        m.dq = part[4];
        m.qinv = part[5];
    } else {
        const int tag = kt == KeyType::Ed25519 ? 7 : (kt == KeyType::X25519 ? 8 : 6);
        for (int i = 1; i <= 8; ++i) {
            if (i != tag && !part[i].empty()) return sw::kIncorrectData;
        }
        if (part[tag].size() != n) return sw::kIncorrectData;
        m.scalar = part[tag];
    }

    uint8_t pinPolicy, touchPolicy;
    uint16_t r = parsePolicies(apdu.data, slot, pinPolicy, touchPolicy);
    if (r != sw::kOk) return r;
    uint8_t object;
    r = allocateObject(slot, object);
    if (r != sw::kOk) return r;

    const int idx = slotIndex(slot);
    const ObjectId id = oid::kPivBase + object;
    Status s = se_.importPrivate(id, m);
    if (ok(s) && se_.typeOf(id) != kt) {
        // e.g. RSA primes of the wrong size for the announced algorithm.
        se_.erase(id);
        s = Status::InvalidArgument;
    }
    if (!ok(s)) {
        if (slots_[idx].alg != 0 && se_.typeOf(id) != keyTypeFromAlg(slots_[idx].alg)) {
            slots_[idx].alg = 0;
            saveSlots();
        }
        return s == Status::CryptoError ? sw::kIncorrectData : sw::fromStatus(s);
    }
    SlotState& st = slots_[idx];
    st.alg = alg;
    st.pinPolicy = pinPolicy;
    st.touchPolicy = touchPolicy;
    st.origin = kOriginImported;
    st.object = object;
    s = saveSlots();
    if (!ok(s)) st.alg = 0;  // See cmdGenerate.
    return sw::fromStatus(s);
}

// ---- GET METADATA ---------------------------------------------------------------------

uint16_t PivApplet::cmdGetMetadata(const Apdu& apdu, ByteWriter& out) {
    if (apdu.p1 != 0x00) return sw::kIncorrectP1P2;
    const uint8_t slot = apdu.p2;
    TlvWriter tw(out);
    if (slot == kRefPin || slot == kRefPuk) {
        PinSlot& p = slot == kRefPin ? pin_ : puk_;
        const uint8_t retries[2] = {p.maxRetries(), p.retries()};
        tw.putU8(kTagMetaAlgorithm, kAlgPin);
        const uint8_t policy[2] = {0, 0};
        tw.put(kTagMetaPolicy, ByteView(policy));
        tw.putU8(kTagMetaIsDefault, (p.flags() & 0x01) ? 1 : 0);
        tw.put(kTagMetaRetries, ByteView(retries));
        return out.ok() ? sw::kOk : sw::kUnknown;
    }
    if (slot == kSlotMgmt) {
        const uint8_t policy[2] = {kPinPolicyNever, mgmTouch_ ? kTouchPolicyAlways : kTouchPolicyNever};
        tw.putU8(kTagMetaAlgorithm, mgmAlg_);
        tw.put(kTagMetaPolicy, ByteView(policy));
        tw.putU8(kTagMetaIsDefault, mgmDefault_ ? 1 : 0);
        return sw::kOk;
    }
    const int idx = slotIndex(slot);
    if (idx < 0 || slots_[idx].alg == 0) return sw::kReferenceNotFound;
    const SlotState& st = slots_[idx];
    Status s = se_.publicKey(objectOf(st), pub_);
    if (!ok(s)) return sw::fromStatus(s);
    const uint8_t policy[2] = {st.pinPolicy, st.touchPolicy};
    tw.putU8(kTagMetaAlgorithm, st.alg);
    tw.put(kTagMetaPolicy, ByteView(policy));
    tw.putU8(kTagMetaOrigin, st.origin);
    size_t m = tw.begin(kTagMetaPublicKey);
    writePublicKeyFields(pub_, out);
    tw.end(m);
    return sw::kOk;
}

// ---- ATTEST ---------------------------------------------------------------------------

namespace {

/** Validity used when the F9 certificate is missing or unparsable. */
const uint8_t kDefaultValidity[] = {
    0x30, 0x20,
    0x17, 0x0D, '2', '5', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z',                 // UTCTime 2025-01-01
    0x18, 0x0F, '9', '9', '9', '9', '1', '2', '3', '1', '2', '3', '5', '9', '5', '9', 'Z'};  // GeneralizedTime 9999-12-31

/** Write "<prefix><hex of b>" to @p out (NUL-terminated), return the length. */
size_t appendHex(char* out, size_t pos, uint8_t b) {
    static const char kHex[] = "0123456789abcdef";
    out[pos++] = kHex[b >> 4];
    out[pos++] = kHex[b & 15];
    out[pos] = '\0';
    return pos;
}

}  // namespace

uint16_t PivApplet::cmdAttest(const Apdu& apdu, ByteWriter& out) {
    const uint8_t slot = apdu.p1;
    const int idx = slotIndex(slot);
    if (apdu.p2 != 0x00 || idx < 0 || slot == kSlotAttest) return sw::kIncorrectP1P2;
    // Only keys generated on the device can be attested.
    if (slots_[idx].alg == 0 || slots_[idx].origin != kOriginGenerated) return sw::kIncorrectData;
    if (slots_[slotIndex(kSlotAttest)].alg == 0) return sw::kReferenceNotFound;
    Status s = buildAttestation(slot, out);
    if (s == Status::BufferTooSmall) return sw::kUnknown;
    return sw::fromStatus(s);
}

Status PivApplet::buildAttestation(uint8_t slot, ByteWriter& out) {
    const SlotState& st = slots_[slotIndex(slot)];
    const SlotState& att = slots_[slotIndex(kSlotAttest)];

    // Issuer and validity from the F9 certificate.
    ByteView issuer, validity;
    char key[kMaxStorageKey];
    objectKey(kObjAttestCert, key);
    size_t certLen = 0;
    uint8_t fallbackIssuer[96];
    ByteView certDer;
    if (ok(storage_.raw().get(key, scratch_, sizeof scratch_, certLen))) {
        Tlv c;
        certDer = TlvReader::find(ByteView(scratch_, certLen), 0x70, c) ? c.value : ByteView(scratch_, certLen);
    }
    if (certDer.empty() || !ok(certificateSubjectAndValidity(certDer, issuer, validity))) {
        static const char kCaName[] = "arduino-hsm PIV Attestation";
        ByteWriter w(fallbackIssuer, sizeof fallbackIssuer);
        AHSM_TRY(writeCommonNameName(w, ByteView::fromString(kCaName)));
        issuer = w.view();
        validity = ByteView(kDefaultValidity);
    }

    char cn[40] = "arduino-hsm PIV Attestation ";
    size_t cnLen = appendHex(cn, strlen(cn), slot);
    uint8_t subject[96];
    ByteWriter subw(subject, sizeof subject);
    AHSM_TRY(writeCommonNameName(subw, ByteView(reinterpret_cast<const uint8_t*>(cn), cnLen)));

    // Yubico attestation extensions.
    uint8_t ext[128];
    ByteWriter ew(ext, sizeof ext);
    uint8_t version[3];
    bool useOwn = kPivReportedVersion[0] == 0 && kPivReportedVersion[1] == 0 && kPivReportedVersion[2] == 0;
    memcpy(version, useOwn ? identity_.version : kPivReportedVersion, 3);
    AHSM_TRY(writeExtension(ew, ByteView(kOidYubicoFirmware), false, ByteView(version)));
    uint8_t serialInt[7];
    {
        uint8_t be[4];
        storeBe32(be, identity_.serial);
        size_t skip = 0;
        while (skip < 3 && be[skip] == 0 && (be[skip + 1] & 0x80) == 0) ++skip;
        bool pad = (be[skip] & 0x80) != 0;
        size_t n = 4 - skip + (pad ? 1 : 0);
        serialInt[0] = 0x02;
        serialInt[1] = static_cast<uint8_t>(n);
        size_t o = 2;
        if (pad) serialInt[o++] = 0;
        memcpy(serialInt + o, be + skip, 4 - skip);
        AHSM_TRY(writeExtension(ew, ByteView(kOidYubicoSerial), false, ByteView(serialInt, 2 + n)));
    }
    const uint8_t policy[2] = {st.pinPolicy, st.touchPolicy};
    AHSM_TRY(writeExtension(ew, ByteView(kOidYubicoPolicy), false, ByteView(policy)));
    AHSM_TRY(writeExtension(ew, ByteView(kOidYubicoFormFactor), false, ByteView(&kFormFactor, 1)));

    uint8_t serial[16];
    AHSM_TRY(se_.random(serial, sizeof serial));
    serial[0] = static_cast<uint8_t>((serial[0] & 0x7F) | 0x40);  // Positive, minimal.

    AHSM_TRY(se_.publicKey(objectOf(st), pub_));
    CertificateTemplate t;
    t.serial = ByteView(serial);
    t.issuer = issuer;
    t.subject = subw.view();
    t.validity = validity;
    t.subjectKey = &pub_;
    t.extensions = ew.view();
    return buildCertificate(se_, objectOf(att), t, out);
}

Status PivApplet::createAttestationKey() {
    const int idx = slotIndex(kSlotAttest);
    SlotState& st = slots_[idx];
    st.object = kSlotAttest;
    const ObjectId id = objectOf(st);
    AHSM_TRY(se_.generate(id, KeyType::EcP256));
    AHSM_TRY(se_.publicKey(id, pub_));

    // Self-signed attestation CA: CN=arduino-hsm PIV Attestation CA <serial>.
    char cn[48] = "arduino-hsm PIV Attestation CA ";
    size_t pos = strlen(cn);
    char digits[11];
    size_t nd = 0;
    uint32_t v = identity_.serial;
    do {
        digits[nd++] = static_cast<char>('0' + v % 10);
        v /= 10;
    } while (v != 0 && nd < sizeof digits);
    while (nd > 0) cn[pos++] = digits[--nd];
    uint8_t name[96];
    ByteWriter nw(name, sizeof name);
    AHSM_TRY(writeCommonNameName(nw, ByteView(reinterpret_cast<const uint8_t*>(cn), pos)));

    static const uint8_t kCaTrue[] = {0x30, 0x03, 0x01, 0x01, 0xFF};
    uint8_t ext[32];
    ByteWriter ew(ext, sizeof ext);
    AHSM_TRY(writeExtension(ew, ByteView(kOidBasicConstraints), true, ByteView(kCaTrue)));

    uint8_t serial[16];
    AHSM_TRY(se_.random(serial, sizeof serial));
    serial[0] = static_cast<uint8_t>((serial[0] & 0x7F) | 0x40);

    CertificateTemplate t;
    t.serial = ByteView(serial);
    t.issuer = nw.view();
    t.subject = nw.view();
    t.validity = ByteView(kDefaultValidity);
    t.subjectKey = &pub_;
    t.extensions = ew.view();
    // Stored like every PIV certificate object (SP 800-73-4 Part 1
    // Table 10): 70 certificate, 71 CertInfo (uncompressed), FE LRC.
    ByteWriter cw(scratch_, sizeof scratch_);
    TlvWriter tw(cw);
    size_t m = tw.begin(0x70);
    AHSM_TRY(buildCertificate(se_, id, t, cw));
    tw.end(m);
    tw.putU8(0x71, 0x00);
    tw.put(0xFE, ByteView());
    AHSM_TRY(cw.status());

    char key[kMaxStorageKey];
    objectKey(kObjAttestCert, key);
    AHSM_TRY(storage_.raw().put(key, cw.view()));
    st.alg = kAlgEccP256;
    st.pinPolicy = kPinPolicyNever;
    st.touchPolicy = kTouchPolicyNever;
    st.origin = kOriginGenerated;
    return saveSlots();
}

// ---- MOVE / DELETE KEY ----------------------------------------------------------------

uint16_t PivApplet::cmdMoveKey(const Apdu& apdu) {
    if (!mgmtAuth_) return sw::kSecurityNotSatisfied;
    const uint8_t to = apdu.p1;
    const uint8_t from = apdu.p2;
    const int fromIdx = slotIndex(from);
    if (fromIdx < 0 || from == kSlotAttest) return sw::kIncorrectP1P2;
    if (to != 0xFF && (slotIndex(to) < 0 || to == kSlotAttest || to == from)) return sw::kIncorrectP1P2;
    if (slots_[fromIdx].alg == 0) return sw::kIncorrectData;

    if (to == 0xFF) {
        Status s = se_.erase(objectOf(slots_[fromIdx]));
        if (!ok(s) && s != Status::NotFound) return sw::fromStatus(s);
        slots_[fromIdx] = SlotState();
        slots_[fromIdx].object = from;
        return sw::fromStatus(saveSlots());
    }
    // The SE cannot export keys: move the object reference, not the key.
    const int toIdx = slotIndex(to);
    if (slots_[toIdx].alg != 0) {
        Status s = se_.erase(objectOf(slots_[toIdx]));
        if (!ok(s) && s != Status::NotFound) return sw::fromStatus(s);
    }
    slots_[toIdx] = slots_[fromIdx];
    slots_[fromIdx] = SlotState();
    slots_[fromIdx].object = from;
    return sw::fromStatus(saveSlots());
}

}  // namespace ahsm
