// SPDX-License-Identifier: MIT
/**
 * @file se05x_secure_element.cpp
 * @brief SE050C2 implementation of ahsm::ISecureElement (see the header).
 */
#if defined(ARDUINO_PORTENTA_H7_M7)

#include "se05x_secure_element.h"

#include <string.h>

#include "../ahsm/common/secure.h"
#include "../ahsm/crypto/asn1.h"
#include "board_config.h"
#include "se05x_curves.h"
#include "se05x_ext.h"

using ahsm::ByteView;
using ahsm::KeyType;
using ahsm::ObjectId;
using ahsm::Status;

namespace portenta {

namespace ext = se05x_ext;

namespace {

// Status words documented in NXP se05x_tlv.h (plug-and-trust).
const uint16_t kSwWrongLength = 0x6700;
const uint16_t kSwSecurityStatus = 0x6982;
const uint16_t kSwDataInvalid = 0x6984;
const uint16_t kSwConditions = 0x6985;
const uint16_t kSwNotAllowed = 0x6986;
const uint16_t kSwWrongData = 0x6A80;
const uint16_t kSwFileFull = 0x6A84;
const uint16_t kSwThroughput = 0x66A6;

// SE05x_SecObjTyp_t values (NXP se05x_enums.h).
const uint8_t kTypeEcKeyPair = 0x01;
const uint8_t kTypeEcPubKey = 0x03;
const uint8_t kTypeRsaFirst = 0x04;  // RSA_KEY_PAIR .. RSA_PUB_KEY
const uint8_t kTypeRsaLast = 0x08;
const uint8_t kTypeCounter = 0x0D;
const uint8_t kTypeHmacKey = 0x11;

/** RNG chunk per GetRandom (Arduino_SE05X uses 100; must fit the APDU buffer). */
const size_t kRandomChunk = 128;
/** Upper bound of ReadIDList pages and wipe passes (no infinite loop on odd answers). */
const int kMaxIdPages = 64;
const int kMaxWipePasses = 4;

/** Scratch buffers kept off the (small) main stack. */
uint8_t g_rsp[ahsm::kMaxRsaBytes + 8];
uint8_t g_work[ahsm::kMaxRsaBytes + 8];
uint8_t g_idList[512];
ObjectId g_wipeIds[128];

/** SE05x curve id for a Weierstrass/Edwards/Montgomery key type, 0 otherwise. */
uint8_t curveFor(KeyType t) {
    switch (t) {
        case KeyType::EcP256: return ext::kCurveNistP256;
        case KeyType::EcP384: return ext::kCurveNistP384;
        case KeyType::EcP521: return ext::kCurveNistP521;
        case KeyType::EcSecp256k1: return ext::kCurveSecp256k1;
        case KeyType::EcBrainpoolP256r1: return ext::kCurveBrainpool256;
        case KeyType::EcBrainpoolP384r1: return ext::kCurveBrainpool384;
        case KeyType::EcBrainpoolP512r1: return ext::kCurveBrainpool512;
        case KeyType::Ed25519: return ext::kCurveEd25519;
        case KeyType::X25519: return ext::kCurveMontDh25519;
        default: return ext::kCurveNa;
    }
}

KeyType typeForCurve(uint8_t curve) {
    switch (curve) {
        case ext::kCurveNistP256: return KeyType::EcP256;
        case ext::kCurveNistP384: return KeyType::EcP384;
        case ext::kCurveNistP521: return KeyType::EcP521;
        case ext::kCurveSecp256k1: return KeyType::EcSecp256k1;
        case ext::kCurveBrainpool256: return KeyType::EcBrainpoolP256r1;
        case ext::kCurveBrainpool384: return KeyType::EcBrainpoolP384r1;
        case ext::kCurveBrainpool512: return KeyType::EcBrainpoolP512r1;
        case ext::kCurveEd25519: return KeyType::Ed25519;
        case ext::kCurveMontDh25519: return KeyType::X25519;
        default: return KeyType::None;
    }
}

/**
 * Curve-specific object types reported by applets >= 7.2 (the SE050 applet
 * 3.x reports the generic EC types and needs GetECCurveId instead).
 * Each curve uses three consecutive values: pair, private, public.
 */
KeyType typeForSpecificObject(uint8_t t) {
    struct Range {
        uint8_t first;
        KeyType type;
    };
    static const Range kRanges[] = {
        {0x29, KeyType::EcP256},           {0x2D, KeyType::EcP384},
        {0x31, KeyType::EcP521},           {0x41, KeyType::EcBrainpoolP256r1},
        {0x49, KeyType::EcBrainpoolP384r1}, {0x4D, KeyType::EcBrainpoolP512r1},
        {0x5D, KeyType::EcSecp256k1},      {0x65, KeyType::Ed25519},
        {0x69, KeyType::X25519},
    };
    for (size_t i = 0; i < sizeof(kRanges) / sizeof(kRanges[0]); ++i) {
        if (t >= kRanges[i].first && t <= kRanges[i].first + 2) return kRanges[i].type;
    }
    return KeyType::None;
}

void reverse(uint8_t* p, size_t n) {
    for (size_t i = 0; i < n / 2; ++i) {
        uint8_t tmp = p[i];
        p[i] = p[n - 1 - i];
        p[n - 1 - i] = tmp;
    }
}

/** Strip leading zero bytes (minimal big-endian integer, as NXP's ASN.1 parser yields). */
ByteView stripZeros(ByteView v) {
    size_t i = 0;
    while (i < v.size() && v[i] == 0) ++i;
    return v.sub(i);
}

/**
 * out (outLen bytes, big-endian) = a * b. Schoolbook on bytes with fixed
 * loop bounds (no data-dependent branches: p and q are secret).
 * @return false when the product does not fit in @p outLen bytes.
 */
bool bigMul(ByteView a, ByteView b, uint8_t* out, size_t outLen) {
    if (a.size() + b.size() > outLen) return false;
    memset(out, 0, outLen);
    // Work little-endian in g_work-sized accumulator: acc[i] holds byte i.
    static uint32_t acc[2 * (ahsm::kMaxRsaBytes / 2) + 2];
    const size_t n = a.size() + b.size();
    if (n > sizeof(acc) / sizeof(acc[0])) return false;
    for (size_t i = 0; i < n; ++i) acc[i] = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        uint32_t ai = a[a.size() - 1 - i];
        uint32_t carry = 0;
        for (size_t j = 0; j < b.size(); ++j) {
            uint32_t t = acc[i + j] + ai * b[b.size() - 1 - j] + carry;
            acc[i + j] = t & 0xFFu;
            carry = t >> 8;
        }
        size_t k = i + b.size();
        while (k < n) {  // fixed length: always runs to n
            uint32_t t = acc[k] + carry;
            acc[k] = t & 0xFFu;
            carry = t >> 8;
            ++k;
        }
    }
    for (size_t i = 0; i < n; ++i) out[outLen - 1 - i] = static_cast<uint8_t>(acc[i]);
    ahsm::secureZero(acc, sizeof(acc));
    return true;
}

uint8_t ecdsaAlgoForDigest(size_t len) {
    // SE05x_ECSignatureAlgo_t (NXP se05x_enums.h): input is an already computed digest.
    switch (len) {
        case 20: return 0x11;  // SHA
        case 28: return 0x25;  // SHA_224
        case 32: return 0x21;  // SHA_256
        case 48: return 0x22;  // SHA_384
        case 64: return 0x26;  // SHA_512
        default: return 0;
    }
}

}  // namespace

Se05xSecureElement::Se05xSecureElement() : open_(false), curvesReady_(0), appletVersion_{0, 0, 0}, cacheNext_(0) {
    cacheClear();
}

Se05xSession_t* Se05xSecureElement::session() { return SE05X.getSession(); }

bool Se05xSecureElement::inFirmwareRange(ObjectId id) {
    return id >= ahsm::oid::kBase && id <= ahsm::oid::kBase + 0xFFFFu;
}

Status Se05xSecureElement::mapStatus(uint16_t sw) {
    switch (sw) {
        case ext::kSmOk: return Status::Ok;
        case kSwWrongData:
        case kSwWrongLength:
        case kSwDataInvalid: return Status::InvalidArgument;
        case kSwSecurityStatus:
        case kSwConditions:
        case kSwNotAllowed: return Status::Denied;
        case kSwFileFull: return Status::NoSpace;
        case kSwThroughput:
        case ext::kSmNotOk: return Status::IoError;
        default: return Status::CryptoError;
    }
}

Status Se05xSecureElement::check(uint16_t sw) {
    Status s = mapStatus(sw);
    // A transport failure leaves the T=1 state unknown: force a power cycle
    // and a fresh session on the next call.
    if (s == Status::IoError) open_ = false;
    return s;
}

Status Se05xSecureElement::begin() {
    if (open_) return Status::Ok;
    // Power cycle through ENA: deep power-down resets the SE whatever state
    // a previous MCU reset left the T=1 link in [hardware-facts §2, ENA].
    pinMode(config::kSeEnablePin, OUTPUT);
    digitalWrite(config::kSeEnablePin, LOW);
    delay(config::kSePowerOffMs);
    digitalWrite(config::kSeEnablePin, HIGH);
    delay(config::kSePowerOnSettleMs);
    if (SE05X.begin() != 1) return Status::IoError;  // drives ENA high again, opens the session
    open_ = true;
    curvesReady_ = 0;
    cacheClear();
    uint8_t ver[16];
    size_t verLen = sizeof(ver);
    if (Se05x_API_GetVersion(session(), ver, &verLen) == SM_OK && verLen >= 3) {
        memcpy(appletVersion_, ver, 3);
    }
    return Status::Ok;
}

void Se05xSecureElement::end() {
    if (open_) SE05X.end();
    open_ = false;
    digitalWrite(config::kSeEnablePin, LOW);
}

Status Se05xSecureElement::ensureOpen() { return open_ ? Status::Ok : begin(); }

bool Se05xSecureElement::supports(KeyType t) const {
    switch (t) {
        case KeyType::EcP256:
        case KeyType::EcP384:
        case KeyType::EcP521:
        case KeyType::EcSecp256k1:
        case KeyType::EcBrainpoolP256r1:
        case KeyType::EcBrainpoolP384r1:
        case KeyType::EcBrainpoolP512r1:
        case KeyType::Ed25519:
        case KeyType::X25519:
        case KeyType::Rsa1024:
        case KeyType::Rsa2048:
        case KeyType::Rsa3072:
        case KeyType::HmacKey:
            return true;
        case KeyType::Rsa4096:
            // Needs -DCONFIG_PLUGANDTRUST_APDU_BUFFER_SIZE=1024 (see docs/porting/portenta-h7.md).
            return MAX_APDU_BUFFER >= kRsa4096MinApduBuffer;
        case KeyType::None:
            break;
    }
    return false;
}

Status Se05xSecureElement::random(uint8_t* out, size_t n) {
    AHSM_TRY(ensureOpen());
    size_t done = 0;
    while (done < n) {
        size_t chunk = n - done < kRandomChunk ? n - done : kRandomChunk;
        size_t got = chunk;
        Status s = check(static_cast<uint16_t>(
            Se05x_API_GetRandom(session(), static_cast<uint16_t>(chunk), out + done, &got)));
        if (s != Status::Ok) return s;
        if (got != chunk) return Status::IoError;
        done += chunk;
    }
    return Status::Ok;
}

Status Se05xSecureElement::uniqueId(uint8_t* out, size_t& len) {
    if (len < kUniqueIdLength) return Status::BufferTooSmall;
    AHSM_TRY(ensureOpen());
    size_t got = kUniqueIdLength;
    AHSM_TRY(check(static_cast<uint16_t>(
        Se05x_API_ReadObject(session(), kUniqueIdObject, 0, kUniqueIdLength, out, &got))));
    if (got != kUniqueIdLength) return Status::IoError;
    len = got;
    return Status::Ok;
}

bool Se05xSecureElement::exists(ObjectId id) {
    if (ensureOpen() != Status::Ok) return false;
    SE05x_Result_t result = kSE05x_Result_NA;
    if (check(static_cast<uint16_t>(Se05x_API_CheckObjectExists(session(), id, &result))) != Status::Ok) return false;
    return result == kSE05x_Result_SUCCESS;
}

Status Se05xSecureElement::deleteIfExists(ObjectId id) {
    if (!exists(id)) return open_ ? Status::Ok : Status::IoError;
    cacheDrop(id);
    return check(static_cast<uint16_t>(Se05x_API_DeleteSecureObject(session(), id)));
}

Status Se05xSecureElement::erase(ObjectId id) {
    if (!inFirmwareRange(id)) return Status::InvalidArgument;
    AHSM_TRY(ensureOpen());
    if (!exists(id)) return open_ ? Status::NotFound : Status::IoError;
    cacheDrop(id);
    return check(static_cast<uint16_t>(Se05x_API_DeleteSecureObject(session(), id)));
}

Status Se05xSecureElement::ensureCurve(uint8_t curveId) {
    if (curveId == ext::kCurveEd25519) return Status::Ok;  // always present (NXP sss_se05x_create_curve_if_needed)
    if (curveId == ext::kCurveMontDh25519) {
        // NXP: always present before applet 7.2; from 7.2 on, create it and ignore "exists".
        bool v72 = appletVersion_[0] > 7 || (appletVersion_[0] == 7 && appletVersion_[1] >= 2);
        if (v72) {
            uint16_t sw = ext::createEcCurve(session(), curveId);
            if (sw == kSwThroughput || sw == ext::kSmNotOk) return check(sw);
        }
        return Status::Ok;
    }
    if (curveId >= 32) return Status::NotSupported;
    if (curvesReady_ & (1u << curveId)) return Status::Ok;
    uint8_t list[32];
    size_t listLen = sizeof(list);
    AHSM_TRY(check(static_cast<uint16_t>(Se05x_API_ReadECCurveList(session(), list, &listLen))));
    if (curveId == 0 || curveId - 1u >= listLen) return Status::NotSupported;
    if (list[curveId - 1] != ext::kCurveSet) {
        const se05x_curves::CurveParams* c = se05x_curves::find(curveId);
        if (c == nullptr) return Status::NotSupported;
        Se05xSession_t* s = session();
        const size_t n = c->fieldBytes;
        AHSM_TRY(check(ext::createEcCurve(s, curveId)));
        AHSM_TRY(check(ext::setEcCurveParam(s, curveId, ext::kCurveParamA, c->a, n)));
        AHSM_TRY(check(ext::setEcCurveParam(s, curveId, ext::kCurveParamB, c->b, n)));
        AHSM_TRY(check(ext::setEcCurveParam(s, curveId, ext::kCurveParamG, c->g, 1 + 2 * n)));
        AHSM_TRY(check(ext::setEcCurveParam(s, curveId, ext::kCurveParamN, c->order, n)));
        AHSM_TRY(check(ext::setEcCurveParam(s, curveId, ext::kCurveParamPrime, c->prime, n)));
    }
    curvesReady_ |= (1u << curveId);
    return Status::Ok;
}

Status Se05xSecureElement::generate(ObjectId id, KeyType t) {
    if (!inFirmwareRange(id)) return Status::InvalidArgument;
    if (!supports(t)) return Status::NotSupported;
    AHSM_TRY(ensureOpen());
    if (t == KeyType::HmacKey) {
        // The SE cannot generate an HMAC key object: draw it from the SE TRNG
        // and import it. The secret transits MCU RAM briefly and is wiped.
        uint8_t key[32];
        ahsm::Wipe wipe(key, sizeof(key));
        AHSM_TRY(random(key, sizeof(key)));
        return importSecret(id, ByteView(key, sizeof(key)));
    }
    AHSM_TRY(deleteIfExists(id));
    if (ahsm::isRsa(t)) {
        ext::RsaComponents none;
        uint16_t bits = static_cast<uint16_t>(ahsm::keySizeBytes(t) * 8);
        AHSM_TRY(check(ext::writeRsaKey(session(), id, bits, none, ext::kKeyPartPair, ext::kRsaFormatCrt)));
    } else {
        uint8_t curve = curveFor(t);
        AHSM_TRY(ensureCurve(curve));
        AHSM_TRY(check(ext::writeEcKey(session(), id, curve, nullptr, 0, nullptr, 0, ext::kKeyPartPair)));
    }
    cachePut(id, t);
    return Status::Ok;
}

Status Se05xSecureElement::importPrivate(ObjectId id, const ahsm::PrivateKeyMaterial& m) {
    if (!inFirmwareRange(id)) return Status::InvalidArgument;
    if (!supports(m.type) || m.type == KeyType::HmacKey) return Status::NotSupported;
    AHSM_TRY(ensureOpen());
    if (ahsm::isRsa(m.type)) return importRsa(id, m);

    const size_t n = ahsm::keySizeBytes(m.type);
    uint8_t priv[66];
    ahsm::Wipe wipe(priv, sizeof(priv));
    if (ahsm::isWeierstrass(m.type)) {
        ByteView s = stripZeros(m.scalar);
        if (s.empty() || s.size() > n) return Status::InvalidArgument;
        memset(priv, 0, n - s.size());  // left-pad to the field size
        memcpy(priv + (n - s.size()), s.data(), s.size());
    } else {
        if (m.scalar.size() != 32) return Status::InvalidArgument;
        memcpy(priv, m.scalar.data(), 32);
        // NXP sss: X25519 private keys are sent reversed; Ed25519 seeds as is.
        if (m.type == KeyType::X25519) reverse(priv, 32);
    }
    uint8_t curve = curveFor(m.type);
    AHSM_TRY(ensureCurve(curve));
    AHSM_TRY(deleteIfExists(id));
    // Private part only: the MCU cannot derive the public key, so publicKey()
    // on an imported object returns Denied (SE answers 6985).
    AHSM_TRY(check(ext::writeEcKey(session(), id, curve, priv, n, nullptr, 0, ext::kKeyPartPrivate)));
    cachePut(id, m.type);
    return Status::Ok;
}

Status Se05xSecureElement::importRsa(ObjectId id, const ahsm::PrivateKeyMaterial& m) {
    // NXP sss_se05x_key_store_set_rsa_key, key pair in CRT form: one
    // WriteRSAKey per component, P first (with size and KeyPart_Pair), then
    // Q, DP, DQ, QINV, E, N with KeyPart_NA.
    ByteView p = stripZeros(m.p), q = stripZeros(m.q), e = stripZeros(m.e);
    ByteView dp = stripZeros(m.dp), dq = stripZeros(m.dq), qinv = stripZeros(m.qinv);
    if (p.empty() || q.empty() || e.empty()) return Status::InvalidArgument;
    // TODO: derive dp, dq, qinv on the MCU when absent (needs modular inverse).
    if (dp.empty() || dq.empty() || qinv.empty()) return Status::NotSupported;
    const size_t modLen = ahsm::keySizeBytes(m.type);
    uint8_t* nBuf = g_work;
    ahsm::Wipe wipe(g_work, sizeof(g_work));
    if (!bigMul(p, q, nBuf, modLen)) return Status::InvalidArgument;
    if (nBuf[0] == 0) return Status::InvalidArgument;  // p*q must have exactly modLen bytes

    AHSM_TRY(deleteIfExists(id));
    Se05xSession_t* s = session();
    const uint16_t bits = static_cast<uint16_t>(modLen * 8);
    ext::RsaComponents c;
    c.p = p.data();
    c.pLen = p.size();
    Status st = check(ext::writeRsaKey(s, id, bits, c, ext::kKeyPartPair, ext::kRsaFormatCrt));
    struct Step {
        ByteView v;
        int which;
    };
    const Step steps[] = {{q, 1}, {dp, 2}, {dq, 3}, {qinv, 4}, {e, 5}, {ByteView(nBuf, modLen), 6}};
    for (size_t i = 0; st == Status::Ok && i < sizeof(steps) / sizeof(steps[0]); ++i) {
        ext::RsaComponents one;
        switch (steps[i].which) {
            case 1: one.q = steps[i].v.data(); one.qLen = steps[i].v.size(); break;
            case 2: one.dp = steps[i].v.data(); one.dpLen = steps[i].v.size(); break;
            case 3: one.dq = steps[i].v.data(); one.dqLen = steps[i].v.size(); break;
            case 4: one.qInv = steps[i].v.data(); one.qInvLen = steps[i].v.size(); break;
            case 5: one.pubExp = steps[i].v.data(); one.pubExpLen = steps[i].v.size(); break;
            default: one.pubMod = steps[i].v.data(); one.pubModLen = steps[i].v.size(); break;
        }
        st = check(ext::writeRsaKey(s, id, 0, one, ext::kKeyPartNa, ext::kRsaFormatCrt));
    }
    if (st != Status::Ok) {
        // Never leave a half-written key behind.
        if (open_) Se05x_API_DeleteSecureObject(s, id);
        cacheDrop(id);
        return st;
    }
    cachePut(id, m.type);
    return Status::Ok;
}

Status Se05xSecureElement::importSecret(ObjectId id, ByteView secret) {
    if (!inFirmwareRange(id)) return Status::InvalidArgument;
    if (secret.empty() || secret.size() > 64) return Status::InvalidArgument;
    AHSM_TRY(ensureOpen());
    AHSM_TRY(deleteIfExists(id));
    // Same call as Arduino_SE05X writeHMACKey (no policy, no KEK).
    AHSM_TRY(check(static_cast<uint16_t>(Se05x_API_WriteSymmKey(session(), nullptr, 0, id, SE05x_KeyID_KEK_NONE,
                                                                secret.data(), secret.size(), kSE05x_INS_NA,
                                                                kSE05x_SymmKeyType_HMAC))));
    cachePut(id, KeyType::HmacKey);
    return Status::Ok;
}

KeyType Se05xSecureElement::readType(ObjectId id) {
    SE05x_SecureObjectType_t type = kSE05x_SecObjTyp_NA;
    uint8_t transient = 0;
    if (check(static_cast<uint16_t>(
            Se05x_API_ReadType(session(), id, &type, &transient, kSE05x_AttestationType_None))) != Status::Ok) {
        return KeyType::None;
    }
    const uint8_t t = static_cast<uint8_t>(type);
    if (t >= kTypeEcKeyPair && t <= kTypeEcPubKey) {
        uint8_t curve = 0;
        if (check(ext::getEcCurveId(session(), id, &curve)) != Status::Ok) return KeyType::None;
        return typeForCurve(curve);
    }
    if (t >= kTypeRsaFirst && t <= kTypeRsaLast) {
        size_t len = sizeof(g_rsp);
        if (check(ext::readRsa(session(), id, ext::kRsaCompMod, g_rsp, &len)) != Status::Ok) return KeyType::None;
        size_t bytes = stripZeros(ByteView(g_rsp, len)).size();
        if (bytes == 128) return KeyType::Rsa1024;
        if (bytes == 256) return KeyType::Rsa2048;
        if (bytes == 384) return KeyType::Rsa3072;
        if (bytes == 512) return KeyType::Rsa4096;
        return KeyType::None;
    }
    if (t == kTypeHmacKey) return KeyType::HmacKey;
    return typeForSpecificObject(t);
}

KeyType Se05xSecureElement::typeOf(ObjectId id) {
    for (size_t i = 0; i < kCacheSize; ++i) {
        if (cache_[i].type != KeyType::None && cache_[i].id == id) return cache_[i].type;
    }
    if (ensureOpen() != Status::Ok || !exists(id)) return KeyType::None;
    KeyType t = readType(id);
    if (t != KeyType::None) cachePut(id, t);
    return t;
}

Status Se05xSecureElement::publicKey(ObjectId id, ahsm::PublicKey& out) {
    AHSM_TRY(ensureOpen());
    KeyType t = typeOf(id);
    if (t == KeyType::None || t == KeyType::HmacKey) return exists(id) ? Status::InvalidState : Status::NotFound;
    out.type = t;
    out.keyLen = 0;
    out.exponentLen = 0;
    if (ahsm::isRsa(t)) {
        size_t len = sizeof(g_rsp);
        AHSM_TRY(check(ext::readRsa(session(), id, ext::kRsaCompMod, g_rsp, &len)));
        ByteView mod = stripZeros(ByteView(g_rsp, len));
        if (mod.size() > sizeof(out.key)) return Status::BufferTooSmall;
        memcpy(out.key, mod.data(), mod.size());
        out.keyLen = mod.size();
        len = sizeof(g_rsp);
        AHSM_TRY(check(ext::readRsa(session(), id, ext::kRsaCompPubExp, g_rsp, &len)));
        ByteView exp = stripZeros(ByteView(g_rsp, len));
        if (exp.empty() || exp.size() > sizeof(out.exponent)) return Status::NotSupported;
        memcpy(out.exponent, exp.data(), exp.size());
        out.exponentLen = exp.size();
        return Status::Ok;
    }
    size_t len = sizeof(out.key);
    AHSM_TRY(check(static_cast<uint16_t>(Se05x_API_ReadObject(session(), id, 0, 0, out.key, &len))));
    const size_t n = ahsm::keySizeBytes(t);
    if (ahsm::isWeierstrass(t)) {
        if (len != 1 + 2 * n || out.key[0] != 0x04) return Status::CryptoError;
    } else {
        if (len != 32) return Status::CryptoError;
        reverse(out.key, 32);  // SE order -> RFC 8032 / RFC 7748
    }
    out.keyLen = len;
    return Status::Ok;
}

Status Se05xSecureElement::ecdsaSign(ObjectId id, ByteView digest, ahsm::SigFormat fmt, uint8_t* sig,
                                     size_t& sigLen) {
    const uint8_t algo = ecdsaAlgoForDigest(digest.size());
    if (algo == 0) return Status::InvalidArgument;
    AHSM_TRY(ensureOpen());
    uint8_t der[2 * 66 + 9];  // P-521 worst case DER (139 bytes)
    size_t derLen = sizeof(der);
    AHSM_TRY(check(static_cast<uint16_t>(Se05x_API_ECDSASign(session(), id, static_cast<SE05x_ECSignatureAlgo_t>(algo),
                                                             digest.data(), digest.size(), der, &derLen))));
    if (fmt == ahsm::SigFormat::Der) {
        if (derLen > sigLen) return Status::BufferTooSmall;
        memcpy(sig, der, derLen);
        sigLen = derLen;
        return Status::Ok;
    }
    KeyType t = typeOf(id);
    if (!ahsm::isWeierstrass(t)) return Status::InvalidState;
    const size_t n = ahsm::keySizeBytes(t);
    if (sigLen < 2 * n) return Status::BufferTooSmall;
    AHSM_TRY(ahsm::ecdsaDerToRaw(ByteView(der, derLen), n, sig));
    sigLen = 2 * n;
    return Status::Ok;
}

Status Se05xSecureElement::ed25519Sign(ObjectId id, ByteView message, uint8_t sig[64]) {
    if (message.size() > ext::maxOneShotInput()) return Status::InvalidArgument;
    AHSM_TRY(ensureOpen());
    size_t len = 64;
    AHSM_TRY(check(ext::edDsaSign(session(), id, message.data(), message.size(), sig, &len)));
    if (len != 64) return Status::CryptoError;
    reverse(sig, 32);       // R
    reverse(sig + 32, 32);  // S
    return Status::Ok;
}

Status Se05xSecureElement::rsaPrivate(ObjectId id, ByteView in, uint8_t* out, size_t& outLen) {
    const size_t k = in.size();
    if (k != 128 && k != 256 && k != 384 && k != 512) return Status::InvalidArgument;
    if (k == 512 && !supports(KeyType::Rsa4096)) return Status::NotSupported;
    if (outLen < k) return Status::BufferTooSmall;
    AHSM_TRY(ensureOpen());
    size_t len = sizeof(g_rsp);
    ahsm::Wipe wipe(g_rsp, sizeof(g_rsp));
    AHSM_TRY(check(ext::rsaDecrypt(session(), id, ext::kRsaAlgoNoPad, in.data(), k, g_rsp, &len)));
    if (len > k) return Status::CryptoError;
    // Left-pad to the modulus length in case the SE strips leading zeros.
    memset(out, 0, k - len);
    memcpy(out + (k - len), g_rsp, len);
    outLen = k;
    return Status::Ok;
}

Status Se05xSecureElement::ecdh(ObjectId id, ByteView peerPublic, uint8_t* secret, size_t& len) {
    AHSM_TRY(ensureOpen());
    KeyType t = typeOf(id);
    uint8_t peer[ahsm::kMaxEcPointBytes];
    size_t n = ahsm::keySizeBytes(t);
    if (t == KeyType::X25519) {
        if (peerPublic.size() != 32) return Status::InvalidArgument;
        memcpy(peer, peerPublic.data(), 32);
        reverse(peer, 32);  // RFC 7748 -> SE order (NXP sss_se05x_derive_key_dh)
    } else if (ahsm::isWeierstrass(t)) {
        if (peerPublic.size() != 1 + 2 * n || peerPublic[0] != 0x04) return Status::InvalidArgument;
        memcpy(peer, peerPublic.data(), peerPublic.size());
    } else {
        return t == KeyType::None ? Status::NotFound : Status::InvalidState;
    }
    if (len < n) return Status::BufferTooSmall;
    size_t got = len;
    Status s = check(static_cast<uint16_t>(
        Se05x_API_ECDHGenerateSharedSecret(session(), id, peer, peerPublic.size(), secret, &got)));
    if (s != Status::Ok) return s;
    if (got != n) {
        ahsm::secureZero(secret, got);
        return Status::CryptoError;
    }
    if (t == KeyType::X25519) reverse(secret, 32);
    len = got;
    return Status::Ok;
}

Status Se05xSecureElement::hmacSha256(ObjectId id, ByteView data, uint8_t mac[32]) {
    if (data.size() > ext::maxOneShotInput()) return Status::InvalidArgument;
    AHSM_TRY(ensureOpen());
    size_t len = 32;
    AHSM_TRY(check(static_cast<uint16_t>(
        Se05x_API_MACOneShot_G(session(), id, kSE05x_MACAlgo_HMAC_SHA256, data.data(), data.size(), mac, &len))));
    return len == 32 ? Status::Ok : Status::CryptoError;
}

Status Se05xSecureElement::counterIncrement(ObjectId id, uint32_t& value) {
    if (!inFirmwareRange(id)) return Status::InvalidArgument;
    AHSM_TRY(ensureOpen());
    if (!exists(id)) {
        if (!open_) return Status::IoError;
        AHSM_TRY(check(ext::createCounter(session(), id, 4)));  // created at zero
    } else {
        SE05x_SecureObjectType_t type = kSE05x_SecObjTyp_NA;
        uint8_t transient = 0;
        AHSM_TRY(check(static_cast<uint16_t>(
            Se05x_API_ReadType(session(), id, &type, &transient, kSE05x_AttestationType_None))));
        if (static_cast<uint8_t>(type) != kTypeCounter) return Status::InvalidState;
    }
    AHSM_TRY(check(ext::incCounter(session(), id)));
    // ReadObject on a counter returns its value (NXP se05x_APDU_apis.h,
    // Se05x_API_ReadObject). Byte order: big-endian assumed like every SE05x
    // integer TLV -- UNVERIFIED, checked by the bring-up test.
    uint8_t buf[8];
    size_t len = sizeof(buf);
    AHSM_TRY(check(static_cast<uint16_t>(Se05x_API_ReadObject(session(), id, 0, 0, buf, &len))));
    if (len != 4) return Status::CryptoError;
    value = ahsm::loadBe32(buf);
    return Status::Ok;
}

Status Se05xSecureElement::wipeAll() {
    AHSM_TRY(ensureOpen());
    cacheClear();
    for (int pass = 0; pass < kMaxWipePasses; ++pass) {
        // 1) Collect the firmware ids (do not delete while paging).
        size_t found = 0;
        uint16_t offset = 0;
        uint8_t more = kSE05x_MoreIndicator_MORE;
        for (int page = 0; page < kMaxIdPages && more == kSE05x_MoreIndicator_MORE; ++page) {
            size_t listLen = sizeof(g_idList);
            more = kSE05x_MoreIndicator_NA;
            // Filter 0xFF = all types, as NXP Se05x_API_DeleteAll_Iterative.
            AHSM_TRY(check(static_cast<uint16_t>(
                Se05x_API_ReadIDList(session(), offset, 0xFF, &more, g_idList, &listLen))));
            const size_t count = listLen / 4;
            for (size_t i = 0; i < count; ++i) {
                ObjectId oid = ahsm::loadBe32(&g_idList[4 * i]);
                if (inFirmwareRange(oid) && found < sizeof(g_wipeIds) / sizeof(g_wipeIds[0])) {
                    g_wipeIds[found++] = oid;
                }
            }
            // UNVERIFIED: unit of the ReadIDList offset (entries assumed). A
            // wrong guess only re-reads ids; the pass loop catches leftovers.
            offset = static_cast<uint16_t>(offset + count);
            if (count == 0) break;
        }
        if (found == 0) return Status::Ok;
        // 2) Delete them.
        for (size_t i = 0; i < found; ++i) {
            uint16_t sw = static_cast<uint16_t>(Se05x_API_DeleteSecureObject(session(), g_wipeIds[i]));
            Status s = check(sw);
            if (s == Status::IoError) return s;  // other errors: object already gone, retry in next pass
        }
    }
    return Status::InvalidState;  // objects survived kMaxWipePasses passes
}

void Se05xSecureElement::cachePut(ObjectId id, KeyType t) {
    cacheDrop(id);
    cache_[cacheNext_].id = id;
    cache_[cacheNext_].type = t;
    cacheNext_ = (cacheNext_ + 1) % kCacheSize;
}

void Se05xSecureElement::cacheDrop(ObjectId id) {
    for (size_t i = 0; i < kCacheSize; ++i) {
        if (cache_[i].id == id) cache_[i].type = KeyType::None;
    }
}

void Se05xSecureElement::cacheClear() {
    for (size_t i = 0; i < kCacheSize; ++i) {
        cache_[i].id = 0;
        cache_[i].type = KeyType::None;
    }
    cacheNext_ = 0;
}

}  // namespace portenta

#endif  // ARDUINO_PORTENTA_H7_M7
