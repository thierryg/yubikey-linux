// SPDX-License-Identifier: MIT
#include "client_pin.h"

#include "../crypto/cipher.h"
#include "../crypto/hash.h"
#include "../crypto/hmac.h"
#include "cose.h"
#include "request.h"

namespace ahsm {
namespace fido {

// ---- Protocol primitives -----------------------------------------------------

namespace pinuv {

Status kdf(uint8_t protocol, ByteView z, uint8_t out[64]) {
    if (z.size() != 32) return Status::InvalidArgument;
    if (protocol == 1) {
        Sha256::hash(z, out);
        return Status::Ok;
    }
    if (protocol != 2) return Status::InvalidArgument;
    uint8_t salt[32] = {0};
    AHSM_TRY(hkdfSha256(ByteView(salt, 32), z, ByteView::fromString("CTAP2 HMAC key"), out, 32));
    return hkdfSha256(ByteView(salt, 32), z, ByteView::fromString("CTAP2 AES key"), out + 32, 32);
}

Status encrypt(uint8_t protocol, ByteView shared, const uint8_t* iv, const uint8_t* in, size_t n, uint8_t* out) {
    if (n % 16 != 0 || shared.size() < sharedSize(protocol)) return Status::InvalidArgument;
    if (protocol == 1) {
        uint8_t zero[16] = {0};
        return cbc(CipherAlg::Aes256, shared.sub(0, 32), true, zero, in, out, n);
    }
    memcpy(out, iv, 16);
    return cbc(CipherAlg::Aes256, shared.sub(32, 32), true, iv, in, out + 16, n);
}

Status decrypt(uint8_t protocol, ByteView shared, ByteView ct, uint8_t* out, size_t& outLen) {
    if (shared.size() < sharedSize(protocol)) return Status::InvalidArgument;
    if (protocol == 1) {
        if (ct.size() % 16 != 0) return Status::InvalidArgument;
        uint8_t zero[16] = {0};
        outLen = ct.size();
        return cbc(CipherAlg::Aes256, shared.sub(0, 32), false, zero, ct.data(), out, ct.size());
    }
    if (ct.size() < 16 || ct.size() % 16 != 0) return Status::InvalidArgument;
    outLen = ct.size() - 16;
    return cbc(CipherAlg::Aes256, shared.sub(32, 32), false, ct.data(), ct.data() + 16, out, outLen);
}

void authenticate(uint8_t protocol, ByteView key, ByteView message, uint8_t out[32]) {
    (void)protocol;  // Both protocols compute the full HMAC; protocol 1 truncates.
    hmacSha256(key.sub(0, 32), message, out);
}

bool verify(uint8_t protocol, ByteView key, ByteView message, ByteView param) {
    if (param.size() != authSize(protocol)) return false;
    uint8_t mac[32];
    authenticate(protocol, key, message, mac);
    bool ok = ctEqual(mac, param.data(), param.size());
    secureZero(mac, sizeof mac);
    return ok;
}

}  // namespace pinuv

// ---- ClientPin -------------------------------------------------------------------

namespace {

enum Sub : int64_t {
    kGetRetries = 1,
    kGetKeyAgreement = 2,
    kSetPin = 3,
    kChangePin = 4,
    kGetPinToken = 5,
    kGetTokenUsingUv = 6,
    kGetUvRetries = 7,
    kGetTokenUsingPin = 9,
};

enum Key : size_t {
    kProtocol = 1,
    kSubCommand = 2,
    kKeyAgreement = 3,
    kPinUvAuthParam = 4,
    kNewPinEnc = 5,
    kPinHashEnc = 6,
    kPermissions = 9,
    kRpId = 10,
};

const uint8_t kSupportedPermissions =
    perm::kMakeCredential | perm::kGetAssertion | perm::kCredentialManagement | perm::kLargeBlobWrite |
    perm::kAuthenticatorConfig;

}  // namespace

ClientPin::ClientPin(ISecureElement& se, SealedStorage& storage, IClock& clock, PinPolicy& policy)
    : se_(se),
      clock_(clock),
      policy_(policy),
      pin_(storage, se, "fido", kPinMaxRetries),
      failures_(0),
      token_(),
      tokenValid_(false),
      tokenPermissions_(0),
      tokenHasRp_(false),
      tokenRpIdHash_(),
      tokenIssuedMs_(0) {}

Status ClientPin::begin() {
    failures_ = 0;
    resetToken();
    Status s = pin_.load();
    if (s != Status::Ok && s != Status::NotFound) return s;
    return regenerateKeyAgreement();
}

Status ClientPin::regenerateKeyAgreement() { return se_.generate(oid::kFidoKeyAgreement, KeyType::EcP256); }

void ClientPin::resetToken() {
    secureZero(token_, sizeof token_);
    tokenValid_ = false;
    tokenPermissions_ = 0;
    tokenHasRp_ = false;
    secureZero(tokenRpIdHash_, sizeof tokenRpIdHash_);
}

Status ClientPin::reset() {
    resetToken();
    failures_ = 0;
    Status s = pin_.erase();
    if (s != Status::Ok && s != Status::NotFound) return s;
    pin_.load();
    return regenerateKeyAgreement();
}

bool ClientPin::tokenInUse() {
    if (!tokenValid_) return false;
    if (static_cast<uint32_t>(clock_.millis() - tokenIssuedMs_) >= kPinTokenLifetimeMs) {
        resetToken();
        return false;
    }
    return true;
}

uint8_t ClientPin::verifyToken(const CborItem* protocol, const CborItem& param, ByteView message,
                               uint8_t permission, ByteView rpIdHash, bool bindRp) {
    if (protocol == nullptr) return err::kMissingParameter;
    int64_t p = 0;
    if (!protocol->toInt(p)) return err::kCborUnexpectedType;
    if (!pinuv::supported(p)) return err::kInvalidParameter;
    if (param.type != CborType::Bytes) return err::kCborUnexpectedType;
    if (!tokenInUse()) return err::kPinAuthInvalid;
    uint8_t proto = static_cast<uint8_t>(p);
    if (!pinuv::verify(proto, ByteView(token_, 32), message, param.data)) return err::kPinAuthInvalid;
    if ((tokenPermissions_ & permission) != permission) return err::kPinAuthInvalid;
    if (!rpIdHash.empty()) {
        if (tokenHasRp_) {
            if (!ctEqual(ByteView(tokenRpIdHash_, 32), rpIdHash)) return err::kPinAuthInvalid;
        } else if (bindRp) {
            memcpy(tokenRpIdHash_, rpIdHash.data(), 32);
            tokenHasRp_ = true;
        }
    }
    return err::kOk;
}

uint8_t ClientPin::sharedSecret(uint8_t protocol, const CborItem& coseKey, uint8_t out[64]) {
    uint8_t point[65];
    if (parseCoseP256(coseKey, point) != Status::Ok) return err::kInvalidParameter;
    uint8_t z[32];
    Wipe wipe(z, sizeof z);
    size_t zLen = sizeof z;
    Status s = se_.ecdh(oid::kFidoKeyAgreement, ByteView(point, sizeof point), z, zLen);
    if (s == Status::InvalidArgument || s == Status::CryptoError) return err::kInvalidParameter;
    if (s != Status::Ok || zLen != 32) return err::kOther;
    return pinuv::kdf(protocol, ByteView(z, 32), out) == Status::Ok ? err::kOk : err::kOther;
}

uint8_t ClientPin::handle(const CborItem& params, CborWriter& w) {
    RequestMap<10> req;
    uint8_t e = req.parse(params);
    if (e != err::kOk) return e;
    if (!req.has(kSubCommand)) return err::kMissingParameter;
    int64_t sub = 0;
    if (!req.get(kSubCommand).toInt(sub)) return err::kCborUnexpectedType;

    if (sub == kGetRetries) return getRetries(w);

    // Every other subcommand needs a protocol.
    if (sub == kGetTokenUsingUv || sub == kGetUvRetries) return err::kInvalidSubcommand;
    if (sub != kGetKeyAgreement && sub != kSetPin && sub != kChangePin && sub != kGetPinToken &&
        sub != kGetTokenUsingPin) {
        return err::kInvalidSubcommand;
    }
    if (!req.has(kProtocol)) return err::kMissingParameter;
    int64_t protocol = 0;
    if (!req.get(kProtocol).toInt(protocol)) return err::kCborUnexpectedType;
    if (!pinuv::supported(protocol)) return err::kInvalidParameter;
    uint8_t p = static_cast<uint8_t>(protocol);

    switch (sub) {
        case kGetKeyAgreement:
            return getKeyAgreement(w);
        case kSetPin:
            return setPin(p, params);
        case kChangePin:
            return changePin(p, params);
        case kGetPinToken:
            return getToken(p, params, false, w);
        default:
            return getToken(p, params, true, w);
    }
}

uint8_t ClientPin::getRetries(CborWriter& w) {
    w.map(2);
    w.uint(3);
    w.uint(pin_.isSet() ? pin_.retries() : kPinMaxRetries);
    w.uint(4);
    w.boolean(failures_ >= kPinMaxConsecutiveFailures);
    return err::kOk;
}

uint8_t ClientPin::getKeyAgreement(CborWriter& w) {
    PublicKey pub;
    if (se_.publicKey(oid::kFidoKeyAgreement, pub) != Status::Ok) return err::kOther;
    w.map(1);
    w.uint(1);
    if (writeCoseKey(w, pub, cose::kEcdhEsHkdf256) != Status::Ok) return err::kOther;
    return err::kOk;
}

uint8_t ClientPin::decodeNewPin(uint8_t protocol, ByteView shared, const CborItem& newPinEnc, uint8_t hash[16],
                                uint8_t& codePoints) {
    if (newPinEnc.type != CborType::Bytes) return err::kCborUnexpectedType;
    if (newPinEnc.data.size() != pinuv::encryptedSize(protocol, 64)) return err::kInvalidParameter;
    uint8_t padded[64];
    Wipe wipe(padded, sizeof padded);
    size_t n = 0;
    if (pinuv::decrypt(protocol, shared, newPinEnc.data, padded, n) != Status::Ok || n != 64) {
        return err::kInvalidParameter;
    }
    size_t len = 0;
    while (len < 64 && padded[len] != 0) ++len;
    if (len == 64) return err::kPinPolicyViolation;  // At most 63 bytes.
    ByteView pin(padded, len);
    if (!utf8Valid(pin)) return err::kPinPolicyViolation;
    size_t cp = utf8CodePoints(pin);
    if (cp < policy_.minPinLength) return err::kPinPolicyViolation;
    uint8_t digest[32];
    Sha256::hash(pin, digest);
    memcpy(hash, digest, 16);
    secureZero(digest, sizeof digest);
    codePoints = static_cast<uint8_t>(cp);
    return err::kOk;
}

uint8_t ClientPin::setPin(uint8_t protocol, const CborItem& params) {
    RequestMap<10> req;
    req.parse(params);
    if (!req.has(kKeyAgreement) || !req.has(kPinUvAuthParam) || !req.has(kNewPinEnc)) return err::kMissingParameter;
    if (pin_.isSet()) return err::kNotAllowed;
    uint8_t shared[64];
    Wipe wipe(shared, sizeof shared);
    uint8_t e = sharedSecret(protocol, req.get(kKeyAgreement), shared);
    if (e != err::kOk) return e;
    ByteView sh(shared, pinuv::sharedSize(protocol));
    const CborItem& enc = req.get(kNewPinEnc);
    const CborItem& auth = req.get(kPinUvAuthParam);
    if (enc.type != CborType::Bytes || auth.type != CborType::Bytes) return err::kCborUnexpectedType;
    if (!pinuv::verify(protocol, sh, enc.data, auth.data)) return err::kPinAuthInvalid;
    uint8_t hash[16];
    Wipe wipeHash(hash, sizeof hash);
    uint8_t cp = 0;
    e = decodeNewPin(protocol, sh, enc, hash, cp);
    if (e != err::kOk) return e;
    if (pin_.set(ByteView(hash, 16), cp) != Status::Ok) return err::kOther;
    policy_.forcePinChange = false;
    return err::kOk;
}

uint8_t ClientPin::checkPinHash(uint8_t protocol, ByteView shared, const CborItem& pinHashEnc) {
    if (pinHashEnc.type != CborType::Bytes) return err::kCborUnexpectedType;
    if (pinHashEnc.data.size() != pinuv::encryptedSize(protocol, 16)) return err::kInvalidParameter;
    if (pin_.blocked()) return err::kPinBlocked;
    if (failures_ >= kPinMaxConsecutiveFailures) return err::kPinAuthBlocked;
    uint8_t hash[16];
    Wipe wipe(hash, sizeof hash);
    size_t n = 0;
    if (pinuv::decrypt(protocol, shared, pinHashEnc.data, hash, n) != Status::Ok || n != 16) {
        return err::kInvalidParameter;
    }
    Status s = pin_.verify(ByteView(hash, 16));
    if (s == Status::Ok) {
        failures_ = 0;
        return err::kOk;
    }
    if (s == Status::Blocked) return err::kPinBlocked;
    if (s != Status::AuthFailed) return err::kOther;
    regenerateKeyAgreement();
    ++failures_;
    if (pin_.retries() == 0) return err::kPinBlocked;
    if (failures_ >= kPinMaxConsecutiveFailures) return err::kPinAuthBlocked;
    return err::kPinInvalid;
}

uint8_t ClientPin::changePin(uint8_t protocol, const CborItem& params) {
    RequestMap<10> req;
    req.parse(params);
    if (!req.has(kKeyAgreement) || !req.has(kPinUvAuthParam) || !req.has(kNewPinEnc) || !req.has(kPinHashEnc)) {
        return err::kMissingParameter;
    }
    if (!pin_.isSet()) return err::kPinNotSet;
    if (pin_.blocked()) return err::kPinBlocked;
    if (failures_ >= kPinMaxConsecutiveFailures) return err::kPinAuthBlocked;
    uint8_t shared[64];
    Wipe wipe(shared, sizeof shared);
    uint8_t e = sharedSecret(protocol, req.get(kKeyAgreement), shared);
    if (e != err::kOk) return e;
    ByteView sh(shared, pinuv::sharedSize(protocol));
    const CborItem& enc = req.get(kNewPinEnc);
    const CborItem& hashEnc = req.get(kPinHashEnc);
    const CborItem& auth = req.get(kPinUvAuthParam);
    if (enc.type != CborType::Bytes || hashEnc.type != CborType::Bytes || auth.type != CborType::Bytes) {
        return err::kCborUnexpectedType;
    }
    // authenticate(shared, newPinEnc || pinHashEnc)
    uint8_t msg[80 + 32];
    if (enc.data.size() + hashEnc.data.size() > sizeof msg) return err::kInvalidParameter;
    memcpy(msg, enc.data.data(), enc.data.size());
    memcpy(msg + enc.data.size(), hashEnc.data.data(), hashEnc.data.size());
    if (!pinuv::verify(protocol, sh, ByteView(msg, enc.data.size() + hashEnc.data.size()), auth.data)) {
        return err::kPinAuthInvalid;
    }
    e = checkPinHash(protocol, sh, hashEnc);
    if (e != err::kOk) return e;
    uint8_t hash[16];
    Wipe wipeHash(hash, sizeof hash);
    uint8_t cp = 0;
    e = decodeNewPin(protocol, sh, enc, hash, cp);
    if (e != err::kOk) return e;
    if (pin_.set(ByteView(hash, 16), cp) != Status::Ok) return err::kOther;
    policy_.forcePinChange = false;
    resetToken();
    return err::kOk;
}

uint8_t ClientPin::getToken(uint8_t protocol, const CborItem& params, bool withPermissions, CborWriter& w) {
    RequestMap<10> req;
    req.parse(params);
    if (!req.has(kKeyAgreement) || !req.has(kPinHashEnc)) return err::kMissingParameter;
    uint8_t permissions = perm::kMakeCredential | perm::kGetAssertion;
    ByteView rpId;
    if (withPermissions) {
        if (!req.has(kPermissions)) return err::kMissingParameter;
        int64_t pv = 0;
        if (!req.get(kPermissions).toInt(pv)) return err::kCborUnexpectedType;
        if (pv <= 0 || pv > 0xFF) return err::kInvalidParameter;
        if ((pv & ~static_cast<int64_t>(kSupportedPermissions)) != 0) return err::kUnauthorizedPermission;
        permissions = static_cast<uint8_t>(pv);
        if (req.has(kRpId)) {
            if (req.get(kRpId).type != CborType::Text) return err::kCborUnexpectedType;
            rpId = req.get(kRpId).data;
        }
    } else if (req.has(kPermissions) || req.has(kRpId)) {
        return err::kInvalidParameter;
    }
    if (!pin_.isSet()) return err::kPinNotSet;
    if (pin_.blocked()) return err::kPinBlocked;
    if (failures_ >= kPinMaxConsecutiveFailures) return err::kPinAuthBlocked;
    uint8_t shared[64];
    Wipe wipe(shared, sizeof shared);
    uint8_t e = sharedSecret(protocol, req.get(kKeyAgreement), shared);
    if (e != err::kOk) return e;
    ByteView sh(shared, pinuv::sharedSize(protocol));
    e = checkPinHash(protocol, sh, req.get(kPinHashEnc));
    if (e != err::kOk) return e;
    if (policy_.forcePinChange) return err::kPinPolicyViolation;

    // New token for every issuance (resetPinUvAuthToken + beginUsingPinUvAuthToken).
    resetToken();
    if (se_.random(token_, sizeof token_) != Status::Ok) return err::kOther;
    tokenValid_ = true;
    tokenPermissions_ = permissions;
    tokenIssuedMs_ = clock_.millis();
    if (!rpId.empty()) {
        Sha256::hash(rpId, tokenRpIdHash_);
        tokenHasRp_ = true;
    }
    uint8_t iv[16] = {0};
    if (protocol == 2 && randomIv(iv) != Status::Ok) return err::kOther;
    uint8_t enc[48];
    Wipe wipeEnc(enc, sizeof enc);
    if (pinuv::encrypt(protocol, sh, iv, token_, sizeof token_, enc) != Status::Ok) return err::kOther;
    w.map(1);
    w.uint(2);
    w.bytes(ByteView(enc, pinuv::encryptedSize(protocol, sizeof token_)));
    return err::kOk;
}

}  // namespace fido
}  // namespace ahsm
