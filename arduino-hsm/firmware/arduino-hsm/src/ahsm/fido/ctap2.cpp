// SPDX-License-Identifier: MIT
#include "ctap2.h"

#include "../crypto/hash.h"
#include "cose.h"
#include "ctap2_util.h"
#include "request.h"

namespace ahsm {
namespace fido {

namespace {

const char kConfigKey[] = "fido/cfg";
const char kLargeBlobKey[] = "fido/lb";
const uint8_t kConfigVersion = 1;

/** makeCredential parameter keys. */
enum McKey : size_t {
    kMcClientDataHash = 1,
    kMcRp = 2,
    kMcUser = 3,
    kMcPubKeyCredParams = 4,
    kMcExcludeList = 5,
    kMcExtensions = 6,
    kMcOptions = 7,
    kMcPinUvAuthParam = 8,
    kMcPinUvAuthProtocol = 9,
    kMcEnterpriseAttestation = 10,
};

/** authenticatorConfig parameter keys and subcommands. */
enum CfgKey : size_t { kCfgSubCommand = 1, kCfgParams = 2, kCfgProtocol = 3, kCfgPinUvAuthParam = 4 };
enum CfgSub : int64_t { kCfgEnableEp = 1, kCfgToggleAlwaysUv = 2, kCfgSetMinPinLength = 3, kCfgVendor = 0xFF };

}  // namespace

Ctap2::Ctap2(ISecureElement& se, SealedStorage& storage, TouchGate& touch, IClock& clock,
             const DeviceIdentity& identity)
    : se_(se),
      storage_(storage),
      touch_(touch),
      clock_(clock),
      identity_(identity),
      config_(),
      creds_(se, storage),
      pin_(se, storage, clock, config_.policy),
      powerUpMs_(0),
      assertion_(),
      credMgmt_(),
      lbWrite_(),
      authData_(),
      lbBuffer_(),
      record_() {}

Status Ctap2::begin() {
    powerUpMs_ = clock_.millis();
    AHSM_TRY(loadConfig());
    AHSM_TRY(creds_.begin());
    AHSM_TRY(pin_.begin());
    clearAssertion();
    credMgmt_ = CredMgmtState();
    lbWrite_.active = false;
    return Status::Ok;
}

// ---- Persistent configuration ---------------------------------------------------

Status Ctap2::loadConfig() {
    config_ = AuthenticatorConfig();
    uint8_t buf[5 + kMaxMinPinLengthRpIds * 32];
    size_t len = 0;
    Status s = storage_.get(kConfigKey, buf, sizeof buf, len);
    if (s == Status::NotFound) return Status::Ok;
    AHSM_TRY(s);
    ByteReader r(ByteView(buf, len));
    if (r.u8() != kConfigVersion) return Status::Corrupted;
    config_.alwaysUv = r.u8() != 0;
    config_.policy.minPinLength = r.u8();
    config_.policy.forcePinChange = r.u8() != 0;
    config_.rpIdCount = r.u8();
    if (!r.ok() || config_.rpIdCount > kMaxMinPinLengthRpIds) return Status::Corrupted;
    for (uint8_t i = 0; i < config_.rpIdCount; ++i) r.copy(config_.rpIdHashes[i], 32);
    if (!r.ok() || config_.policy.minPinLength < kDefaultMinPinLength || config_.policy.minPinLength > 63) {
        return Status::Corrupted;
    }
    return Status::Ok;
}

Status Ctap2::saveConfig() {
    uint8_t buf[5 + kMaxMinPinLengthRpIds * 32];
    ByteWriter w(buf, sizeof buf);
    w.u8(kConfigVersion);
    w.u8(config_.alwaysUv ? 1 : 0);
    w.u8(config_.policy.minPinLength);
    w.u8(config_.policy.forcePinChange ? 1 : 0);
    w.u8(config_.rpIdCount);
    for (uint8_t i = 0; i < config_.rpIdCount; ++i) w.bytes(config_.rpIdHashes[i], 32);
    AHSM_TRY(w.status());
    return storage_.put(kConfigKey, w.view());
}

// ---- Dispatch ----------------------------------------------------------------------

void Ctap2::clearAssertion() {
    secureZero(&assertion_, sizeof assertion_);
    assertion_.active = false;
}

size_t Ctap2::process(ByteView request, uint8_t* out, size_t cap) {
    if (cap == 0) return 0;
    if (request.empty()) {
        out[0] = err::kInvalidLength;
        return 1;
    }
    uint8_t command = request[0];
    if (command != cmd::kGetNextAssertion) clearAssertion();
    if (command != cmd::kCredentialManagement && command != cmd::kCredentialManagementPreview) {
        credMgmt_ = CredMgmtState();
    }
    ByteWriter bw(out + 1, cap - 1);
    CborWriter w(bw);
    uint8_t status = dispatch(command, request.sub(1), w);
    if (status == err::kOk && !bw.ok()) status = err::kOther;  // Response larger than the transport buffer.
    out[0] = status;
    if (status != err::kOk) {
        secureZero(out + 1, bw.size());
        return 1;
    }
    return 1 + bw.size();
}

uint8_t Ctap2::dispatch(uint8_t command, ByteView params, CborWriter& w) {
    switch (command) {
        case cmd::kGetInfo:
            return getInfo(w);
        case cmd::kReset:
            return reset();
        case cmd::kGetNextAssertion:
            return getNextAssertion(w);
        case cmd::kSelection:
            return selection();
        case cmd::kMakeCredential:
        case cmd::kGetAssertion:
        case cmd::kClientPin:
        case cmd::kCredentialManagement:
        case cmd::kCredentialManagementPreview:
        case cmd::kLargeBlobs:
        case cmd::kConfig:
            break;
        default:
            return err::kInvalidCommand;
    }
    if (params.empty()) return err::kMissingParameter;
    CborItem map;
    uint8_t e = decodeRequest(params, map);
    if (e != err::kOk) return e;
    if (map.type != CborType::Map) return err::kCborUnexpectedType;
    switch (command) {
        case cmd::kMakeCredential:
            return makeCredential(map, w);
        case cmd::kGetAssertion:
            return getAssertion(map, w);
        case cmd::kClientPin:
            return pin_.handle(map, w);
        case cmd::kLargeBlobs:
            return largeBlobs(map, w);
        case cmd::kConfig:
            return config(map);
        default:
            return credentialManagement(map, w);
    }
}

uint8_t Ctap2::requireUp() {
    Status s = touch_.require();
    if (s == Status::Ok) return err::kOk;
    if (s == Status::Cancelled) return err::kKeepaliveCancel;
    return err::kUserActionTimeout;
}

uint8_t Ctap2::zeroLengthPinUvAuthParam() {
    uint8_t e = requireUp();
    if (e != err::kOk) return e;
    return pin_.pinSet() ? err::kPinInvalid : err::kPinNotSet;
}

// ---- authenticatorGetInfo ------------------------------------------------------------

uint8_t Ctap2::getInfo(CborWriter& w) {
    const bool u2f = !config_.alwaysUv;
    w.map(17);

    w.uint(0x01);  // versions
    w.array(u2f ? 3 : 2);
    if (u2f) w.text("U2F_V2");
    w.text("FIDO_2_0");
    w.text("FIDO_2_1");

    w.uint(0x02);  // extensions
    w.array(5);
    w.text("credBlob");
    w.text("credProtect");
    w.text("hmac-secret");
    w.text("largeBlobKey");
    w.text("minPinLength");

    w.uint(0x03);  // aaguid
    w.bytes(ByteView(kAaguid, 16));

    w.uint(0x04);  // options, canonical order (length, then bytes)
    w.map(12);
    w.text("rk");
    w.boolean(true);
    w.text("up");
    w.boolean(true);
    w.text("plat");
    w.boolean(false);
    w.text("alwaysUv");
    w.boolean(config_.alwaysUv);
    w.text("credMgmt");
    w.boolean(true);
    w.text("authnrCfg");
    w.boolean(true);
    w.text("clientPin");
    w.boolean(pin_.pinSet());
    w.text("largeBlobs");
    w.boolean(true);
    w.text("pinUvAuthToken");
    w.boolean(true);
    w.text("setMinPINLength");
    w.boolean(true);
    w.text("makeCredUvNotRqd");
    w.boolean(true);
    w.text("credentialMgmtPreview");
    w.boolean(true);

    w.uint(0x05);  // maxMsgSize
    w.uint(kMaxMessageSize);
    w.uint(0x06);  // pinUvAuthProtocols, preferred first
    w.array(2);
    w.uint(2);
    w.uint(1);
    w.uint(0x07);
    w.uint(kMaxCredentialCountInList);
    w.uint(0x08);
    w.uint(kMaxCredentialIdLength);
    w.uint(0x09);  // transports
    w.array(1);
    w.text("usb");
    w.uint(0x0A);  // algorithms
    w.array(2);
    w.map(2);
    w.text("alg");
    w.integer(cose::kEs256);
    w.text("type");
    w.text("public-key");
    w.map(2);
    w.text("alg");
    w.integer(cose::kEdDsa);
    w.text("type");
    w.text("public-key");
    w.uint(0x0B);  // maxSerializedLargeBlobArray
    w.uint(kMaxLargeBlobArray);
    w.uint(0x0C);  // forcePINChange
    w.boolean(config_.policy.forcePinChange);
    w.uint(0x0D);  // minPINLength
    w.uint(config_.policy.minPinLength);
    w.uint(0x0E);  // firmwareVersion
    w.uint((static_cast<uint32_t>(identity_.version[0]) << 16) | (static_cast<uint32_t>(identity_.version[1]) << 8) |
           identity_.version[2]);
    w.uint(0x0F);  // maxCredBlobLength
    w.uint(kMaxCredBlobLength);
    w.uint(0x10);  // maxRPIDsForSetMinPINLength
    w.uint(kMaxMinPinLengthRpIds);
    w.uint(0x14);  // remainingDiscoverableCredentials
    w.uint(static_cast<uint64_t>(kMaxResidentCredentials - creds_.residentCount()));
    return err::kOk;
}

// ---- authenticatorMakeCredential ---------------------------------------------------------

uint8_t Ctap2::makeCredential(const CborItem& params, CborWriter& w) {
    RequestMap<10> req;
    uint8_t e = req.parse(params);
    if (e != err::kOk) return e;

    if (req.has(kMcPinUvAuthParam) && req.get(kMcPinUvAuthParam).type == CborType::Bytes &&
        req.get(kMcPinUvAuthParam).data.empty()) {
        return zeroLengthPinUvAuthParam();
    }
    if (!req.has(kMcClientDataHash) || !req.has(kMcRp) || !req.has(kMcUser) || !req.has(kMcPubKeyCredParams)) {
        return err::kMissingParameter;
    }

    // clientDataHash
    ByteView cdh;
    e = getBytes(req.get(kMcClientDataHash), cdh);
    if (e != err::kOk) return e;
    if (cdh.size() != 32) return err::kInvalidParameter;

    // rp
    const CborItem& rp = req.get(kMcRp);
    if (rp.type != CborType::Map) return err::kCborUnexpectedType;
    CborItem rpIdItem;
    if (cborMapGet(rp, "id", rpIdItem) != Status::Ok) return err::kMissingParameter;
    if (rpIdItem.type != CborType::Text) return err::kCborUnexpectedType;
    ByteView rpId = rpIdItem.data;
    uint8_t rpIdHash[32];
    Sha256::hash(rpId, rpIdHash);

    // user
    const CborItem& user = req.get(kMcUser);
    if (user.type != CborType::Map) return err::kCborUnexpectedType;
    CborItem userIdItem, nameItem, displayItem;
    if (cborMapGet(user, "id", userIdItem) != Status::Ok) return err::kMissingParameter;
    if (userIdItem.type != CborType::Bytes) return err::kCborUnexpectedType;
    if (userIdItem.data.size() > kMaxUserIdLength) return err::kInvalidLength;
    ByteView userName, displayName;
    if (cborMapGet(user, "name", nameItem) == Status::Ok) {
        if (nameItem.type != CborType::Text) return err::kCborUnexpectedType;
        userName = truncateUtf8(nameItem.data, kMaxUserNameLength);
    }
    if (cborMapGet(user, "displayName", displayItem) == Status::Ok) {
        if (displayItem.type != CborType::Text) return err::kCborUnexpectedType;
        displayName = truncateUtf8(displayItem.data, kMaxUserNameLength);
    }

    // pubKeyCredParams: first supported algorithm in the platform's order.
    const CborItem& algs = req.get(kMcPubKeyCredParams);
    if (algs.type != CborType::Array) return err::kCborUnexpectedType;
    bool found = false;
    CredAlg alg = CredAlg::Es256;
    {
        CborIterator it(algs);
        CborItem p;
        while (it.next(p)) {
            if (p.type != CborType::Map) return err::kCborUnexpectedType;
            CborItem type, a;
            if (cborMapGet(p, "type", type) != Status::Ok || cborMapGet(p, "alg", a) != Status::Ok) {
                return err::kMissingParameter;
            }
            int64_t av = 0;
            if (type.type != CborType::Text || !a.toInt(av)) return err::kCborUnexpectedType;
            if (found || !type.textEquals("public-key")) continue;
            if (av == cose::kEs256) {
                alg = CredAlg::Es256;
                found = true;
            } else if (av == cose::kEdDsa && se_.supports(KeyType::Ed25519)) {
                alg = CredAlg::EdDsa;
                found = true;
            }
        }
    }
    if (!found) return err::kUnsupportedAlgorithm;

    // options
    bool rk = false;
    bool uvOption = false;
    if (req.has(kMcOptions)) {
        Options o;
        e = parseOptions(req.get(kMcOptions), o);
        if (e != err::kOk) return e;
        rk = o.rk;
        if (o.hasUp && !o.up) return err::kInvalidOption;
        uvOption = o.uv;
    }
    if (req.has(kMcEnterpriseAttestation)) return err::kInvalidParameter;  // Not supported.

    // extensions
    uint8_t credProtect = credprotect::kUvOptional;
    bool hasCredProtect = false, wantHmac = false, wantCredBlob = false, credBlobOk = false, wantLbk = false,
         wantMinPin = false;
    ByteView credBlob;
    if (req.has(kMcExtensions)) {
        const CborItem& ext = req.get(kMcExtensions);
        if (ext.type != CborType::Map) return err::kCborUnexpectedType;
        CborIterator it(ext);
        CborItem k, v;
        while (it.nextPair(k, v)) {
            if (k.textEquals("credProtect")) {
                int64_t cp = 0;
                if (!v.toInt(cp)) return err::kCborUnexpectedType;
                if (cp < 1 || cp > 3) return err::kInvalidParameter;
                credProtect = static_cast<uint8_t>(cp);
                hasCredProtect = true;
            } else if (k.textEquals("hmac-secret")) {
                if (!v.isBool()) return err::kCborUnexpectedType;
                wantHmac = v.boolValue();
            } else if (k.textEquals("credBlob")) {
                if (v.type != CborType::Bytes) return err::kCborUnexpectedType;
                wantCredBlob = true;
                credBlobOk = v.data.size() <= kMaxCredBlobLength;
                if (credBlobOk) credBlob = v.data;
            } else if (k.textEquals("largeBlobKey")) {
                if (!v.isBool()) return err::kCborUnexpectedType;
                if (!v.boolValue()) return err::kInvalidOption;
                wantLbk = true;
            } else if (k.textEquals("minPinLength")) {
                if (!v.isBool()) return err::kCborUnexpectedType;
                wantMinPin = v.boolValue();
            }
        }
    }
    if (wantLbk && !rk) return err::kInvalidOption;

    // User verification through the pinUvAuthToken.
    bool uv = false;
    if (req.has(kMcPinUvAuthParam)) {
        if (!pin_.pinSet()) return err::kPinNotSet;
        e = pin_.verifyToken(req.find(kMcPinUvAuthProtocol), req.get(kMcPinUvAuthParam), cdh,
                             perm::kMakeCredential, ByteView(rpIdHash, 32), true);
        if (e != err::kOk) return e;
        uv = true;
    } else {
        if (uvOption) return err::kInvalidOption;  // No built-in user verification.
        if (config_.alwaysUv) return err::kPuatRequired;
        if (pin_.pinSet() && rk) return err::kPuatRequired;  // makeCredUvNotRqd covers non-rk only.
    }

    // excludeList
    if (req.has(kMcExcludeList)) {
        const CborItem& list = req.get(kMcExcludeList);
        if (list.type != CborType::Array) return err::kCborUnexpectedType;
        CborIterator it(list);
        CborItem d;
        while (it.next(d)) {
            ByteView id;
            bool isPublicKey = false;
            e = parseDescriptor(d, id, isPublicKey);
            if (e != err::kOk) return e;
            if (!isPublicKey) continue;
            CredentialInfo info;
            Status s = creds_.unwrap(id, ByteView(rpIdHash, 32), info);
            if (s == Status::NotFound || s == Status::Corrupted) continue;
            if (s != Status::Ok) return err::kOther;
            if (info.resident()) {
                if (creds_.loadResident(info.slot, record_) != Status::Ok || record_.credId.view() != id) continue;
            }
            if (info.credProtect == credprotect::kUvRequired && !uv) continue;
            e = requireUp();
            if (e == err::kKeepaliveCancel) return e;
            return err::kCredentialExcluded;
        }
    }

    // User presence.
    e = requireUp();
    if (e != err::kOk) return e;

    uint32_t counter = 0;
    if (nextCounter(counter) != Status::Ok) return err::kOther;

    // Create the credential.
    CredentialInfo info;
    uint8_t credId[credid::kMaxSize];
    size_t credIdLen = 0;
    if (rk) {
        uint8_t slot = 0;
        if (!creds_.findResidentByUser(ByteView(rpIdHash, 32), userIdItem.data, slot, record_)) {
            Status s = creds_.freeSlot(slot);
            if (s == Status::NoSpace) return err::kKeyStoreFull;
            if (s != Status::Ok) return err::kOther;
        }
        Status s = creds_.generateResidentKey(slot, alg);
        if (s != Status::Ok) return s == Status::NoSpace ? err::kKeyStoreFull : err::kOther;
        info.alg = alg;
        info.credProtect = credProtect;
        info.flags = credid::kResident;
        info.slot = slot;
        if (se_.random(info.seed, 32) != Status::Ok || creds_.wrap(info, ByteView(rpIdHash, 32), credId, credIdLen) != Status::Ok) {
            creds_.deleteResident(slot);
            return err::kOther;
        }
        ResidentRecord& rec = record_;
        rec.slot = slot;
        rec.alg = alg;
        rec.credProtect = credProtect;
        rec.ext = static_cast<uint8_t>((wantHmac ? ResidentRecord::kExtHmacSecret : 0) |
                                       (wantLbk ? ResidentRecord::kExtLargeBlobKey : 0));
        rec.created = counter;
        memcpy(rec.rpIdHash, rpIdHash, 32);
        rec.rpId.assign(truncateUtf8(rpId, kMaxRpIdLength));
        rec.userId.assign(userIdItem.data);
        rec.userName.assign(userName);
        rec.displayName.assign(displayName);
        rec.credId.assign(ByteView(credId, credIdLen));
        rec.blob.assign(credBlobOk ? credBlob : ByteView());
        memcpy(rec.secret, info.seed, 32);
        s = creds_.storeResident(rec);
        if (s != Status::Ok) {
            creds_.deleteResident(slot);
            return s == Status::NoSpace ? err::kKeyStoreFull : err::kOther;
        }
    } else {
        if (creds_.createNonResident(alg, credProtect, credBlobOk ? credBlob : ByteView(), info) != Status::Ok ||
            creds_.wrap(info, ByteView(rpIdHash, 32), credId, credIdLen) != Status::Ok) {
            return err::kOther;
        }
    }
    PublicKey pub;
    if (creds_.publicKey(info, pub) != Status::Ok) {
        if (rk) creds_.deleteResident(info.slot);
        return err::kOther;
    }

    // Extension outputs (canonical key order).
    bool minPinAllowed = false;
    if (wantMinPin) {
        for (uint8_t i = 0; i < config_.rpIdCount; ++i) {
            if (memcmp(config_.rpIdHashes[i], rpIdHash, 32) == 0) minPinAllowed = true;
        }
    }
    size_t extCount = (wantCredBlob ? 1u : 0u) + (hasCredProtect ? 1u : 0u) + (wantHmac ? 1u : 0u) +
                      (minPinAllowed ? 1u : 0u);

    // authenticatorData
    ByteWriter a(authData_, sizeof authData_ - 32);
    a.bytes(rpIdHash, 32);
    a.u8(static_cast<uint8_t>(flags::kUp | flags::kAt | (uv ? flags::kUv : 0) | (extCount ? flags::kEd : 0)));
    a.u32(counter);
    a.bytes(kAaguid, 16);
    a.u16(static_cast<uint16_t>(credIdLen));
    a.bytes(credId, credIdLen);
    CborWriter ac(a);
    if (writeCoseKey(ac, pub, coseAlgorithm(alg)) != Status::Ok) return err::kOther;
    if (extCount) {
        ac.map(extCount);
        if (wantCredBlob) {
            ac.text("credBlob");
            ac.boolean(credBlobOk);
        }
        if (hasCredProtect) {
            ac.text("credProtect");
            ac.uint(credProtect);
        }
        if (wantHmac) {
            ac.text("hmac-secret");
            ac.boolean(true);
        }
        if (minPinAllowed) {
            ac.text("minPinLength");
            ac.uint(config_.policy.minPinLength);
        }
    }
    if (!a.ok()) return err::kOther;
    size_t authLen = a.size();

    // Packed self attestation: signature over authData || clientDataHash.
    memcpy(authData_ + authLen, cdh.data(), 32);
    uint8_t sig[80];
    size_t sigLen = sizeof sig;
    if (creds_.sign(info, ByteView(authData_, authLen + 32), sig, sigLen) != Status::Ok) {
        if (rk) creds_.deleteResident(info.slot);
        return err::kOther;
    }

    w.map(wantLbk ? 4 : 3);
    w.uint(1);
    w.text("packed");
    w.uint(2);
    w.bytes(ByteView(authData_, authLen));
    w.uint(3);
    w.map(2);
    w.text("alg");
    w.integer(coseAlgorithm(alg));
    w.text("sig");
    w.bytes(ByteView(sig, sigLen));
    if (wantLbk) {
        uint8_t lbk[32];
        CredentialStore::largeBlobKey(info.seed, lbk);
        w.uint(5);
        w.bytes(ByteView(lbk, 32));
        secureZero(lbk, sizeof lbk);
    }
    if (uv) pin_.clearPermissionsExceptLbw();
    return err::kOk;
}

// ---- authenticatorReset / authenticatorSelection ------------------------------------------

uint8_t Ctap2::reset() {
    if (static_cast<uint32_t>(clock_.millis() - powerUpMs_) >= kResetWindowMs) return err::kNotAllowed;
    uint8_t e = requireUp();
    if (e != err::kOk) return e;
    Status s1 = creds_.reset();
    Status s2 = pin_.reset();
    storage_.remove(kConfigKey);
    storage_.raw().remove(kLargeBlobKey);
    config_ = AuthenticatorConfig();
    clearAssertion();
    credMgmt_ = CredMgmtState();
    lbWrite_.active = false;
    return (s1 == Status::Ok && s2 == Status::Ok) ? err::kOk : err::kOther;
}

uint8_t Ctap2::selection() { return requireUp(); }

// ---- authenticatorConfig ------------------------------------------------------------------

uint8_t Ctap2::config(const CborItem& params) {
    RequestMap<4> req;
    uint8_t e = req.parse(params);
    if (e != err::kOk) return e;
    if (!req.has(kCfgSubCommand)) return err::kMissingParameter;
    int64_t sub = 0;
    if (!req.get(kCfgSubCommand).toInt(sub)) return err::kCborUnexpectedType;
    if (sub != kCfgEnableEp && sub != kCfgToggleAlwaysUv && sub != kCfgSetMinPinLength) {
        return err::kInvalidSubcommand;
    }

    // Authorization: required once a PIN is set (or alwaysUv is on).
    if (pin_.pinSet() || config_.alwaysUv) {
        if (!req.has(kCfgPinUvAuthParam)) return err::kPuatRequired;
        // authenticate(token, 32 x 0xff || 0x0d || uint8(subCommand) || subCommandParams)
        uint8_t msg[34 + 512];
        ByteWriter m(msg, sizeof msg);
        m.fill(0xFF, 32);
        m.u8(cmd::kConfig);
        m.u8(static_cast<uint8_t>(sub));
        if (req.has(kCfgParams)) m.bytes(req.get(kCfgParams).raw);
        if (!m.ok()) return err::kInvalidLength;
        e = pin_.verifyToken(req.find(kCfgProtocol), req.get(kCfgPinUvAuthParam), m.view(),
                             perm::kAuthenticatorConfig, ByteView(), false);
        if (e != err::kOk) return e;
    }

    if (sub == kCfgEnableEp) return err::kInvalidSubcommand;  // Enterprise attestation: not supported.

    if (sub == kCfgToggleAlwaysUv) {
        config_.alwaysUv = !config_.alwaysUv;
        if (saveConfig() != Status::Ok) {
            config_.alwaysUv = !config_.alwaysUv;
            return err::kOther;
        }
        return err::kOk;
    }

    // setMinPINLength
    uint8_t newMin = config_.policy.minPinLength;
    bool force = false;
    uint8_t rpCount = config_.rpIdCount;
    uint8_t rpHashes[kMaxMinPinLengthRpIds][32];
    memcpy(rpHashes, config_.rpIdHashes, sizeof rpHashes);
    if (req.has(kCfgParams)) {
        const CborItem& p = req.get(kCfgParams);
        if (p.type != CborType::Map) return err::kCborUnexpectedType;
        CborItem v;
        if (cborMapGet(p, 1, v) == Status::Ok) {
            int64_t n = 0;
            if (!v.toInt(n)) return err::kCborUnexpectedType;
            if (n < config_.policy.minPinLength || n > 63) return err::kPinPolicyViolation;
            newMin = static_cast<uint8_t>(n);
        }
        if (cborMapGet(p, 2, v) == Status::Ok) {
            if (v.type != CborType::Array) return err::kCborUnexpectedType;
            if (v.value > kMaxMinPinLengthRpIds) return err::kInvalidLength;
            rpCount = 0;
            CborIterator it(v);
            CborItem rp;
            while (it.next(rp)) {
                if (rp.type != CborType::Text) return err::kCborUnexpectedType;
                Sha256::hash(rp.data, rpHashes[rpCount++]);
            }
        }
        if (cborMapGet(p, 3, v) == Status::Ok) {
            if (!v.isBool()) return err::kCborUnexpectedType;
            force = v.boolValue();
        }
    }
    if (force && !pin_.pinSet()) return err::kPinNotSet;
    AuthenticatorConfig saved;
    saved = config_;
    config_.policy.minPinLength = newMin;
    config_.rpIdCount = rpCount;
    memcpy(config_.rpIdHashes, rpHashes, sizeof rpHashes);
    if (force || (pin_.pinSet() && pin_.pinLength() < newMin)) config_.policy.forcePinChange = true;
    if (saveConfig() != Status::Ok) {
        config_ = saved;
        return err::kOther;
    }
    return err::kOk;
}

}  // namespace fido
}  // namespace ahsm
