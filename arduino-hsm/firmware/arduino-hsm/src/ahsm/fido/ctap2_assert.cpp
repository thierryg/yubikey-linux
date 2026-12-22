// SPDX-License-Identifier: MIT
/**
 * @file ctap2_assert.cpp
 * @brief authenticatorGetAssertion and authenticatorGetNextAssertion
 *        (CTAP 2.1 §6.2, §6.3), hmac-secret evaluation (§12.5).
 */
#include "../crypto/hash.h"
#include "../crypto/hmac.h"
#include "ctap2.h"
#include "ctap2_util.h"
#include "request.h"

namespace ahsm {
namespace fido {

namespace {

enum GaKey : size_t {
    kGaRpId = 1,
    kGaClientDataHash = 2,
    kGaAllowList = 3,
    kGaExtensions = 4,
    kGaOptions = 5,
    kGaPinUvAuthParam = 6,
    kGaPinUvAuthProtocol = 7,
};

/** Rebuild the CredentialInfo of a discoverable credential from its record. */
void infoFromRecord(const ResidentRecord& rec, CredentialInfo& info) {
    info.wipe();
    info.alg = rec.alg;
    info.credProtect = rec.credProtect;
    info.flags = credid::kResident;
    info.slot = rec.slot;
    memcpy(info.seed, rec.secret, 32);
    info.blobLen = rec.blob.size();
    if (info.blobLen) memcpy(info.blob, rec.blob.data(), info.blobLen);
}

}  // namespace

void Ctap2::writeDescriptor(ByteView id, CborWriter& w) {
    w.map(2);
    w.text("id");
    w.bytes(id);
    w.text("type");
    w.text("public-key");
}

void Ctap2::writeUser(const ResidentRecord& rec, bool details, CborWriter& w) {
    bool name = details && !rec.userName.empty();
    bool display = details && !rec.displayName.empty();
    w.map(1 + (name ? 1u : 0u) + (display ? 1u : 0u));
    w.text("id");
    w.bytes(rec.userId.view());
    if (name) {
        w.text("name");
        w.text(rec.userName.view());
    }
    if (display) {
        w.text("displayName");
        w.text(rec.displayName.view());
    }
}

uint8_t Ctap2::getAssertion(const CborItem& params, CborWriter& w) {
    RequestMap<7> req;
    uint8_t e = req.parse(params);
    if (e != err::kOk) return e;

    if (req.has(kGaPinUvAuthParam) && req.get(kGaPinUvAuthParam).type == CborType::Bytes &&
        req.get(kGaPinUvAuthParam).data.empty()) {
        return zeroLengthPinUvAuthParam();
    }
    if (!req.has(kGaRpId) || !req.has(kGaClientDataHash)) return err::kMissingParameter;
    if (req.get(kGaRpId).type != CborType::Text) return err::kCborUnexpectedType;
    ByteView cdh;
    e = getBytes(req.get(kGaClientDataHash), cdh);
    if (e != err::kOk) return e;
    if (cdh.size() != 32) return err::kInvalidParameter;
    AssertionState& st = assertion_;
    Sha256::hash(req.get(kGaRpId).data, st.rpIdHash);
    memcpy(st.clientDataHash, cdh.data(), 32);
    ByteView rpIdHash(st.rpIdHash, 32);

    // options
    st.up = true;
    if (req.has(kGaOptions)) {
        Options o;
        e = parseOptions(req.get(kGaOptions), o);
        if (e != err::kOk) return e;
        if (o.hasRk) return err::kUnsupportedOption;
        if (o.uv && !req.has(kGaPinUvAuthParam)) return err::kInvalidOption;  // No built-in UV.
        st.up = o.up;
    }

    // pinUvAuthParam
    st.uv = false;
    if (req.has(kGaPinUvAuthParam)) {
        if (!pin_.pinSet()) return err::kPinNotSet;
        e = pin_.verifyToken(req.find(kGaPinUvAuthProtocol), req.get(kGaPinUvAuthParam), cdh, perm::kGetAssertion,
                             rpIdHash, true);
        if (e != err::kOk) return e;
        st.uv = true;
    } else if (config_.alwaysUv && st.up) {
        return err::kPuatRequired;
    }

    // extensions
    const CborItem* hmacReq = nullptr;
    CborItem hmacItem;
    if (req.has(kGaExtensions)) {
        const CborItem& ext = req.get(kGaExtensions);
        if (ext.type != CborType::Map) return err::kCborUnexpectedType;
        CborIterator it(ext);
        CborItem k, v;
        while (it.nextPair(k, v)) {
            if (k.textEquals("hmac-secret")) {
                if (v.type != CborType::Map) return err::kCborUnexpectedType;
                hmacItem = v;
                hmacReq = &hmacItem;
            } else if (k.textEquals("credBlob")) {
                if (!v.isBool()) return err::kCborUnexpectedType;
                st.wantCredBlob = v.boolValue();
            } else if (k.textEquals("largeBlobKey")) {
                if (!v.isBool()) return err::kCborUnexpectedType;
                if (!v.boolValue()) return err::kInvalidOption;
                st.wantLargeBlobKey = true;
            }
        }
    }
    if (hmacReq != nullptr) {
        CborItem ka, saltEnc, saltAuth, proto;
        if (cborMapGet(*hmacReq, 1, ka) != Status::Ok || cborMapGet(*hmacReq, 2, saltEnc) != Status::Ok ||
            cborMapGet(*hmacReq, 3, saltAuth) != Status::Ok) {
            return err::kMissingParameter;
        }
        int64_t p = 1;
        if (cborMapGet(*hmacReq, 4, proto) == Status::Ok && !proto.toInt(p)) return err::kCborUnexpectedType;
        if (!pinuv::supported(p)) return err::kInvalidParameter;
        if (saltEnc.type != CborType::Bytes || saltAuth.type != CborType::Bytes) return err::kCborUnexpectedType;
        st.hsProtocol = static_cast<uint8_t>(p);
        e = pin_.sharedSecret(st.hsProtocol, ka, st.hsShared);
        if (e != err::kOk) return e;
        ByteView shared(st.hsShared, pinuv::sharedSize(st.hsProtocol));
        if (!pinuv::verify(st.hsProtocol, shared, saltEnc.data, saltAuth.data)) return err::kPinAuthInvalid;
        size_t n = 0;
        if (saltEnc.data.size() > pinuv::encryptedSize(st.hsProtocol, 64)) return err::kInvalidLength;
        if (pinuv::decrypt(st.hsProtocol, shared, saltEnc.data, st.salts, n) != Status::Ok ||
            (n != 32 && n != 64)) {
            return err::kInvalidLength;
        }
        st.saltLen = n;
        st.hmacSecret = true;
    }

    // Locate credentials.
    CredentialInfo selected;
    bool haveSelected = false;
    uint8_t selectedId[credid::kMaxSize];
    size_t selectedIdLen = 0;
    st.count = 0;
    if (req.has(kGaAllowList)) {
        const CborItem& list = req.get(kGaAllowList);
        if (list.type != CborType::Array) return err::kCborUnexpectedType;
        CborIterator it(list);
        CborItem d;
        while (it.next(d)) {
            ByteView id;
            bool isPublicKey = false;
            e = parseDescriptor(d, id, isPublicKey);
            if (e != err::kOk) return e;
            if (!isPublicKey || haveSelected) continue;
            CredentialInfo info;
            Status s = creds_.unwrap(id, rpIdHash, info);
            if (s == Status::NotFound || s == Status::Corrupted) continue;
            if (s != Status::Ok) return err::kOther;
            if (info.resident()) {
                if (creds_.loadResident(info.slot, record_) != Status::Ok || record_.credId.view() != id) continue;
                infoFromRecord(record_, info);  // credBlob lives in the record.
            }
            if (info.credProtect == credprotect::kUvRequired && !st.uv) continue;
            selected.copyFrom(info);
            memcpy(selectedId, id.data(), id.size());
            selectedIdLen = id.size();
            haveSelected = true;
        }
    } else {
        uint32_t created[kMaxResidentCredentials];
        for (uint8_t slot = 0; slot < kMaxResidentCredentials; ++slot) {
            if (!creds_.residentUsed(slot) || creds_.loadResident(slot, record_) != Status::Ok) continue;
            if (memcmp(record_.rpIdHash, st.rpIdHash, 32) != 0) continue;
            if (record_.credProtect >= credprotect::kUvOptionalWithCredentialIdList && !st.uv) continue;
            // Insertion sort, newest (highest creation counter) first.
            uint8_t i = st.count++;
            while (i > 0 && created[i - 1] < record_.created) {
                created[i] = created[i - 1];
                st.slots[i] = st.slots[i - 1];
                --i;
            }
            created[i] = record_.created;
            st.slots[i] = slot;
        }
    }

    // User presence is collected before reporting "no credentials", so the
    // device cannot be probed silently unless the platform asks for up=false.
    if (st.up) {
        e = requireUp();
        if (e != err::kOk) return e;
    }
    if (!haveSelected && st.count == 0) return err::kNoCredentials;

    if (haveSelected) {
        const ResidentRecord* rec = selected.resident() ? &record_ : nullptr;
        e = writeAssertion(selected, rec, ByteView(selectedId, selectedIdLen), 0, w);
    } else {
        if (creds_.loadResident(st.slots[0], record_) != Status::Ok) return err::kOther;
        CredentialInfo info;
        infoFromRecord(record_, info);
        e = writeAssertion(info, &record_, record_.credId.view(), st.count, w);
        st.next = 1;
    }
    if (e != err::kOk) return e;
    if (st.uv) pin_.clearPermissionsExceptLbw();
    if (!haveSelected && st.count > 1) {
        st.active = true;
        st.lastMs = clock_.millis();
    } else {
        clearAssertion();
    }
    return err::kOk;
}

uint8_t Ctap2::getNextAssertion(CborWriter& w) {
    AssertionState& st = assertion_;
    if (!st.active || st.next >= st.count) {
        clearAssertion();
        return err::kNotAllowed;
    }
    if (static_cast<uint32_t>(clock_.millis() - st.lastMs) >= kNextAssertionTimeoutMs) {
        clearAssertion();
        return err::kNotAllowed;
    }
    if (creds_.loadResident(st.slots[st.next], record_) != Status::Ok) {
        clearAssertion();
        return err::kOther;
    }
    CredentialInfo info;
    infoFromRecord(record_, info);
    uint8_t e = writeAssertion(info, &record_, record_.credId.view(), 0, w);
    if (e != err::kOk) {
        clearAssertion();
        return e;
    }
    ++st.next;
    st.lastMs = clock_.millis();
    if (st.next >= st.count) clearAssertion();
    return err::kOk;
}

uint8_t Ctap2::writeAssertion(const CredentialInfo& info, const ResidentRecord* rec, ByteView credId, size_t total,
                              CborWriter& w) {
    const AssertionState& st = assertion_;
    uint32_t counter = 0;
    if (nextCounter(counter) != Status::Ok) return err::kOther;

    // hmac-secret output.
    uint8_t hsOut[80];
    size_t hsLen = 0;
    Wipe wipeHs(hsOut, sizeof hsOut);
    if (st.hmacSecret) {
        uint8_t credRandom[32], outputs[64], iv[16] = {0};
        Wipe w1(credRandom, sizeof credRandom), w2(outputs, sizeof outputs);
        creds_.credRandom(info, st.uv, credRandom);
        hmacSha256(ByteView(credRandom, 32), ByteView(st.salts, 32), outputs);
        if (st.saltLen == 64) hmacSha256(ByteView(credRandom, 32), ByteView(st.salts + 32, 32), outputs + 32);
        if (st.hsProtocol == 2 && pin_.randomIv(iv) != Status::Ok) return err::kOther;
        if (pinuv::encrypt(st.hsProtocol, ByteView(st.hsShared, pinuv::sharedSize(st.hsProtocol)), iv, outputs,
                           st.saltLen, hsOut) != Status::Ok) {
            return err::kOther;
        }
        hsLen = pinuv::encryptedSize(st.hsProtocol, st.saltLen);
    }
    size_t extCount = (st.wantCredBlob ? 1u : 0u) + (st.hmacSecret ? 1u : 0u);

    ByteWriter a(authData_, sizeof authData_ - 32);
    a.bytes(st.rpIdHash, 32);
    a.u8(static_cast<uint8_t>((st.up ? flags::kUp : 0) | (st.uv ? flags::kUv : 0) | (extCount ? flags::kEd : 0)));
    a.u32(counter);
    if (extCount) {
        CborWriter ac(a);
        ac.map(extCount);
        if (st.wantCredBlob) {
            ac.text("credBlob");
            ac.bytes(ByteView(info.blob, info.blobLen));
        }
        if (st.hmacSecret) {
            ac.text("hmac-secret");
            ac.bytes(ByteView(hsOut, hsLen));
        }
    }
    if (!a.ok()) return err::kOther;
    size_t authLen = a.size();
    memcpy(authData_ + authLen, st.clientDataHash, 32);
    uint8_t sig[80];
    size_t sigLen = sizeof sig;
    if (creds_.sign(info, ByteView(authData_, authLen + 32), sig, sigLen) != Status::Ok) return err::kOther;

    bool lbk = st.wantLargeBlobKey && rec != nullptr && (rec->ext & ResidentRecord::kExtLargeBlobKey) != 0;
    size_t entries = 3 + (rec != nullptr ? 1u : 0u) + (total > 1 ? 1u : 0u) + (lbk ? 1u : 0u);
    w.map(entries);
    w.uint(1);
    writeDescriptor(credId, w);
    w.uint(2);
    w.bytes(ByteView(authData_, authLen));
    w.uint(3);
    w.bytes(ByteView(sig, sigLen));
    if (rec != nullptr) {
        w.uint(4);
        // Names are personally identifying: only after user verification.
        writeUser(*rec, st.uv, w);
    }
    if (total > 1) {
        w.uint(5);
        w.uint(total);
    }
    if (lbk) {
        uint8_t key[32];
        CredentialStore::largeBlobKey(rec->secret, key);
        w.uint(7);
        w.bytes(ByteView(key, 32));
        secureZero(key, sizeof key);
    }
    return err::kOk;
}

}  // namespace fido
}  // namespace ahsm
