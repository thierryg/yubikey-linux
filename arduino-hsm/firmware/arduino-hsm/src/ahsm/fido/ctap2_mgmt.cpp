// SPDX-License-Identifier: MIT
/**
 * @file ctap2_mgmt.cpp
 * @brief authenticatorCredentialManagement (CTAP 2.1 §6.8) and
 *        authenticatorLargeBlobs (§6.10).
 */
#include "../crypto/hash.h"
#include "cose.h"
#include "ctap2.h"
#include "ctap2_util.h"
#include "request.h"

namespace ahsm {
namespace fido {

namespace {

const char kLargeBlobStorageKey[] = "fido/lb";

enum CmKey : size_t { kCmSubCommand = 1, kCmParams = 2, kCmProtocol = 3, kCmPinUvAuthParam = 4 };
enum CmSub : int64_t {
    kCmGetCredsMetadata = 1,
    kCmEnumerateRpsBegin = 2,
    kCmEnumerateRpsNext = 3,
    kCmEnumerateCredsBegin = 4,
    kCmEnumerateCredsNext = 5,
    kCmDeleteCredential = 6,
    kCmUpdateUserInformation = 7,
};

enum LbKey : size_t { kLbGet = 1, kLbSet = 2, kLbOffset = 3, kLbLength = 4, kLbPinUvAuthParam = 5, kLbProtocol = 6 };

/** Empty serialized large-blob array: CBOR [] || LEFT(SHA-256([]), 16). */
const uint8_t kEmptyLargeBlob[17] = {0x80, 0x76, 0xbe, 0x8b, 0x52, 0x8d, 0x00, 0x75, 0xf7,
                                     0xaa, 0xe9, 0x8d, 0x6f, 0xa5, 0x7a, 0x6d, 0x3c};

const size_t kMaxFragment = kMaxMessageSize - 64;

}  // namespace

bool Ctap2::findResidentById(ByteView credId, uint8_t& slot) {
    for (uint8_t s = 0; s < kMaxResidentCredentials; ++s) {
        if (!creds_.residentUsed(s) || creds_.loadResident(s, record_) != Status::Ok) continue;
        if (record_.credId.view() == credId) {
            slot = s;
            return true;
        }
    }
    return false;
}

uint8_t Ctap2::credentialManagement(const CborItem& params, CborWriter& w) {
    RequestMap<4> req;
    uint8_t e = req.parse(params);
    if (e != err::kOk) return e;
    if (!req.has(kCmSubCommand)) return err::kMissingParameter;
    int64_t sub = 0;
    if (!req.get(kCmSubCommand).toInt(sub)) return err::kCborUnexpectedType;
    if (sub < kCmGetCredsMetadata || sub > kCmUpdateUserInformation) return err::kInvalidSubcommand;
    const CborItem* sp = req.find(kCmParams);
    if (sp != nullptr && sp->type != CborType::Map) return err::kCborUnexpectedType;

    if (sub == kCmEnumerateRpsNext) return credMgmtEnumerateRps(false, w);
    if (sub == kCmEnumerateCredsNext) return credMgmtEnumerateCreds(false, ByteView(), w);

    // Every other subcommand is authorized with a cm-permission token over
    // subCommand || subCommandParams.
    if (!req.has(kCmPinUvAuthParam)) return err::kPuatRequired;
    uint8_t msg[1 + 512];
    ByteWriter m(msg, sizeof msg);
    m.u8(static_cast<uint8_t>(sub));
    if (sp != nullptr) m.bytes(sp->raw);
    if (!m.ok()) return err::kInvalidLength;
    e = pin_.verifyToken(req.find(kCmProtocol), req.get(kCmPinUvAuthParam), m.view(), perm::kCredentialManagement,
                         ByteView(), false);
    if (e != err::kOk) return e;
    ByteView boundRp = pin_.tokenRpIdHash();

    switch (sub) {
        case kCmGetCredsMetadata: {
            if (!boundRp.empty()) return err::kPinAuthInvalid;
            uint8_t n = creds_.residentCount();
            w.map(2);
            w.uint(1);
            w.uint(n);
            w.uint(2);
            w.uint(static_cast<uint64_t>(kMaxResidentCredentials - n));
            return err::kOk;
        }
        case kCmEnumerateRpsBegin:
            if (!boundRp.empty()) return err::kPinAuthInvalid;
            return credMgmtEnumerateRps(true, w);
        case kCmEnumerateCredsBegin: {
            if (sp == nullptr) return err::kMissingParameter;
            CborItem h;
            if (cborMapGet(*sp, 1, h) != Status::Ok) return err::kMissingParameter;
            if (h.type != CborType::Bytes) return err::kCborUnexpectedType;
            if (h.data.size() != 32) return err::kInvalidParameter;
            if (!boundRp.empty() && !ctEqual(boundRp, h.data)) return err::kPinAuthInvalid;
            return credMgmtEnumerateCreds(true, h.data, w);
        }
        default:
            break;
    }

    // deleteCredential / updateUserInformation
    if (sp == nullptr) return err::kMissingParameter;
    CborItem d;
    if (cborMapGet(*sp, 2, d) != Status::Ok) return err::kMissingParameter;
    ByteView id;
    bool isPublicKey = false;
    e = parseDescriptor(d, id, isPublicKey);
    if (e != err::kOk) return e;
    uint8_t slot = 0;
    if (!isPublicKey || !findResidentById(id, slot)) return err::kNoCredentials;
    if (!boundRp.empty() && !ctEqual(boundRp, ByteView(record_.rpIdHash, 32))) return err::kPinAuthInvalid;

    if (sub == kCmDeleteCredential) {
        Status s = creds_.deleteResident(slot);
        return (s == Status::Ok || s == Status::NotFound) ? err::kOk : err::kOther;
    }

    // updateUserInformation
    CborItem user, uid, v;
    if (cborMapGet(*sp, 3, user) != Status::Ok) return err::kMissingParameter;
    if (user.type != CborType::Map) return err::kCborUnexpectedType;
    if (cborMapGet(user, "id", uid) != Status::Ok) return err::kMissingParameter;
    if (uid.type != CborType::Bytes) return err::kCborUnexpectedType;
    if (uid.data != record_.userId.view()) return err::kInvalidParameter;
    record_.userName.clear();
    record_.displayName.clear();
    if (cborMapGet(user, "name", v) == Status::Ok) {
        if (v.type != CborType::Text) return err::kCborUnexpectedType;
        record_.userName.assign(truncateUtf8(v.data, kMaxUserNameLength));
    }
    if (cborMapGet(user, "displayName", v) == Status::Ok) {
        if (v.type != CborType::Text) return err::kCborUnexpectedType;
        record_.displayName.assign(truncateUtf8(v.data, kMaxUserNameLength));
    }
    return creds_.storeResident(record_) == Status::Ok ? err::kOk : err::kOther;
}

uint8_t Ctap2::credMgmtEnumerateRps(bool begin, CborWriter& w) {
    CredMgmtState& st = credMgmt_;
    if (begin) {
        st = CredMgmtState();
        // RP hashes seen so far, kept in the large-blob scratch buffer (1 KiB).
        static_assert(sizeof(lbBuffer_) >= kMaxResidentCredentials * 32, "scratch too small");
        uint8_t* hashes = lbBuffer_;
        for (uint8_t slot = 0; slot < kMaxResidentCredentials; ++slot) {
            if (!creds_.residentUsed(slot) || creds_.loadResident(slot, record_) != Status::Ok) continue;
            bool seen = false;
            for (uint8_t i = 0; i < st.count && !seen; ++i) seen = memcmp(hashes + i * 32, record_.rpIdHash, 32) == 0;
            if (seen) continue;
            memcpy(hashes + st.count * 32, record_.rpIdHash, 32);
            st.slots[st.count++] = slot;
        }
        if (st.count == 0) return err::kNoCredentials;
        st.rpsActive = true;
    } else if (!st.rpsActive || st.next >= st.count) {
        return err::kNotAllowed;
    }
    if (creds_.loadResident(st.slots[st.next], record_) != Status::Ok) return err::kOther;
    w.map(begin ? 3 : 2);
    w.uint(3);
    w.map(1);
    w.text("id");
    w.text(record_.rpId.view());
    w.uint(4);
    w.bytes(ByteView(record_.rpIdHash, 32));
    if (begin) {
        w.uint(5);
        w.uint(st.count);
    }
    if (++st.next >= st.count) st.rpsActive = false;
    return err::kOk;
}

uint8_t Ctap2::credMgmtEnumerateCreds(bool begin, ByteView rpIdHash, CborWriter& w) {
    CredMgmtState& st = credMgmt_;
    if (begin) {
        st = CredMgmtState();
        for (uint8_t slot = 0; slot < kMaxResidentCredentials; ++slot) {
            if (!creds_.residentUsed(slot) || creds_.loadResident(slot, record_) != Status::Ok) continue;
            if (ByteView(record_.rpIdHash, 32) == rpIdHash) st.slots[st.count++] = slot;
        }
        if (st.count == 0) return err::kNoCredentials;
        st.credsActive = true;
    } else if (!st.credsActive || st.next >= st.count) {
        return err::kNotAllowed;
    }
    uint8_t e = credMgmtWriteCredential(st.slots[st.next], begin, st.count, w);
    if (e != err::kOk) return e;
    if (++st.next >= st.count) st.credsActive = false;
    return err::kOk;
}

uint8_t Ctap2::credMgmtWriteCredential(uint8_t slot, bool withTotal, size_t total, CborWriter& w) {
    if (creds_.loadResident(slot, record_) != Status::Ok) return err::kOther;
    PublicKey pub;
    if (se_.publicKey(CredentialStore::residentObject(slot), pub) != Status::Ok) return err::kOther;
    bool lbk = (record_.ext & ResidentRecord::kExtLargeBlobKey) != 0;
    w.map(4 + (withTotal ? 1u : 0u) + (lbk ? 1u : 0u));
    w.uint(6);
    writeUser(record_, true, w);
    w.uint(7);
    writeDescriptor(record_.credId.view(), w);
    w.uint(8);
    if (writeCoseKey(w, pub, coseAlgorithm(record_.alg)) != Status::Ok) return err::kOther;
    if (withTotal) {
        w.uint(9);
        w.uint(total);
    }
    w.uint(10);
    w.uint(record_.credProtect);
    if (lbk) {
        uint8_t key[32];
        CredentialStore::largeBlobKey(record_.secret, key);
        w.uint(11);
        w.bytes(ByteView(key, 32));
        secureZero(key, sizeof key);
    }
    return err::kOk;
}

// ---- authenticatorLargeBlobs -------------------------------------------------------------

Status Ctap2::loadLargeBlob(uint8_t* out, size_t cap, size_t& len) {
    Status s = storage_.raw().get(kLargeBlobStorageKey, out, cap, len);
    if (s == Status::NotFound) {
        memcpy(out, kEmptyLargeBlob, sizeof kEmptyLargeBlob);
        len = sizeof kEmptyLargeBlob;
        return Status::Ok;
    }
    return s;
}

uint8_t Ctap2::largeBlobs(const CborItem& params, CborWriter& w) {
    RequestMap<6> req;
    uint8_t e = req.parse(params);
    if (e != err::kOk) return e;
    if (!req.has(kLbOffset)) return err::kMissingParameter;
    int64_t offset = 0;
    if (!req.get(kLbOffset).toInt(offset)) return err::kCborUnexpectedType;
    if (offset < 0) return err::kInvalidParameter;
    bool hasGet = req.has(kLbGet), hasSet = req.has(kLbSet);
    if (hasGet == hasSet) return err::kInvalidParameter;

    if (hasGet) {
        int64_t get = 0;
        if (!req.get(kLbGet).toInt(get)) return err::kCborUnexpectedType;
        if (req.has(kLbLength)) return err::kInvalidParameter;
        if (get < 0 || static_cast<uint64_t>(get) > kMaxFragment) return err::kInvalidLength;
        size_t len = 0;
        if (loadLargeBlob(lbBuffer_, sizeof lbBuffer_, len) != Status::Ok) return err::kOther;
        if (static_cast<uint64_t>(offset) > len) return err::kInvalidParameter;
        size_t off = static_cast<size_t>(offset);
        size_t n = len - off;
        if (n > static_cast<size_t>(get)) n = static_cast<size_t>(get);
        w.map(1);
        w.uint(1);
        w.bytes(ByteView(lbBuffer_ + off, n));
        return err::kOk;
    }

    ByteView set;
    e = getBytes(req.get(kLbSet), set);
    if (e != err::kOk) return e;
    if (set.size() > kMaxFragment) return err::kInvalidLength;
    if (offset == 0) {
        if (!req.has(kLbLength)) return err::kInvalidParameter;
        int64_t length = 0;
        if (!req.get(kLbLength).toInt(length)) return err::kCborUnexpectedType;
        if (length > static_cast<int64_t>(kMaxLargeBlobArray)) return err::kLargeBlobStorageFull;
        if (length < 17) return err::kInvalidParameter;
        lbWrite_.active = true;
        lbWrite_.expectedLength = static_cast<size_t>(length);
        lbWrite_.expectedOffset = 0;
    } else {
        if (req.has(kLbLength)) return err::kInvalidParameter;
        if (!lbWrite_.active) return err::kInvalidSeq;
    }
    if (static_cast<uint64_t>(offset) != lbWrite_.expectedOffset) return err::kInvalidSeq;

    if (pin_.pinSet() || config_.alwaysUv) {
        if (!req.has(kLbPinUvAuthParam)) return err::kPuatRequired;
        // authenticate(token, 32 x 0xff || 0x0c 0x00 || uint32LE(offset) || SHA-256(set))
        uint8_t msg[32 + 2 + 4 + 32];
        memset(msg, 0xFF, 32);
        msg[32] = cmd::kLargeBlobs;
        msg[33] = 0x00;
        uint32_t off32 = static_cast<uint32_t>(offset);
        for (int i = 0; i < 4; ++i) msg[34 + i] = static_cast<uint8_t>(off32 >> (8 * i));
        Sha256::hash(set, msg + 38);
        e = pin_.verifyToken(req.find(kLbProtocol), req.get(kLbPinUvAuthParam), ByteView(msg, sizeof msg),
                             perm::kLargeBlobWrite, ByteView(), false);
        if (e != err::kOk) return e;
    }
    if (lbWrite_.expectedOffset + set.size() > lbWrite_.expectedLength) {
        lbWrite_.active = false;
        return err::kInvalidParameter;
    }
    if (set.size()) memcpy(lbWrite_.data + lbWrite_.expectedOffset, set.data(), set.size());
    lbWrite_.expectedOffset += set.size();
    if (lbWrite_.expectedOffset < lbWrite_.expectedLength) return err::kOk;

    // Complete: check the trailing truncated hash, then commit.
    lbWrite_.active = false;
    size_t len = lbWrite_.expectedLength;
    uint8_t digest[32];
    Sha256::hash(ByteView(lbWrite_.data, len - 16), digest);
    if (memcmp(digest, lbWrite_.data + len - 16, 16) != 0) return err::kIntegrityFailure;
    Status s = storage_.raw().put(kLargeBlobStorageKey, ByteView(lbWrite_.data, len));
    if (s == Status::NoSpace) return err::kLargeBlobStorageFull;
    return s == Status::Ok ? err::kOk : err::kOther;
}

}  // namespace fido
}  // namespace ahsm
