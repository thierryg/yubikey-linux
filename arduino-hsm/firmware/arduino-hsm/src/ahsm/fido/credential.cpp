// SPDX-License-Identifier: MIT
#include "credential.h"

#include "../crypto/cipher.h"
#include "../crypto/hash.h"
#include "../crypto/hmac.h"

namespace ahsm {
namespace fido {

namespace {

const char kStateKey[] = "fido/state";
const uint8_t kStateVersion = 1;
const uint8_t kRecordVersion = 1;

/** Order n of the P-256 group (big-endian). */
const uint8_t kP256Order[32] = {0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF,
                                0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17,
                                0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51};

/** 0 < k < n, constant time with respect to k. */
bool validScalar(const uint8_t k[32]) {
    // Compute borrow of (k - n): k < n iff the subtraction borrows.
    int borrow = 0;
    uint8_t nonZero = 0;
    for (int i = 31; i >= 0; --i) {
        int d = static_cast<int>(k[i]) - static_cast<int>(kP256Order[i]) - borrow;
        borrow = d < 0 ? 1 : 0;
        nonZero = static_cast<uint8_t>(nonZero | k[i]);
    }
    return borrow == 1 && nonZero != 0;
}

bool putField(ByteWriter& w, ByteView v) { return w.u8(static_cast<uint8_t>(v.size())) && w.bytes(v); }

template <size_t N>
bool getField(ByteReader& r, FixedBuffer<N>& out) {
    size_t n = r.u8();
    ByteView v = r.bytes(n);
    return r.ok() && out.assign(v);
}

}  // namespace

// Out-of-line definitions of the class constants (ODR-used, C++14).
const uint8_t ResidentRecord::kExtHmacSecret;
const uint8_t ResidentRecord::kExtLargeBlobKey;
const size_t CredentialStore::kRecordBufSize;

int64_t coseAlgorithm(CredAlg a) { return a == CredAlg::EdDsa ? cose::kEdDsa : cose::kEs256; }

KeyType keyTypeOf(CredAlg a) { return a == CredAlg::EdDsa ? KeyType::Ed25519 : KeyType::EcP256; }

CredentialStore::CredentialStore(ISecureElement& se, SealedStorage& storage)
    : se_(se), storage_(storage), salt_(), ready_(false), recordBuf_() {}

Status CredentialStore::begin() {
    uint8_t rec[1 + 32];
    Wipe wipe(rec, sizeof rec);
    size_t len = 0;
    Status s = storage_.get(kStateKey, rec, sizeof rec, len);
    if (s == Status::Ok) {
        if (len != sizeof rec || rec[0] != kStateVersion) return Status::Corrupted;
        memcpy(salt_, rec + 1, 32);
        ready_ = true;
        return Status::Ok;
    }
    if (s != Status::NotFound) return s;
    rec[0] = kStateVersion;
    AHSM_TRY(se_.random(rec + 1, 32));
    AHSM_TRY(storage_.put(kStateKey, ByteView(rec, sizeof rec)));
    memcpy(salt_, rec + 1, 32);
    ready_ = true;
    return Status::Ok;
}

Status CredentialStore::reset() {
    Status first = Status::Ok;
    for (uint8_t slot = 0; slot < kMaxResidentCredentials; ++slot) {
        if (se_.exists(residentObject(slot))) {
            Status s = se_.erase(residentObject(slot));
            if (s != Status::Ok && first == Status::Ok) first = s;
        }
    }
    Status s = storage_.raw().removePrefix("fido/rk/");
    if (s != Status::Ok && first == Status::Ok) first = s;
    s = storage_.remove(kStateKey);
    if (s != Status::Ok && s != Status::NotFound && first == Status::Ok) first = s;
    secureZero(salt_, sizeof salt_);
    ready_ = false;
    AHSM_TRY(first);
    return begin();
}

Status CredentialStore::deriveWrapKeys(uint8_t encKey[32], uint8_t macKey[32]) {
    if (!ready_) return Status::InvalidState;
    uint8_t root[32];
    Wipe wipe(root, sizeof root);
    AHSM_TRY(deviceDerive(se_, "fido/wrap", ByteView(salt_, sizeof salt_), root));
    hmacSha256(ByteView(root, 32), ByteView::fromString("enc"), encKey);
    hmacSha256(ByteView(root, 32), ByteView::fromString("mac"), macKey);
    return Status::Ok;
}

Status CredentialStore::createNonResident(CredAlg alg, uint8_t credProtect, ByteView credBlob,
                                          CredentialInfo& out) {
    if (credBlob.size() > kMaxCredBlobLength) return Status::InvalidArgument;
    out.wipe();
    out.alg = alg;
    out.credProtect = credProtect;
    out.flags = 0;
    out.slot = 0;
    AHSM_TRY(se_.random(out.seed, sizeof out.seed));
    if (credBlob.size()) memcpy(out.blob, credBlob.data(), credBlob.size());
    out.blobLen = credBlob.size();
    return Status::Ok;
}

Status CredentialStore::wrap(const CredentialInfo& info, ByteView rpIdHash, uint8_t* id, size_t& idLen) {
    if (rpIdHash.size() != 32 || info.blobLen > kMaxCredBlobLength) return Status::InvalidArgument;
    uint8_t pt[80];
    uint8_t encKey[32], macKey[32];
    Wipe w1(pt, sizeof pt), w2(encKey, sizeof encKey), w3(macKey, sizeof macKey);
    memset(pt, 0, sizeof pt);
    memcpy(pt, info.seed, 32);
    pt[32] = static_cast<uint8_t>(info.alg);
    pt[33] = info.credProtect;
    pt[34] = info.flags;
    pt[35] = info.slot;
    pt[36] = static_cast<uint8_t>(info.blobLen);
    if (info.blobLen) memcpy(pt + credid::kFixedPlain, info.blob, info.blobLen);
    size_t ptLen = (credid::kFixedPlain + info.blobLen + 15) / 16 * 16;

    AHSM_TRY(deriveWrapKeys(encKey, macKey));
    id[0] = credid::kVersion;
    AHSM_TRY(se_.random(id + 1, credid::kNonceSize));
    uint8_t* ct = id + 1 + credid::kNonceSize;
    AHSM_TRY(cbc(CipherAlg::Aes256, ByteView(encKey, 32), true, id + 1, pt, ct, ptLen));
    size_t macked = 1 + credid::kNonceSize + ptLen;
    Hmac mac(HashAlg::Sha256, ByteView(macKey, 32));
    mac.update(ByteView(id, macked));
    mac.update(rpIdHash);
    uint8_t tag[32];
    mac.finish(tag);
    memcpy(id + macked, tag, credid::kTagSize);
    idLen = macked + credid::kTagSize;
    return Status::Ok;
}

Status CredentialStore::unwrap(ByteView id, ByteView rpIdHash, CredentialInfo& out) {
    if (rpIdHash.size() != 32) return Status::InvalidArgument;
    if (id.size() < credid::kMinSize || id.size() > credid::kMaxSize || id[0] != credid::kVersion) {
        return Status::NotFound;
    }
    size_t ctLen = id.size() - 1 - credid::kNonceSize - credid::kTagSize;
    if (ctLen % 16 != 0) return Status::NotFound;
    uint8_t encKey[32], macKey[32], tag[32], pt[80];
    Wipe w1(encKey, sizeof encKey), w2(macKey, sizeof macKey), w3(pt, sizeof pt);
    AHSM_TRY(deriveWrapKeys(encKey, macKey));
    size_t macked = id.size() - credid::kTagSize;
    Hmac mac(HashAlg::Sha256, ByteView(macKey, 32));
    mac.update(id.sub(0, macked));
    mac.update(rpIdHash);
    mac.finish(tag);
    if (!ctEqual(tag, id.data() + macked, credid::kTagSize)) return Status::NotFound;
    AHSM_TRY(cbc(CipherAlg::Aes256, ByteView(encKey, 32), false, id.data() + 1, id.data() + 1 + credid::kNonceSize,
                 pt, ctLen));
    size_t blobLen = pt[36];
    // The MAC already authenticates the content; these checks catch
    // firmware bugs and future format changes.
    if ((pt[32] != static_cast<uint8_t>(CredAlg::Es256) && pt[32] != static_cast<uint8_t>(CredAlg::EdDsa)) ||
        blobLen > kMaxCredBlobLength || credid::kFixedPlain + blobLen > ctLen || pt[33] < 1 || pt[33] > 3 ||
        ((pt[34] & credid::kResident) != 0 && pt[35] >= kMaxResidentCredentials)) {
        return Status::Corrupted;
    }
    out.wipe();
    memcpy(out.seed, pt, 32);
    out.alg = static_cast<CredAlg>(pt[32]);
    out.credProtect = pt[33];
    out.flags = pt[34];
    out.slot = pt[35];
    out.blobLen = blobLen;
    if (blobLen) memcpy(out.blob, pt + credid::kFixedPlain, blobLen);
    return Status::Ok;
}

Status CredentialStore::deriveEcScalar(const uint8_t seed[32], uint8_t scalar[32]) const {
    // Rejection sampling: the probability of needing a second round is ~2^-32.
    for (uint8_t ctr = 0; ctr < 16; ++ctr) {
        Hmac h(HashAlg::Sha256, ByteView(seed, 32));
        h.update(ByteView::fromString("ahsm/fido/es256"));
        h.update(ByteView(&ctr, 1));
        h.finish(scalar);
        if (validScalar(scalar)) return Status::Ok;
    }
    secureZero(scalar, 32);
    return Status::CryptoError;
}

Status CredentialStore::importTransient(const CredentialInfo& info) {
    uint8_t k[32];
    Wipe wipe(k, sizeof k);
    if (info.alg == CredAlg::Es256) {
        AHSM_TRY(deriveEcScalar(info.seed, k));
    } else {
        hmacSha256(ByteView(info.seed, 32), ByteView::fromString("ahsm/fido/ed25519"), k);
    }
    PrivateKeyMaterial m;
    m.type = keyTypeOf(info.alg);
    m.scalar = ByteView(k, 32);
    return se_.importPrivate(oid::kTransient, m);
}

Status CredentialStore::publicKey(const CredentialInfo& info, PublicKey& out) {
    if (info.resident()) return se_.publicKey(residentObject(info.slot), out);
    AHSM_TRY(importTransient(info));
    Status s = se_.publicKey(oid::kTransient, out);
    se_.erase(oid::kTransient);
    return s;
}

Status CredentialStore::sign(const CredentialInfo& info, ByteView message, uint8_t* sig, size_t& sigLen) {
    ObjectId obj = residentObject(info.slot);
    if (!info.resident()) {
        AHSM_TRY(importTransient(info));
        obj = oid::kTransient;
    }
    Status s;
    if (info.alg == CredAlg::Es256) {
        uint8_t digest[32];
        Sha256::hash(message, digest);
        s = se_.ecdsaSign(obj, ByteView(digest, 32), SigFormat::Der, sig, sigLen);
    } else if (sigLen < 64) {
        s = Status::BufferTooSmall;
    } else {
        s = se_.ed25519Sign(obj, message, sig);
        if (s == Status::Ok) sigLen = 64;
    }
    if (!info.resident()) se_.erase(oid::kTransient);
    return s;
}

void CredentialStore::credRandom(const CredentialInfo& info, bool uv, uint8_t out[32]) const {
    hmacSha256(ByteView(info.seed, 32), ByteView::fromString(uv ? "ahsm/fido/hmac-secret/uv" : "ahsm/fido/hmac-secret"),
               out);
}

void CredentialStore::largeBlobKey(const uint8_t secret[32], uint8_t out[32]) {
    hmacSha256(ByteView(secret, 32), ByteView::fromString("ahsm/fido/largeBlobKey"), out);
}

void CredentialStore::recordKey(uint8_t slot, char out[16]) {
    static const char kHex[] = "0123456789abcdef";
    memcpy(out, "fido/rk/", 8);
    out[8] = kHex[slot >> 4];
    out[9] = kHex[slot & 15];
    out[10] = 0;
}

bool CredentialStore::residentUsed(uint8_t slot) {
    char key[16];
    recordKey(slot, key);
    return storage_.exists(key);
}

uint8_t CredentialStore::residentCount() {
    uint8_t n = 0;
    for (uint8_t slot = 0; slot < kMaxResidentCredentials; ++slot) {
        if (residentUsed(slot)) ++n;
    }
    return n;
}

Status CredentialStore::freeSlot(uint8_t& slot) {
    for (uint8_t s = 0; s < kMaxResidentCredentials; ++s) {
        if (!residentUsed(s)) {
            slot = s;
            return Status::Ok;
        }
    }
    return Status::NoSpace;
}

Status CredentialStore::generateResidentKey(uint8_t slot, CredAlg alg) {
    if (slot >= kMaxResidentCredentials) return Status::InvalidArgument;
    return se_.generate(residentObject(slot), keyTypeOf(alg));
}

Status CredentialStore::storeResident(const ResidentRecord& rec) {
    if (rec.slot >= kMaxResidentCredentials) return Status::InvalidArgument;
    uint8_t* buf = recordBuf_;
    Wipe wipe(buf, kRecordBufSize);
    ByteWriter w(buf, kRecordBufSize);
    w.u8(kRecordVersion);
    w.u8(rec.slot);
    w.u8(static_cast<uint8_t>(rec.alg));
    w.u8(rec.credProtect);
    w.u8(rec.ext);
    w.u32(rec.created);
    w.bytes(rec.rpIdHash, 32);
    w.bytes(rec.secret, 32);
    putField(w, rec.rpId.view());
    putField(w, rec.userId.view());
    putField(w, rec.userName.view());
    putField(w, rec.displayName.view());
    putField(w, rec.credId.view());
    putField(w, rec.blob.view());
    AHSM_TRY(w.status());
    char key[16];
    recordKey(rec.slot, key);
    return storage_.put(key, w.view());
}

Status CredentialStore::loadResident(uint8_t slot, ResidentRecord& out) {
    if (slot >= kMaxResidentCredentials) return Status::InvalidArgument;
    uint8_t* buf = recordBuf_;
    Wipe wipe(buf, kRecordBufSize);
    size_t len = 0;
    char key[16];
    recordKey(slot, key);
    AHSM_TRY(storage_.get(key, buf, kRecordBufSize, len));
    ByteReader r(ByteView(buf, len));
    if (r.u8() != kRecordVersion) return Status::Corrupted;
    out.slot = r.u8();
    uint8_t alg = r.u8();
    out.alg = alg == static_cast<uint8_t>(CredAlg::EdDsa) ? CredAlg::EdDsa : CredAlg::Es256;
    out.credProtect = r.u8();
    out.ext = r.u8();
    out.created = r.u32();
    r.copy(out.rpIdHash, 32);
    r.copy(out.secret, 32);
    bool ok = getField(r, out.rpId) && getField(r, out.userId) && getField(r, out.userName) &&
              getField(r, out.displayName) && getField(r, out.credId) && getField(r, out.blob);
    if (!ok || !r.ok() || !r.atEnd() || out.slot != slot) return Status::Corrupted;
    return Status::Ok;
}

Status CredentialStore::deleteResident(uint8_t slot) {
    if (slot >= kMaxResidentCredentials) return Status::InvalidArgument;
    char key[16];
    recordKey(slot, key);
    Status s = storage_.remove(key);
    if (s != Status::Ok && s != Status::NotFound) return s;
    if (se_.exists(residentObject(slot))) AHSM_TRY(se_.erase(residentObject(slot)));
    return s;
}

bool CredentialStore::findResidentByUser(ByteView rpIdHash, ByteView userId, uint8_t& slot,
                                         ResidentRecord& rec) {
    for (uint8_t s = 0; s < kMaxResidentCredentials; ++s) {
        if (!residentUsed(s) || loadResident(s, rec) != Status::Ok) continue;
        if (ByteView(rec.rpIdHash, 32) == rpIdHash && rec.userId.view() == userId) {
            slot = s;
            return true;
        }
    }
    return false;
}

}  // namespace fido
}  // namespace ahsm
