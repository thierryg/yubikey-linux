// SPDX-License-Identifier: MIT
/**
 * @file credential.h
 * @brief FIDO credential IDs, key derivation and discoverable credentials.
 *
 * Credential ID (also the U2F key handle), format version 1:
 *
 *     01 || nonce(16) || AES-256-CBC(encKey, iv = nonce, pt) || tag(16)
 *     pt  = seed(32) | alg(1) | credProtect(1) | flags(1) | slot(1)
 *           | blobLen(1) | credBlob(blobLen) | zero padding to 16 bytes
 *     tag = HMAC-SHA256(macKey, 01 || nonce || ct || rpIdHash)[0..16)
 *
 * The ID is 81, 97 or 113 bytes long. The relying party id hash is bound
 * through the MAC (not stored), so an ID only unwraps for the RP that
 * created it; as rpIdHash == SHA-256(rpId) == U2F application parameter,
 * a key handle created over U2F also works over CTAP2 (and vice versa).
 * encKey and macKey come from deviceDerive(se, "fido/wrap", salt) where
 * salt is a random value stored sealed in "fido/state" and replaced by
 * authenticatorReset, which invalidates every credential ever issued.
 *
 * Non-discoverable credentials: the private key is re-derived from seed on
 * each use (ES256: HMAC-SHA256(seed, "ahsm/fido/es256" || ctr) with
 * rejection sampling until 0 < k < n; Ed25519: HMAC-SHA256(seed,
 * "ahsm/fido/ed25519")), imported into the SE transient slot
 * oid::kTransient, used, and erased again. RAM copies are wiped.
 *
 * Discoverable credentials: the key pair is generated inside the SE at
 * oid::kFidoResidentBase + slot and never leaves it. The metadata (rp,
 * user, credProtect, credBlob, a 32-byte credential secret for
 * hmac-secret and largeBlobKey) is a sealed record "fido/rk/<slot>". Its
 * credential ID uses the format above with flag kResident and the slot
 * number, the seed field carrying the credential secret.
 */
#pragma once

#include "../common/bytes.h"
#include "../common/secure.h"
#include "../se/secure_element.h"
#include "../storage/sealed_storage.h"
#include "ctap_defs.h"

namespace ahsm {
namespace fido {

/** Signature algorithms supported for credentials. */
enum class CredAlg : uint8_t { Es256 = 1, EdDsa = 2 };

/** COSE identifier of @p a (-7 or -8). */
int64_t coseAlgorithm(CredAlg a);
/** SE key type of @p a. */
KeyType keyTypeOf(CredAlg a);

/** Credential ID format constants. */
namespace credid {
static const uint8_t kVersion = 0x01;
static const size_t kNonceSize = 16;
static const size_t kTagSize = 16;
static const size_t kFixedPlain = 37;  ///< Plaintext without credBlob.
static const size_t kMinSize = 1 + kNonceSize + 48 + kTagSize;  ///< 81
static const size_t kMaxSize = 1 + kNonceSize + 80 + kTagSize;  ///< 113
static const uint8_t kResident = 0x01;  ///< Discoverable: slot is meaningful.
static const uint8_t kU2f = 0x02;       ///< Created by U2F REGISTER.
}  // namespace credid

/** Decrypted content of a credential ID. Wiped on destruction. */
struct CredentialInfo {
    CredentialInfo() = default;
    CredentialInfo(const CredentialInfo&) = delete;
    CredentialInfo& operator=(const CredentialInfo&) = delete;
    ~CredentialInfo() { wipe(); }
    void wipe() { secureZero(this, sizeof *this); }
    /** Copy every field from @p o. */
    void copyFrom(const CredentialInfo& o) {
        alg = o.alg;
        credProtect = o.credProtect;
        flags = o.flags;
        slot = o.slot;
        memcpy(seed, o.seed, sizeof seed);
        memcpy(blob, o.blob, sizeof blob);
        blobLen = o.blobLen;
    }

    CredAlg alg = CredAlg::Es256;
    uint8_t credProtect = credprotect::kUvOptional;
    uint8_t flags = 0;
    uint8_t slot = 0;
    /** Non-discoverable: key seed. Discoverable: credential secret. */
    uint8_t seed[32] = {0};
    uint8_t blob[kMaxCredBlobLength] = {0};
    size_t blobLen = 0;

    bool resident() const { return (flags & credid::kResident) != 0; }
};

/** Discoverable credential metadata (sealed record "fido/rk/<slot>"). */
struct ResidentRecord {
    ResidentRecord() = default;
    ResidentRecord(const ResidentRecord&) = delete;
    ResidentRecord& operator=(const ResidentRecord&) = delete;
    ~ResidentRecord() { secureZero(secret, sizeof secret); }

    uint8_t slot = 0;
    CredAlg alg = CredAlg::Es256;
    uint8_t credProtect = credprotect::kUvOptional;
    /** Extension flags: bit0 hmac-secret, bit1 largeBlobKey. */
    uint8_t ext = 0;
    /** Signature counter value at creation: orders credentials (newest first). */
    uint32_t created = 0;
    uint8_t rpIdHash[32] = {0};
    FixedBuffer<kMaxRpIdLength> rpId;
    FixedBuffer<kMaxUserIdLength> userId;
    FixedBuffer<kMaxUserNameLength> userName;
    FixedBuffer<kMaxUserNameLength> displayName;
    FixedBuffer<kMaxCredentialIdLength> credId;
    FixedBuffer<kMaxCredBlobLength> blob;
    /** Credential secret (hmac-secret CredRandom and largeBlobKey source). */
    uint8_t secret[32] = {0};

    static const uint8_t kExtHmacSecret = 0x01;
    static const uint8_t kExtLargeBlobKey = 0x02;
};

/** Wrapping, key derivation and resident credential storage. */
class CredentialStore {
public:
    CredentialStore(ISecureElement& se, SealedStorage& storage);

    /** Load (or create on first boot) the wrapping salt. */
    Status begin();

    /**
     * Factory reset of FIDO: delete every discoverable credential (SE keys
     * and records) and replace the wrapping salt.
     */
    Status reset();

    /** Fill @p out with a fresh non-discoverable credential (random seed). */
    Status createNonResident(CredAlg alg, uint8_t credProtect, ByteView credBlob, CredentialInfo& out);

    /**
     * Produce the credential ID of @p info bound to @p rpIdHash.
     * @param id buffer of at least credid::kMaxSize bytes; @p idLen is set.
     */
    Status wrap(const CredentialInfo& info, ByteView rpIdHash, uint8_t* id, size_t& idLen);

    /**
     * Authenticate and decrypt a credential ID.
     * @return Ok, NotFound (not one of ours or another RP: callers treat
     *         it as "unknown credential"), or an SE error.
     */
    Status unwrap(ByteView id, ByteView rpIdHash, CredentialInfo& out);

    /** Public key of a credential (EC point or Ed25519 key). */
    Status publicKey(const CredentialInfo& info, PublicKey& out);

    /**
     * Sign @p message: ES256 = ECDSA-SHA256 (DER signature), EdDSA = pure
     * Ed25519 (64 bytes). @p sigLen is in/out (capacity >= 72).
     */
    Status sign(const CredentialInfo& info, ByteView message, uint8_t* sig, size_t& sigLen);

    /** hmac-secret CredRandomWithUV / CredRandomWithoutUV of a credential. */
    void credRandom(const CredentialInfo& info, bool uv, uint8_t out[32]) const;
    /** largeBlobKey of a discoverable credential. */
    static void largeBlobKey(const uint8_t secret[32], uint8_t out[32]);

    // ---- Discoverable credentials ------------------------------------------

    /** SE object holding the key of discoverable slot @p slot. */
    static ObjectId residentObject(uint8_t slot) { return oid::kFidoResidentBase + slot; }

    /** @return true when slot @p slot holds a credential. */
    bool residentUsed(uint8_t slot);
    /** Number of discoverable credentials. */
    uint8_t residentCount();
    /** Find a free slot. @return NoSpace when all kMaxResidentCredentials are used. */
    Status freeSlot(uint8_t& slot);
    /** Generate the key pair of a new discoverable credential in the SE. */
    Status generateResidentKey(uint8_t slot, CredAlg alg);
    Status loadResident(uint8_t slot, ResidentRecord& out);
    Status storeResident(const ResidentRecord& rec);
    /** Delete record and SE key of @p slot. */
    Status deleteResident(uint8_t slot);
    /**
     * Find a discoverable credential of @p rpIdHash with user id @p userId.
     * @param scratch record buffer used while searching (kept off the stack).
     */
    bool findResidentByUser(ByteView rpIdHash, ByteView userId, uint8_t& slot, ResidentRecord& scratch);

    /** Name of the record of @p slot ("fido/rk/NN"). */
    static void recordKey(uint8_t slot, char out[16]);

private:
    Status deriveWrapKeys(uint8_t encKey[32], uint8_t macKey[32]);
    Status deriveEcScalar(const uint8_t seed[32], uint8_t scalar[32]) const;
    Status importTransient(const CredentialInfo& info);

    /** Serialized record size bound (fields are length-prefixed). */
    static const size_t kRecordBufSize = 700;

    ISecureElement& se_;
    SealedStorage& storage_;
    uint8_t salt_[32];
    bool ready_;
    uint8_t recordBuf_[kRecordBufSize];  ///< Serialization scratch (not on the stack).
};

}  // namespace fido
}  // namespace ahsm
