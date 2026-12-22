// SPDX-License-Identifier: MIT
/**
 * @file secure_element.h
 * @brief Abstract secure element (SE) used by every applet.
 *
 * The applets (FIDO2, OATH, OpenPGP, PIV, OTP) never touch key material
 * directly when the hardware can avoid it: they address keys by ObjectId
 * and ask the SE to sign, decrypt or derive. Two implementations exist:
 *
 *  - Se05xSecureElement (firmware/platform/portenta): the NXP SE050C2 on
 *    the Arduino Portenta H7, through the NXP Plug & Trust middleware.
 *  - SoftSecureElement (host/): OpenSSL-backed, for unit tests and the
 *    Linux simulator. It offers no hardware protection.
 *
 * All multi-byte integers and EC coordinates are big-endian, except the
 * X25519 scalar and points, which follow RFC 7748 (little-endian).
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "../common/bytes.h"
#include "../common/status.h"

namespace ahsm {

/** Identifier of a persistent or transient object inside the SE. */
using ObjectId = uint32_t;

/** Key types an SE may support. Use supports() before relying on one. */
enum class KeyType : uint8_t {
    None = 0,
    EcP256,
    EcP384,
    EcP521,
    EcSecp256k1,
    EcBrainpoolP256r1,
    EcBrainpoolP384r1,
    EcBrainpoolP512r1,
    Ed25519,
    X25519,
    Rsa1024,
    Rsa2048,
    Rsa3072,
    Rsa4096,
    HmacKey,  ///< Generic secret for HMAC-SHA256 (32 bytes).
};

/** @return true for the Weierstrass curves (ECDSA/ECDH). */
bool isWeierstrass(KeyType t);
/** @return true for RSA key types. */
bool isRsa(KeyType t);
/** Field/scalar size in bytes for EC types, modulus size for RSA, 0 otherwise. */
size_t keySizeBytes(KeyType t);
/** Short, stable name ("p256", "ed25519", "rsa2048", ...). */
const char* keyTypeName(KeyType t);

/** Largest RSA modulus supported by the interface (4096 bits). */
static const size_t kMaxRsaBytes = 512;
/** Largest uncompressed EC point (P-521: 1 + 2 * 66). */
static const size_t kMaxEcPointBytes = 133;

/** Public half of a key, in the encoding each protocol needs. */
struct PublicKey {
    KeyType type = KeyType::None;
    /**
     * EC (Weierstrass): uncompressed point 04 || X || Y.
     * Ed25519 / X25519: the raw 32-byte public key.
     * RSA: the modulus n, big-endian, without leading zero.
     */
    uint8_t key[kMaxRsaBytes];
    size_t keyLen = 0;
    /** RSA public exponent, big-endian (usually 01 00 01). */
    uint8_t exponent[4];
    size_t exponentLen = 0;

    ByteView keyView() const { return ByteView(key, keyLen); }
    ByteView exponentView() const { return ByteView(exponent, exponentLen); }
};

/**
 * Private key material for import. Only the fields relevant to the type
 * are read. The caller wipes the buffers after the call.
 */
struct PrivateKeyMaterial {
    KeyType type = KeyType::None;
    /** EC scalar (big-endian), Ed25519 seed, X25519 scalar (RFC 7748). */
    ByteView scalar;
    /** RSA parts (big-endian). e, p and q are required; the CRT parts are
     *  optional and computed by the backend when absent. */
    ByteView e, p, q, dp, dq, qinv;
};

/** ECDSA signature encoding. */
enum class SigFormat : uint8_t {
    Der,  ///< ASN.1 SEQUENCE { r INTEGER, s INTEGER } (FIDO, U2F, PIV, X.509).
    Raw,  ///< r || s, each the curve size (OpenPGP, COSE in some places).
};

/** Abstract secure element. Methods are not reentrant. */
class ISecureElement {
public:
    virtual ~ISecureElement() = default;

    /** Bring the SE up (open the session). Idempotent. */
    virtual Status begin() = 0;

    /** @return true when the SE can generate/import and use keys of @p t. */
    virtual bool supports(KeyType t) const = 0;

    /** Fill @p out with @p n bytes from the SE true random number generator. */
    virtual Status random(uint8_t* out, size_t n) = 0;

    /**
     * Stable unique identifier of the SE (up to 18 bytes on SE050). Used to
     * derive the device serial number. @p len is in/out.
     */
    virtual Status uniqueId(uint8_t* out, size_t& len) = 0;

    /** @return true when an object with @p id exists. */
    virtual bool exists(ObjectId id) = 0;

    /** Delete object @p id. Deleting a missing object returns NotFound. */
    virtual Status erase(ObjectId id) = 0;

    /** Generate a key pair (or HMAC secret) inside the SE, replacing @p id. */
    virtual Status generate(ObjectId id, KeyType t) = 0;

    /** Import private key material into @p id, replacing it. */
    virtual Status importPrivate(ObjectId id, const PrivateKeyMaterial& m) = 0;

    /** Import a raw HMAC secret (KeyType::HmacKey) into @p id. */
    virtual Status importSecret(ObjectId id, ByteView secret) = 0;

    /** Read the public key of key pair @p id. */
    virtual Status publicKey(ObjectId id, PublicKey& out) = 0;

    /** @return the type of key object @p id, or KeyType::None. */
    virtual KeyType typeOf(ObjectId id) = 0;

    /**
     * ECDSA over an already computed digest. The digest is truncated or
     * left-padded by the SE as per FIPS 186-4.
     */
    virtual Status ecdsaSign(ObjectId id, ByteView digest, SigFormat fmt, uint8_t* sig, size_t& sigLen) = 0;

    /** Pure Ed25519 signature (RFC 8032) over @p message. @p sig is 64 bytes. */
    virtual Status ed25519Sign(ObjectId id, ByteView message, uint8_t sig[64]) = 0;

    /**
     * Raw RSA private-key operation: out = in ^ d mod n. @p in must be
     * exactly the modulus length and smaller than n; padding is the
     * caller's job (see crypto/rsa_pad.h). @p outLen is in/out.
     */
    virtual Status rsaPrivate(ObjectId id, ByteView in, uint8_t* out, size_t& outLen) = 0;

    /**
     * ECDH (Weierstrass or X25519) with the peer public key encoded like
     * PublicKey::key. Writes the shared secret (the X coordinate for
     * Weierstrass curves). @p len is in/out.
     */
    virtual Status ecdh(ObjectId id, ByteView peerPublic, uint8_t* secret, size_t& len) = 0;

    /** HMAC-SHA256 keyed by secret object @p id. */
    virtual Status hmacSha256(ObjectId id, ByteView data, uint8_t mac[32]) = 0;

    /**
     * Increment monotonic counter @p id (created at zero on first use) and
     * return the new value.
     */
    virtual Status counterIncrement(ObjectId id, uint32_t& value) = 0;

    /** Delete every object this firmware created (factory reset). */
    virtual Status wipeAll() = 0;
};

/**
 * Object identifier plan. The SE050 reserves 0x7FFF0000-0x7FFFFFFF for NXP;
 * the firmware stays in 0x41480000-0x4148FFFF ("AH").
 */
namespace oid {
static const ObjectId kBase = 0x41480000u;
static const ObjectId kDeviceMaster = kBase + 0x0001;    ///< HMAC root of all derivations.
static const ObjectId kTransient = kBase + 0x0002;       ///< Scratch slot for short-lived imports.
static const ObjectId kFidoKeyAgreement = kBase + 0x0100; ///< CTAP2 clientPin ECDH key.
static const ObjectId kFidoAttestation = kBase + 0x0101;  ///< Optional batch attestation key.
static const ObjectId kFidoCounter = kBase + 0x0102;      ///< Global signature counter.
static const ObjectId kFidoResidentBase = kBase + 0x1000; ///< + slot (0..kMaxResident-1).
static const ObjectId kOpenPgpSig = kBase + 0x0200;
static const ObjectId kOpenPgpDec = kBase + 0x0201;
static const ObjectId kOpenPgpAut = kBase + 0x0202;
static const ObjectId kOpenPgpSigCounter = kBase + 0x0203;
static const ObjectId kPivBase = kBase + 0x0300;          ///< + PIV slot number (0x9A, 0x82..0x95, 0xF9).
}  // namespace oid

}  // namespace ahsm
