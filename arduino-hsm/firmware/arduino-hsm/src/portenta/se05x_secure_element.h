// SPDX-License-Identifier: MIT
/**
 * @file se05x_secure_element.h
 * @brief ahsm::ISecureElement on the NXP SE050C2 of the Portenta H7.
 *
 * Transport: Arduino_SE05X v0.0.2 (global SE05X, T=1 over I2C on Wire1,
 * address 0x48, 400 kHz) [hardware-facts §2, §4.2]. Wire1 is shared with the
 * PMIC (0x08) and, on the full H7, the ANX7625 USB-C/DP bridge, which the
 * datasheet also lists at 0x48 [hardware-facts §2 "Shared bus"]: nothing
 * else in this firmware may use Wire1 while an APDU is in flight, and the
 * address overlap must be checked at bring-up.
 *
 * Commands the library lacks (Ed25519, X25519, RSA, counters, curve
 * creation) come from se05x_ext.h, a port of NXP Plug & Trust.
 *
 * Object ids: every write/delete is refused outside the firmware range
 * [oid::kBase, oid::kBase + 0xFFFF] so NXP pre-provisioned objects
 * (0x7FFFxxxx, 0xF000xxxx attestation and connectivity keys) can never be
 * touched [hardware-facts §3].
 *
 * Encodings (as NXP sss_se05x does, fsl_sss_se05x_apis.c):
 *  - Weierstrass public keys: 04 || X || Y as returned by ReadObject.
 *  - Ed25519 / X25519: the SE stores public keys (and X25519 private keys)
 *    byte-reversed; this class converts to/from RFC 8032 / RFC 7748.
 *  - EdDSA signatures: R and S each come back byte-reversed.
 *
 * Not reentrant; call from the main loop only.
 */
#pragma once

#if defined(ARDUINO_PORTENTA_H7_M7)

#include <Arduino_SE05X.h>
#include <stddef.h>
#include <stdint.h>

#include "../ahsm/se/secure_element.h"

namespace portenta {

class Se05xSecureElement : public ahsm::ISecureElement {
public:
    /** Unique id object (NXP reserved, read-only), 18 bytes. */
    static const ahsm::ObjectId kUniqueIdObject = 0x7FFF0206u;
    static const size_t kUniqueIdLength = 18;
    /** Smallest MAX_APDU_BUFFER that fits an RSA-4096 decrypt (534 B command, 518 B response). */
    static const size_t kRsa4096MinApduBuffer = 600;

    Se05xSecureElement();

    /**
     * Power-cycle the SE through ENA (PI12) and open the session.
     * Idempotent while the session is open.
     * @return Ok, or IoError when the SE does not answer (missing chip:
     *         ABX00045/46 have no SE050 [hardware-facts §1.1]).
     */
    ahsm::Status begin() override;

    /** Close the session and put the SE in deep power-down (ENA low). */
    void end();

    bool supports(ahsm::KeyType t) const override;
    ahsm::Status random(uint8_t* out, size_t n) override;
    ahsm::Status uniqueId(uint8_t* out, size_t& len) override;
    bool exists(ahsm::ObjectId id) override;
    ahsm::Status erase(ahsm::ObjectId id) override;
    ahsm::Status generate(ahsm::ObjectId id, ahsm::KeyType t) override;
    ahsm::Status importPrivate(ahsm::ObjectId id, const ahsm::PrivateKeyMaterial& m) override;
    ahsm::Status importSecret(ahsm::ObjectId id, ahsm::ByteView secret) override;
    ahsm::Status publicKey(ahsm::ObjectId id, ahsm::PublicKey& out) override;
    ahsm::KeyType typeOf(ahsm::ObjectId id) override;
    ahsm::Status ecdsaSign(ahsm::ObjectId id, ahsm::ByteView digest, ahsm::SigFormat fmt, uint8_t* sig,
                           size_t& sigLen) override;
    ahsm::Status ed25519Sign(ahsm::ObjectId id, ahsm::ByteView message, uint8_t sig[64]) override;
    ahsm::Status rsaPrivate(ahsm::ObjectId id, ahsm::ByteView in, uint8_t* out, size_t& outLen) override;
    ahsm::Status ecdh(ahsm::ObjectId id, ahsm::ByteView peerPublic, uint8_t* secret, size_t& len) override;
    ahsm::Status hmacSha256(ahsm::ObjectId id, ahsm::ByteView data, uint8_t mac[32]) override;
    /**
     * SE050 monotonic counter object (4 bytes, created on first use).
     * Returns the value read back with ReadObject after IncCounter.
     */
    ahsm::Status counterIncrement(ahsm::ObjectId id, uint32_t& value) override;
    /** Delete every object in the firmware id range; NXP objects are kept. */
    ahsm::Status wipeAll() override;

    /** Applet version bytes from GetVersion (major, minor, patch), valid after begin(). */
    const uint8_t* appletVersion() const { return appletVersion_; }

    /** Map an SE status word to an ahsm::Status (exposed for diagnostics). */
    static ahsm::Status mapStatus(uint16_t sw);

    /** @return true when @p id lies in the firmware object range. */
    static bool inFirmwareRange(ahsm::ObjectId id);

private:
    Se05xSession_t* session();
    ahsm::Status ensureOpen();
    ahsm::Status check(uint16_t sw);
    ahsm::Status ensureCurve(uint8_t curveId);
    ahsm::Status deleteIfExists(ahsm::ObjectId id);
    ahsm::Status importRsa(ahsm::ObjectId id, const ahsm::PrivateKeyMaterial& m);
    ahsm::KeyType readType(ahsm::ObjectId id);
    void cachePut(ahsm::ObjectId id, ahsm::KeyType t);
    void cacheDrop(ahsm::ObjectId id);
    void cacheClear();

    struct CacheEntry {
        ahsm::ObjectId id;
        ahsm::KeyType type;
    };
    static const size_t kCacheSize = 8;

    bool open_;
    uint32_t curvesReady_;  ///< Bit n set: curve id n known to be created.
    uint8_t appletVersion_[3];
    CacheEntry cache_[kCacheSize];
    size_t cacheNext_;
};

}  // namespace portenta

#endif  // ARDUINO_PORTENTA_H7_M7
