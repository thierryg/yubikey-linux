// SPDX-License-Identifier: MIT
/**
 * @file soft_secure_element.h
 * @brief OpenSSL-backed ISecureElement for unit tests and the simulator.
 *
 * WARNING: keys live in process memory. This implementation exists to test
 * the protocol code and to run the simulator; it provides no protection.
 *
 * The object table is kept in memory and can optionally be persisted to a
 * file (simulator), in which case private keys are written in clear PEM/DER
 * inside that file: never point it at a real secret.
 */
#pragma once

#include <map>
#include <memory>
#include <string>
#include <vector>

#include "ahsm/se/secure_element.h"

namespace ahsm {
namespace host {

class SoftSecureElement : public ISecureElement {
public:
    /** Which key types to advertise; defaults to everything the SE050C2 offers. */
    struct Options {
        bool rsa = true;
        bool rsa4096 = true;
        bool ed25519 = true;
        bool x25519 = true;
        bool secp256k1 = true;
        bool brainpool = true;
        /** Deterministic RNG seed (tests); 0 uses the OpenSSL RNG. */
        uint64_t seed = 0;
        /** Fixed unique id (18 bytes max). */
        std::vector<uint8_t> uniqueId = {0x04, 0x00, 0x50, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
                                         0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F};
        /** Maximum number of objects (simulate a full SE). */
        size_t maxObjects = 512;
    };

    SoftSecureElement();
    explicit SoftSecureElement(const Options& options);
    ~SoftSecureElement() override;

    SoftSecureElement(const SoftSecureElement&) = delete;
    SoftSecureElement& operator=(const SoftSecureElement&) = delete;

    Status begin() override;
    bool supports(KeyType t) const override;
    Status random(uint8_t* out, size_t n) override;
    Status uniqueId(uint8_t* out, size_t& len) override;
    bool exists(ObjectId id) override;
    Status erase(ObjectId id) override;
    Status generate(ObjectId id, KeyType t) override;
    Status importPrivate(ObjectId id, const PrivateKeyMaterial& m) override;
    Status importSecret(ObjectId id, ByteView secret) override;
    Status publicKey(ObjectId id, PublicKey& out) override;
    KeyType typeOf(ObjectId id) override;
    Status ecdsaSign(ObjectId id, ByteView digest, SigFormat fmt, uint8_t* sig, size_t& sigLen) override;
    Status ed25519Sign(ObjectId id, ByteView message, uint8_t sig[64]) override;
    Status rsaPrivate(ObjectId id, ByteView in, uint8_t* out, size_t& outLen) override;
    Status ecdh(ObjectId id, ByteView peerPublic, uint8_t* secret, size_t& len) override;
    Status hmacSha256(ObjectId id, ByteView data, uint8_t mac[32]) override;
    Status counterIncrement(ObjectId id, uint32_t& value) override;
    Status wipeAll() override;

    // ---- Test and simulator helpers (not part of ISecureElement) ----

    /** Number of objects currently stored. */
    size_t objectCount() const;
    /** Make the next @p n operations fail with IoError (fault injection). */
    void failNext(int n) { failNext_ = n; }
    /** Persist / restore the object table (simulator only, clear text!). */
    Status saveTo(const std::string& path) const;
    Status loadFrom(const std::string& path);

private:
    struct Object;
    bool injectFault();
    Object* find(ObjectId id);

    Options options_;
    std::map<ObjectId, std::unique_ptr<Object>> objects_;
    uint64_t rngState_;
    int failNext_;
};

/**
 * Verify helpers for tests: check signatures produced by the device with an
 * independent implementation (OpenSSL).
 */
bool verifyEcdsa(const PublicKey& pub, ByteView digest, ByteView derSignature);
bool verifyEd25519(const PublicKey& pub, ByteView message, ByteView signature);
/** RSA public operation (s ^ e mod n), for checking rsaPrivate() results. */
bool rsaPublic(const PublicKey& pub, ByteView in, std::vector<uint8_t>& out);
/** Generate an independent EC key pair (tests of ECDH, PIN protocol). */
bool makeEcKeyPair(KeyType t, std::vector<uint8_t>& priv, std::vector<uint8_t>& pubUncompressed);
/** ECDH with a raw private scalar (host side of a key agreement). */
bool ecdhRaw(KeyType t, ByteView priv, ByteView peerPub, std::vector<uint8_t>& secret);

}  // namespace host
}  // namespace ahsm
