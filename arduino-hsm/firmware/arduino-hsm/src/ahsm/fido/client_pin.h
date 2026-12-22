// SPDX-License-Identifier: MIT
/**
 * @file client_pin.h
 * @brief authenticatorClientPIN and the PIN/UV auth protocols 1 and 2.
 *
 * CTAP 2.1 §6.5:
 *  - Key agreement: P-256 ECDH between the platform's ephemeral key and the
 *    authenticator key oid::kFidoKeyAgreement (generated in the SE at
 *    power-up and after every wrong PIN).
 *  - Protocol 1 (§6.5.6): shared = SHA-256(Z.x); AES-256-CBC with a zero
 *    IV; authenticate = first 16 bytes of HMAC-SHA256.
 *  - Protocol 2 (§6.5.7): shared = HKDF(Z, "CTAP2 HMAC key") ||
 *    HKDF(Z, "CTAP2 AES key"); AES-256-CBC with a random IV prepended;
 *    authenticate = full HMAC-SHA256.
 *  - Subcommands: getPINRetries (1), getKeyAgreement (2), setPIN (3),
 *    changePIN (4), getPinToken (5), getPinUvAuthTokenUsingPinWithPermissions
 *    (9). Built-in UV (6, 7) is not available on this device.
 *  - PIN storage: PinSlot "pin/fido" holds LEFT(SHA-256(PIN), 16), 8
 *    retries, the PIN length in code points in the slot flags. Three wrong
 *    PINs in a row need a power cycle (PIN_AUTH_BLOCKED).
 *  - pinUvAuthToken: 32 random bytes, re-generated for every issuance,
 *    with permissions, an optional RP binding and a 10-minute lifetime.
 */
#pragma once

#include "../common/secure.h"
#include "../platform/platform.h"
#include "../se/secure_element.h"
#include "../storage/pin.h"
#include "cbor.h"
#include "ctap_defs.h"

namespace ahsm {
namespace fido {

/** Pure functions of the two PIN/UV auth protocols. */
namespace pinuv {
/** @return true for protocol 1 or 2. */
inline bool supported(int64_t protocol) { return protocol == 1 || protocol == 2; }
/** Length of a shared secret: 32 (protocol 1) or 64 (protocol 2). */
inline size_t sharedSize(uint8_t protocol) { return protocol == 1 ? 32 : 64; }
/** Length of authenticate() output: 16 or 32. */
inline size_t authSize(uint8_t protocol) { return protocol == 1 ? 16 : 32; }
/** Length of encrypt() output for @p n plaintext bytes. */
inline size_t encryptedSize(uint8_t protocol, size_t n) { return protocol == 1 ? n : n + 16; }

/** KDF over the ECDH X coordinate @p z (32 bytes). */
Status kdf(uint8_t protocol, ByteView z, uint8_t out[64]);
/**
 * Encrypt @p n bytes (multiple of 16). @p iv is used by protocol 2 only
 * (16 random bytes). @p out receives encryptedSize() bytes.
 */
Status encrypt(uint8_t protocol, ByteView shared, const uint8_t* iv, const uint8_t* in, size_t n, uint8_t* out);
/** Decrypt @p ct into @p out (ct.size() - 16 bytes for protocol 2). */
Status decrypt(uint8_t protocol, ByteView shared, ByteView ct, uint8_t* out, size_t& outLen);
/** authenticate(key, message): uses the first 32 bytes of @p key. */
void authenticate(uint8_t protocol, ByteView key, ByteView message, uint8_t out[32]);
/** Constant-time check of @p param against authenticate(key, message). */
bool verify(uint8_t protocol, ByteView key, ByteView message, ByteView param);
}  // namespace pinuv

/** Settings of authenticatorConfig that ClientPIN enforces. */
struct PinPolicy {
    uint8_t minPinLength = kDefaultMinPinLength;
    bool forcePinChange = false;
};

/** State and commands of authenticatorClientPIN. */
class ClientPin {
public:
    ClientPin(ISecureElement& se, SealedStorage& storage, IClock& clock, PinPolicy& policy);

    /** Load the PIN slot, create the key agreement key and a fresh token. */
    Status begin();

    /** Handle authenticatorClientPIN; @p params is the request map. */
    uint8_t handle(const CborItem& params, CborWriter& w);

    bool pinSet() const { return pin_.isSet(); }
    uint8_t retries() const { return pin_.retries(); }
    /** PIN length (code points) recorded with the PIN. */
    uint8_t pinLength() const { return pin_.flags(); }

    /**
     * Validate a pinUvAuthParam computed with the current pinUvAuthToken.
     *
     * @param protocol  request's pinUvAuthProtocol item (nullptr = absent).
     * @param param     request's pinUvAuthParam item.
     * @param message   the authenticated message.
     * @param permission required permission bit (perm::*).
     * @param rpIdHash  RP of the operation (empty = no RP check); when the
     *                  token has no RP yet and @p bindRp is set, binds it.
     * @return err::kOk or the CTAP error to return.
     */
    uint8_t verifyToken(const CborItem* protocol, const CborItem& param, ByteView message, uint8_t permission,
                        ByteView rpIdHash, bool bindRp);

    /** True when a token is issued and not expired. */
    bool tokenInUse();
    /** RP bound to the token, if any (empty view otherwise). */
    ByteView tokenRpIdHash() const { return tokenHasRp_ ? ByteView(tokenRpIdHash_, 32) : ByteView(); }
    /** After makeCredential/getAssertion: keep only the lbw permission (§6.1.2 step 17). */
    void clearPermissionsExceptLbw() { tokenPermissions_ &= perm::kLargeBlobWrite; }
    /** Invalidate the current token. */
    void resetToken();

    /**
     * ECDH with a platform COSE_Key (§6.5.6/§6.5.7 decapsulate).
     * @return err::kOk, kInvalidParameter (bad key) or kOther.
     */
    uint8_t sharedSecret(uint8_t protocol, const CborItem& coseKey, uint8_t out[64]);
    /** Random IV for protocol 2 encryption. */
    Status randomIv(uint8_t iv[16]) { return se_.random(iv, 16); }

    /** Erase the PIN and reset all volatile state (authenticatorReset). */
    Status reset();

    /** Number of consecutive wrong PINs since power-up. */
    uint8_t consecutiveFailures() const { return failures_; }

private:
    uint8_t getRetries(CborWriter& w);
    uint8_t getKeyAgreement(CborWriter& w);
    uint8_t setPin(uint8_t protocol, const CborItem& params);
    uint8_t changePin(uint8_t protocol, const CborItem& params);
    uint8_t getToken(uint8_t protocol, const CborItem& params, bool withPermissions, CborWriter& w);
    /** Decrypt pinHashEnc and verify it, handling retries (§6.5.5.5). */
    uint8_t checkPinHash(uint8_t protocol, ByteView shared, const CborItem& pinHashEnc);
    /** Decrypt newPinEnc and apply the PIN policy. @p hash receives LEFT(SHA-256(PIN), 16). */
    uint8_t decodeNewPin(uint8_t protocol, ByteView shared, const CborItem& newPinEnc, uint8_t hash[16],
                         uint8_t& codePoints);
    Status regenerateKeyAgreement();

    ISecureElement& se_;
    IClock& clock_;
    PinPolicy& policy_;
    PinSlot pin_;
    uint8_t failures_;

    uint8_t token_[32];
    bool tokenValid_;
    uint8_t tokenPermissions_;
    bool tokenHasRp_;
    uint8_t tokenRpIdHash_[32];
    uint32_t tokenIssuedMs_;
};

}  // namespace fido
}  // namespace ahsm
